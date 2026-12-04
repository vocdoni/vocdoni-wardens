//! Browser ballot prover (audit F13): `prove(policy, package, witness, credential)` returns the
//! proof bytes `ElectionCircuit::verify` accepts. The package is built natively; building it in
//! WASM is a follow-up. `scripts/wasm-bench.sh` times it in Node and natively.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use ballot::cspvk::CspVk;
use ballot::mldsa_ref::{credential_message, verify_with_witness};
use ballot::params::StarkElectionParams;
use ballot::public::public_values;
use ballot::witness::decode_witness;
use circuit::blind::RingValues;
use circuit::config::{Config, ProverConfig, PublicConfig, Val};
use circuit::stark;
use circuit::statement::{LevelExtras, Statement, per_election};
use circuit::tables::Table;
use circuit::wire::encode_proof;
use circuit::witness::BallotWitness;
use csp::{Credential, credential_digest};
use p3_batch_stark::ProverData;
use p3_field::PrimeCharacteristicRing;
use wardens_protocol::package::parse_package;

/// Milliseconds per phase of one proof, and the shape it was proved at.
#[derive(Clone, Debug, Default)]
pub struct Timings {
    pub level: u8,
    pub nu: u8,
    pub theta: u8,
    pub fields: u8,
    pub lanes: u8,
    /// Whether the per-election state came from the cache (a warm call).
    pub cached: bool,
    /// Decoding the four inputs.
    pub decode_ms: f64,
    /// Per-election state: CSP verifier constants, and the setup at levels that cache it.
    pub election_ms: f64,
    /// Per-ballot statement and setup (levels whose statement carries public extras).
    pub setup_ms: f64,
    /// Native checks: credential, ML-DSA witness, package opening and TMSS schedule.
    pub witness_ms: f64,
    /// Trace generation of every table, ring included.
    pub trace_ms: f64,
    /// STARK proving and proof encoding.
    pub prove_ms: f64,
}

impl Timings {
    /// One JSON object; `tracegen_ms = witness_ms + trace_ms`, `total_ms` sums every phase.
    pub fn json(&self, proof_bytes: usize) -> String {
        let tracegen = self.witness_ms + self.trace_ms;
        let total = self.decode_ms + self.election_ms + self.setup_ms + tracegen + self.prove_ms;
        format!(
            "{{\"level\":\"L{}\",\"nu\":{},\"theta\":{},\"n\":{},\"L\":{},\"cached\":{},\
             \"decode_ms\":{:.1},\"election_ms\":{:.1},\"setup_ms\":{:.1},\"witness_ms\":{:.1},\
             \"trace_ms\":{:.1},\"tracegen_ms\":{:.1},\"prove_ms\":{:.1},\
             \"tracegen_prove_ms\":{:.1},\"total_ms\":{:.1},\"proof_bytes\":{}}}",
            self.level,
            self.nu,
            self.theta,
            self.fields,
            self.lanes,
            self.cached,
            self.decode_ms,
            self.election_ms,
            self.setup_ms,
            self.witness_ms,
            self.trace_ms,
            tracegen,
            self.prove_ms,
            tracegen + self.prove_ms,
            total,
            proof_bytes
        )
    }
}

struct Setup {
    statement: Statement,
    pd: ProverData<Config>,
}

struct Election {
    digest: [u8; 32],
    params: StarkElectionParams,
    vk: Arc<CspVk>,
    /// Present at levels whose statement depends on the policy alone.
    setup: Option<Setup>,
}

thread_local! {
    static ELECTION: RefCell<Option<Rc<Election>>> = const { RefCell::new(None) };
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn setup(
    p: &StarkElectionParams,
    vk: &Arc<CspVk>,
    extras: Option<&LevelExtras>,
) -> Result<Setup, String> {
    let statement = Statement::new(p, Some(vk), extras).map_err(err)?;
    let pd =
        stark::setup(&PublicConfig::new(), &statement.tables, &statement.heights).map_err(err)?;
    Ok(Setup { statement, pd })
}

/// The cached election of `params`, keyed by its digest, or a new one replacing it.
fn election(params: StarkElectionParams) -> Result<(Rc<Election>, bool), String> {
    let digest = params.digest();
    let hit = ELECTION.with_borrow(|c| c.clone().filter(|e| e.digest == digest));
    if let Some(e) = hit {
        return Ok((e, true));
    }
    let vk = Arc::new(CspVk::new(&params.csp_pk).map_err(err)?);
    let setup = (per_election(params.level))
        .then(|| setup(&params, &vk, None))
        .transpose()?;
    let e = Rc::new(Election {
        digest,
        params,
        vk,
        setup,
    });
    ELECTION.with_borrow_mut(|c| *c = Some(e.clone()));
    Ok((e, false))
}

/// The prover of [`prove_bytes`] with a phase clock; `now` returns milliseconds from any origin.
/// It follows `ElectionCircuit::prove`, split into phases.
pub fn prove_timed(
    policy: &[u8],
    package: &[u8],
    witness: &[u8],
    credential: &[u8],
    now: &dyn Fn() -> f64,
) -> Result<(Vec<u8>, Timings), String> {
    let t0 = now();
    let params = StarkElectionParams::decode(policy).map_err(|e| format!("policy: {e}"))?;
    let pkg = parse_package(&params.wardens, package).map_err(|e| format!("package: {e}"))?;
    let w = decode_witness(witness).map_err(|e| format!("witness: {e}"))?;
    let cred = Credential::from_bytes(credential).map_err(|e| format!("credential: {e}"))?;
    let t1 = now();
    let (e, cached) = election(params)?;
    let p = &e.params;
    let t2 = now();

    if pkg.election_id != p.wardens.election_id {
        return Err("package is for another election".into());
    }
    let weight = (cred.verify(&p.csp_pk, &pkg.election_id, &pkg.voter_id))
        .map_err(|e| format!("credential: {e}"))?;
    if weight > p.max_weight {
        return Err("credential weight above the policy's max_weight".into());
    }
    let digest = credential_digest(&pkg.election_id, &pkg.voter_id, weight);
    let mldsa = verify_with_witness(&e.vk, &credential_message(&digest), &cred.signature)
        .map_err(|e| format!("credential signature: {e}"))?;
    let extras = LevelExtras::from_witness(p.level, &mldsa, weight);
    let t3 = now();
    let owned;
    let s = match &e.setup {
        Some(s) => s,
        None => {
            owned = setup(p, &e.vk, extras.as_ref())?;
            &owned
        }
    };
    let st = &s.statement;
    let t4 = now();
    let bw = (BallotWitness::new(p, st, &pkg, &w, weight).map_err(err)?)
        .with_credential(Box::new(mldsa));
    drop(w);
    let t5 = now();
    // Only T_tmss has public values (F6).
    let pv = public_values(p, &pkg, extras.as_ref().and_then(|x| x.weight)).map_err(err)?;
    let pvs: Vec<Vec<Val>> = (st.tables.iter())
        .map(|t| match t {
            Table::Tmss(_) => pv.iter().map(|&x| Val::from_u64(x)).collect(),
            _ => vec![],
        })
        .collect();
    let rho = RingValues::from_os(st.tables.len()).map_err(err)?;
    let traces = bw.traces(st, &rho).map_err(err)?;
    drop(bw);
    let t6 = now();
    let cfg = ProverConfig::from_os().map_err(err)?;
    let proof = stark::prove(&cfg, &s.pd, &st.tables, &traces.0, &pvs).map_err(err)?;
    drop(traces);
    let extras = (extras.map(|x| x.encode(p.level)))
        .map(|x| x.ok_or("public extras missing at this level"))
        .transpose()?;
    let bytes = encode_proof(&proof, extras.as_deref()).map_err(err)?;
    let t7 = now();

    let shape = p.packing();
    Ok((
        bytes,
        Timings {
            level: p.level.as_u8(),
            nu: p.wardens.nu,
            theta: p.wardens.theta,
            fields: p.mode.num_fields,
            lanes: shape.lanes,
            cached,
            decode_ms: t1 - t0,
            election_ms: t2 - t1,
            witness_ms: (t3 - t2) + (t5 - t4),
            setup_ms: t4 - t3,
            trace_ms: t6 - t5,
            prove_ms: t7 - t6,
        },
    ))
}

/// Native-testable core of [`prove`]: proof bytes of the package, or why there are none (the
/// message carries no witness data).
pub fn prove_bytes(
    policy: &[u8],
    package: &[u8],
    witness: &[u8],
    credential: &[u8],
) -> Result<Vec<u8>, String> {
    prove_timed(policy, package, witness, credential, &|| 0.0).map(|(bytes, _)| bytes)
}

#[cfg(target_arch = "wasm32")]
mod web {
    use wasm_bindgen::prelude::*;

    /// Proves the package (policy, package, witness and credential bytes) with OS entropy from
    /// `crypto.getRandomValues`.
    #[wasm_bindgen]
    pub fn prove(
        policy: &[u8],
        package: &[u8],
        witness: &[u8],
        credential: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        super::prove_bytes(policy, package, witness, credential).map_err(|e| JsError::new(&e))
    }

    #[wasm_bindgen(getter_with_clone)]
    pub struct TimedProof {
        pub proof: Vec<u8>,
        /// [`super::Timings::json`].
        pub timings: String,
    }

    /// [`prove`] with phase timings from the JS clock `now` (e.g. `performance.now`).
    #[wasm_bindgen]
    pub fn prove_timed(
        policy: &[u8],
        package: &[u8],
        witness: &[u8],
        credential: &[u8],
        now: &js_sys::Function,
    ) -> Result<TimedProof, JsError> {
        let clock = || {
            (now.call0(&JsValue::NULL).ok())
                .and_then(|v| v.as_f64())
                .unwrap_or(f64::NAN)
        };
        let (proof, t) = super::prove_timed(policy, package, witness, credential, &clock)
            .map_err(|e| JsError::new(&e))?;
        let timings = t.json(proof.len());
        Ok(TimedProof { proof, timings })
    }
}

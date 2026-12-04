//! Browser ballot prover (audit F13): `prove(policy, package, witness, credential)` returns the
//! proof bytes `ElectionCircuit::verify` accepts. The package is built natively; building it in
//! WASM is a follow-up. `scripts/wasm-bench.sh` times it in Node and natively.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;

use ballot::params::{Level, StarkElectionParams};
use ballot::witness::decode_witness;
use circuit::circuit::ElectionCircuit;
use circuit::config::ProverConfig;
use csp::Credential;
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

struct Election {
    digest: [u8; 32],
    circuit: ElectionCircuit,
}

thread_local! {
    static ELECTION: RefCell<Option<Rc<Election>>> = const { RefCell::new(None) };
}

/// The cached circuit of `params`, keyed by its digest, or a new one replacing it.
fn election(params: StarkElectionParams) -> Result<(Rc<Election>, bool), String> {
    let digest = params.digest();
    let hit = ELECTION.with_borrow(|c| c.clone().filter(|e| e.digest == digest));
    if let Some(e) = hit {
        return Ok((e, true));
    }
    let circuit = ElectionCircuit::new(params).map_err(|e| e.to_string())?;
    let e = Rc::new(Election { digest, circuit });
    ELECTION.with_borrow_mut(|c| *c = Some(e.clone()));
    Ok((e, false))
}

/// The prover of [`prove_bytes`] with a phase clock; `now` returns milliseconds from any origin.
/// Proving is `ElectionCircuit::prove_timed`; this adds input decoding and the election cache.
pub fn prove_timed(
    policy: &[u8],
    package: &[u8],
    witness: &[u8],
    credential: &[u8],
    now: &dyn Fn() -> f64,
) -> Result<(Vec<u8>, Timings), String> {
    let t0 = now();
    let params = StarkElectionParams::decode(policy).map_err(|e| format!("policy: {e}"))?;
    // L1 and L2 publish credential data (L2 the weight); policy bytes must not choose that.
    if params.level != Level::L0 && !cfg!(feature = "fallback-levels") {
        return Err("policy: this prover only proves level L0".into());
    }
    let pkg = parse_package(&params.wardens, package).map_err(|e| format!("package: {e}"))?;
    let w = decode_witness(witness).map_err(|e| format!("witness: {e}"))?;
    let cred = Credential::from_bytes(credential).map_err(|e| format!("credential: {e}"))?;
    let cfg = ProverConfig::from_os().map_err(|e| e.to_string())?;
    let t1 = now();
    let (e, cached) = election(params)?;
    let t2 = now();
    let c = &e.circuit;
    let (bytes, ph) = (c.prove_timed(&cfg, &pkg, &w, &cred, now)).map_err(|e| e.to_string())?;
    drop(w);

    let p = c.params();
    Ok((
        bytes,
        Timings {
            level: p.level.as_u8(),
            nu: p.wardens.nu,
            theta: p.wardens.theta,
            fields: p.mode.num_fields,
            lanes: p.packing().lanes,
            cached,
            decode_ms: t1 - t0,
            election_ms: t2 - t1,
            setup_ms: ph.setup_ms,
            witness_ms: ph.witness_ms,
            trace_ms: ph.trace_ms,
            prove_ms: ph.prove_ms,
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

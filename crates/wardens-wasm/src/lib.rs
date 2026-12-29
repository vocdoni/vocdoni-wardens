//! Browser ballot prover: `prove(policy, package, witness, weight)` returns the proof
//! bytes `ElectionCircuit::verify` accepts for the voter's `weight`: its census weight (from the
//! organizer or the census list) or, in CSP mode, its credential's, the one the package binds.
//! The package is the full form the voter built; the proof is over its public form, derived
//! here (SPEC.md "Ballot package"). The package is built natively; building it in WASM is
//! a follow-up. `scripts/wasm-bench.sh` times it in Node and natively; `lattice_kat` runs the
//! lattice and package known answers (`node kat.mjs`).
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;

use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::witness::decode_witness;
use wardens_circuit::circuit::ElectionCircuit;
use wardens_circuit::config::ProverConfig;
use wardens_protocol::package::parse_full_package;
use zeroize::Zeroize;

/// Milliseconds per phase of one proof, and the shape it was proved at.
#[derive(Clone, Debug, Default)]
pub struct Timings {
    pub nu: u8,
    pub theta: u8,
    pub fields: u8,
    pub lanes: u8,
    /// Whether the per-election state came from the cache (a warm call).
    pub cached: bool,
    /// Decoding the policy and the package.
    pub decode_ms: f64,
    /// Per-election state: the statement setup.
    pub election_ms: f64,
    /// Per-ballot setup; zero, the setup is per election.
    pub setup_ms: f64,
    /// Witness decoding with the sampler (`r` from the seeds), weight range and the commitment
    /// check of every warden.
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
            "{{\"nu\":{},\"theta\":{},\"n\":{},\"L\":{},\"cached\":{},\
             \"decode_ms\":{:.1},\"election_ms\":{:.1},\"setup_ms\":{:.1},\"witness_ms\":{:.1},\
             \"trace_ms\":{:.1},\"tracegen_ms\":{:.1},\"prove_ms\":{:.1},\
             \"tracegen_prove_ms\":{:.1},\"total_ms\":{:.1},\"proof_bytes\":{}}}",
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
    weight: u64,
    now: &dyn Fn() -> f64,
) -> Result<(Vec<u8>, Timings), String> {
    let t0 = now();
    let params = StarkElectionParams::decode(policy).map_err(|e| format!("policy: {e}"))?;
    let pkg = parse_full_package(&params.wardens, package)
        .map_err(|e| format!("package: {e}"))?
        .package;
    if weight != pkg.weight {
        return Err(format!(
            "weight {weight} is not the package's weight {}",
            pkg.weight
        ));
    }
    let cfg = ProverConfig::from_os().map_err(|e| e.to_string())?;
    let t1 = now();
    let w = decode_witness(witness).map_err(|e| format!("witness: {e}"))?;
    let sample_ms = now() - t1;
    let t_election = now();
    let (e, cached) = election(params)?;
    let t2 = now();
    let c = &e.circuit;
    let (bytes, ph) = (c.prove_timed(&cfg, &pkg, &w, weight, now)).map_err(|e| e.to_string())?;
    drop(w);

    let p = c.params();
    Ok((
        bytes,
        Timings {
            nu: p.wardens.nu,
            theta: p.wardens.theta,
            fields: p.mode.num_fields,
            lanes: p.packing().lanes,
            cached,
            decode_ms: t1 - t0,
            election_ms: t2 - t_election,
            setup_ms: ph.setup_ms,
            witness_ms: sample_ms + ph.witness_ms,
            trace_ms: ph.trace_ms,
            prove_ms: ph.prove_ms,
        },
    ))
}

/// [`prove_bytes`], then zeroes `witness` whatever the outcome. The browser entry points pass
/// the witness as `&mut [u8]`, so wasm-bindgen copies the zeroes back to the caller's array and
/// the copy in linear memory is cleared before it is freed.
pub fn prove_bytes_wiping(
    policy: &[u8],
    package: &[u8],
    witness: &mut [u8],
    weight: u64,
) -> Result<Vec<u8>, String> {
    let res = prove_bytes(policy, package, witness, weight);
    witness.zeroize();
    res
}

/// [`prove_timed`], then zeroes `witness` as [`prove_bytes_wiping`] does.
pub fn prove_timed_wiping(
    policy: &[u8],
    package: &[u8],
    witness: &mut [u8],
    weight: u64,
    now: &dyn Fn() -> f64,
) -> Result<(Vec<u8>, Timings), String> {
    let res = prove_timed(policy, package, witness, weight, now);
    witness.zeroize();
    res
}

/// `"ok"`, or the name of the first failing known answer: the lattice module's
/// (`lattice::kat::check`), then the package bytes' (`package::kat_check`).
pub fn lattice_kat() -> String {
    wardens_protocol::crypto::lattice::kat::check()
        .and_then(|()| wardens_protocol::package::kat_check())
        .map_or_else(str::to_owned, |()| "ok".to_owned())
}

/// Native-testable core of [`prove`]: proof bytes of the package, or why there are none (the
/// message carries no witness data).
pub fn prove_bytes(
    policy: &[u8],
    package: &[u8],
    witness: &[u8],
    weight: u64,
) -> Result<Vec<u8>, String> {
    prove_timed(policy, package, witness, weight, &|| 0.0).map(|(bytes, _)| bytes)
}

#[cfg(target_arch = "wasm32")]
mod web {
    use wasm_bindgen::prelude::*;

    /// Proves the package (policy, package and witness bytes) for the eligibility `weight` (a
    /// BigInt), which must be the package's, with OS entropy from `crypto.getRandomValues`.
    /// Zeroes the caller's `witness` array; the prover's own buffers are freed uncleared.
    #[wasm_bindgen]
    pub fn prove(
        policy: &[u8],
        package: &[u8],
        witness: &mut [u8],
        weight: u64,
    ) -> Result<Vec<u8>, JsError> {
        super::prove_bytes_wiping(policy, package, witness, weight).map_err(|e| JsError::new(&e))
    }

    /// [`super::lattice_kat`] under wasm32: `"ok"` or the first failing known answer.
    #[wasm_bindgen]
    pub fn lattice_kat() -> String {
        super::lattice_kat()
    }

    /// Bytes of WASM linear memory; it only grows, so the value after a call is the peak so far.
    /// In `f64`: 65,536 pages of 64 KiB is 4 GiB, which overflows a wasm32 `usize`.
    #[wasm_bindgen]
    pub fn memory_bytes() -> f64 {
        core::arch::wasm32::memory_size::<0>() as f64 * 65536.0
    }

    #[wasm_bindgen(getter_with_clone)]
    pub struct TimedProof {
        pub proof: Vec<u8>,
        /// [`super::Timings::json`].
        pub timings: String,
    }

    /// [`prove`] with phase timings from the JS clock `now` (e.g. `performance.now`); zeroes
    /// `witness` too.
    #[wasm_bindgen]
    pub fn prove_timed(
        policy: &[u8],
        package: &[u8],
        witness: &mut [u8],
        weight: u64,
        now: &js_sys::Function,
    ) -> Result<TimedProof, JsError> {
        let clock = || {
            (now.call0(&JsValue::NULL).ok())
                .and_then(|v| v.as_f64())
                .unwrap_or(f64::NAN)
        };
        let (proof, t) = super::prove_timed_wiping(policy, package, witness, weight, &clock)
            .map_err(|e| JsError::new(&e))?;
        let timings = t.json(proof.len());
        Ok(TimedProof { proof, timings })
    }
}

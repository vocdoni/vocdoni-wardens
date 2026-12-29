//! What this build speaks: protocol versions, caps, routes and error names (`versions`), its
//! known-answer self test, and the instance's memory size.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::Serialize;
use serde::de::DeserializeOwned;
use wardens_ballot::params::{MAX_POLICY_LEN, POLICY_VERSION, PROOF_SUITE};
use wardens_protocol::credential::CREDENTIAL_LEN;
use wardens_protocol::crypto::{USER_PK_LEN, USER_SIG_LEN};
use wardens_protocol::package::{CLOCK_SKEW, ENVELOPE_VERSION, PACKAGE_VERSION};
use wardens_protocol::params::{
    MAX_CENSUS, MAX_CENSUS_WEIGHT, MAX_ELECTION_DURATION, MAX_FIELDS, MAX_NU, MAX_TALLY_DEADLINE,
    PARAMS_VERSION,
};
use wardens_protocol::wire::{
    self, AdmissionError, ErrorCode, MAX_BATCH_BYTES, MAX_BATCH_PACKAGES, MAX_BODY_BYTES,
    MAX_COMPLAINT_PROOF_BYTES, MAX_PROOF_BYTES, PROTOCOL_VERSION, routes,
};

use crate::errors::{Error, json};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Versions {
    protocol_version: u16,
    params_version: u8,
    package_version: u8,
    envelope_version: u8,
    policy_version: u8,
    proof_suite: String,
    clock_skew: u64,
    caps: Caps,
    routes: Routes,
    error_codes: Vec<String>,
    admission_errors: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Caps {
    max_body_bytes: usize,
    max_batch_packages: u32,
    max_batch_bytes: usize,
    max_proof_bytes: usize,
    max_complaint_proof_bytes: usize,
    max_policy_bytes: usize,
    max_nu: u8,
    max_fields: u8,
    max_census: u32,
    /// A weight: a decimal string, as every protocol u64 that may pass 2^53.
    max_census_weight: String,
    max_election_duration: u64,
    max_tally_deadline: u64,
    user_pk_len: usize,
    user_sig_len: usize,
    credential_len: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Routes {
    health: &'static str,
    elections: &'static str,
    election: &'static str,
    census: &'static str,
    batches: &'static str,
    batch: &'static str,
    batch_packages: &'static str,
    batch_digests: &'static str,
    queue: &'static str,
    close: &'static str,
    log: &'static str,
    manifest: &'static str,
    exclusions: &'static str,
    result: &'static str,
    freeze: &'static str,
    sums: &'static str,
    counted: &'static str,
    complaint: &'static str,
    ready: &'static str,
    ready_status: &'static str,
    package: &'static str,
    extend: &'static str,
    policy: &'static str,
    wardens: &'static str,
    body: &'static str,
}

/// The versions, caps, `/v1` route templates and the variant names of `ErrorCode` and
/// `AdmissionError` this build was compiled with, as JSON.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn versions() -> Result<String, Error> {
    json(&Versions {
        protocol_version: PROTOCOL_VERSION,
        params_version: PARAMS_VERSION,
        package_version: PACKAGE_VERSION,
        envelope_version: ENVELOPE_VERSION,
        policy_version: POLICY_VERSION,
        proof_suite: hex::encode(PROOF_SUITE),
        clock_skew: CLOCK_SKEW,
        caps: Caps {
            max_body_bytes: MAX_BODY_BYTES,
            max_batch_packages: MAX_BATCH_PACKAGES,
            max_batch_bytes: MAX_BATCH_BYTES,
            max_proof_bytes: MAX_PROOF_BYTES,
            max_complaint_proof_bytes: MAX_COMPLAINT_PROOF_BYTES,
            max_policy_bytes: MAX_POLICY_LEN,
            max_nu: MAX_NU,
            max_fields: MAX_FIELDS,
            max_census: MAX_CENSUS,
            max_census_weight: MAX_CENSUS_WEIGHT.to_string(),
            max_election_duration: MAX_ELECTION_DURATION,
            max_tally_deadline: MAX_TALLY_DEADLINE,
            user_pk_len: USER_PK_LEN,
            user_sig_len: USER_SIG_LEN,
            credential_len: CREDENTIAL_LEN,
        },
        routes: Routes {
            health: routes::HEALTH,
            elections: routes::ELECTIONS,
            election: routes::ELECTION,
            census: routes::CENSUS,
            batches: routes::BATCHES,
            batch: routes::BATCH,
            batch_packages: routes::BATCH_PACKAGES,
            batch_digests: routes::BATCH_DIGESTS,
            queue: routes::QUEUE,
            close: routes::CLOSE,
            log: routes::LOG,
            manifest: routes::MANIFEST,
            exclusions: routes::EXCLUSIONS,
            result: routes::RESULT,
            freeze: routes::FREEZE,
            sums: routes::SUMS,
            counted: routes::COUNTED,
            complaint: routes::COMPLAINT,
            ready: routes::READY,
            ready_status: routes::READY_STATUS,
            package: routes::PACKAGE,
            extend: routes::EXTEND,
            policy: routes::POLICY,
            wardens: routes::WARDENS,
            body: routes::BODY,
        },
        error_codes: variant_names::<ErrorCode>(),
        admission_errors: variant_names::<AdmissionError>(),
    })
}

/// Every variant's serde name, in postcard index order: decoded from its index alone, or with a
/// zero u64 field (`CastAtBehind`). A variant added to the protocol shows up here unaided.
fn variant_names<T: DeserializeOwned + Serialize>() -> Vec<String> {
    (0u8..0x80)
        .map_while(|i| {
            let v: T = wire::decode(&[i]).or_else(|_| wire::decode(&[i, 0])).ok()?;
            variant_name(&v)
        })
        .collect()
}

/// The serde name of an enum value: a unit variant's string, or a struct variant's one key.
pub(crate) fn variant_name<T: Serialize>(v: &T) -> Option<String> {
    match serde_json::to_value(v).ok()? {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Object(m) => m.keys().next().cloned(),
        _ => None,
    }
}

/// `"ok"`, or the name of the first known answer that fails: the lattice module's, then the
/// package bytes' (`wardens-wasm` `lattice_kat`).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn self_test() -> String {
    wardens_protocol::crypto::lattice::kat::check()
        .and_then(|()| wardens_protocol::package::kat_check())
        .map_or_else(str::to_owned, |()| "ok".to_owned())
}

/// Bytes of this instance's linear memory (pages of 64 KiB).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn memory_bytes() -> f64 {
    (core::arch::wasm32::memory_size(0) as f64) * 65536.0
}

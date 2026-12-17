//! Verifies what the TypeScript SDK produced with randomness (SDK spec §11, conformance 3). The
//! suite writes four files to the directory given (default `<target>/sdk-conformance`); a missing
//! or empty one fails, so a skipped suite cannot pass. Formats, each a JSON array:
//! - `keys.json`: `{ pkHex, seedHex?, tag, bodyHex, signatureHex }`
//! - `prepared.json`: `{ shape, organizerPkHex, now, trustedList, paramsHex, censusHex,
//!   policyHex|null, describe? }`
//! - `envelopes.json`: `{ shape, infoHex, trustedList, censusHex|null, policyHex|null,
//!   envelopeHex, pkgDigestHex }`
//! - `requests.json`: `{ electionId, envelopeHex, requestHex }`, the request the SDK built for
//!   that envelope.
use std::path::{Path, PathBuf};

use serde_json::Value;
use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::validator::StarkValidator;
use wardens_protocol::admission::{check_eligibility, check_envelope};
use wardens_protocol::package::{BallotEnvelope, PackageForm, full_pkg_digest};
use wardens_protocol::params::{Census, CensusEntry};
use wardens_protocol::tags::sig as st;
use wardens_protocol::wire::{SubmitBatch, decode, encode};
use wardens_sdk_wasm::{
    envelope_describe, key_from_seed, keyset_open, prepared_check, submit_request, trusted_parse,
    verify_signature,
};

type Res<T> = Result<T, String>;

fn field<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str().ok_or_else(|| format!("missing string {k}"))
}

fn bytes(v: &Value, k: &str) -> Res<Vec<u8>> {
    hex::decode(field(v, k)?).map_err(|e| format!("{k}: {e}"))
}

fn opt_bytes(v: &Value, k: &str) -> Res<Option<Vec<u8>>> {
    if v[k].is_null() {
        Ok(None)
    } else {
        bytes(v, k).map(Some)
    }
}

fn load(dir: &Path, name: &str) -> Res<Vec<Value>> {
    let text = std::fs::read_to_string(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
    match serde_json::from_str::<Value>(&text).map_err(|e| format!("{name}: {e}"))? {
        Value::Array(a) if !a.is_empty() => Ok(a),
        _ => Err(format!("{name}: a non-empty array expected")),
    }
}

fn check_keys(v: &Value) -> Res<()> {
    let pk = bytes(v, "pkHex")?;
    if let Some(seed) = opt_bytes(v, "seedHex")? {
        let key = key_from_seed(&mut seed.clone(), false).map_err(|e| e.to_string())?;
        if key.public_key().map_err(|e| e.to_string())? != pk {
            return Err("the seed does not give pkHex".into());
        }
    }
    let (tag, body, sig) = (
        field(v, "tag")?,
        bytes(v, "bodyHex")?,
        bytes(v, "signatureHex")?,
    );
    verify_signature(&pk, tag, &body, &sig).map_err(|e| e.to_string())
}

fn check_prepared(v: &Value) -> Res<()> {
    let trusted = trusted_parse(field(v, "trustedList")?).map_err(|e| e.to_string())?;
    let expected = v["describe"].as_str().map(str::to_owned);
    let now = v["now"].as_u64().ok_or("missing now")?;
    prepared_check(
        &bytes(v, "paramsHex")?,
        &bytes(v, "censusHex")?,
        opt_bytes(v, "policyHex")?,
        &bytes(v, "organizerPkHex")?,
        &trusted,
        now,
        expected,
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn check_envelopes(v: &Value) -> Res<()> {
    let trusted = trusted_parse(field(v, "trustedList")?).map_err(|e| e.to_string())?;
    let info = bytes(v, "infoHex")?;
    let id = {
        let i: wardens_protocol::wire::ElectionInfo = decode(&info).map_err(|e| e.to_string())?;
        hex::encode(i.params.election_id)
    };
    let ks =
        keyset_open(&info, &id, &trusted, true, false, None, None).map_err(|e| e.to_string())?;
    let raw = bytes(v, "envelopeHex")?;
    let env: BallotEnvelope = decode(&raw).map_err(|e| e.to_string())?;
    let params = &ks.key_set().params;
    let digest = full_pkg_digest(params, &env.package).map_err(|e| e.to_string())?;
    if digest.as_slice() != bytes(v, "pkgDigestHex")?.as_slice() {
        return Err("full_pkg_digest differs from pkgDigestHex".into());
    }
    verify_signature(&env.voter_pk, st::BALLOT, &digest, &env.voter_sig)
        .map_err(|e| e.to_string())?;
    envelope_describe(&raw, &ks).map_err(|e| e.to_string())?;
    let census = opt_bytes(v, "censusHex")?
        .map(|b| decode::<Vec<CensusEntry>>(&b).map(Census::new))
        .transpose()
        .map_err(|e| e.to_string())?;
    match opt_bytes(v, "policyHex")? {
        None => check_eligibility(params, census.as_ref(), &env, PackageForm::Full)
            .map(|_| ())
            .map_err(|e| format!("{e:?}")),
        Some(policy) => {
            let validator = StarkValidator::new();
            validator
                .register(StarkElectionParams::decode(&policy).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            check_envelope(params, census.as_ref(), &validator, &env, PackageForm::Full)
                .map(|_| ())
                .map_err(|e| format!("{e:?}"))
        }
    }
}

/// The request's proof is random, so both sides are compared with validity_proof removed; the
/// original envelope's proof is verified by [`check_envelopes`].
fn check_requests(v: &Value) -> Res<()> {
    let id = field(v, "electionId")?;
    let e = |e: &dyn std::fmt::Display| e.to_string();
    let req: SubmitBatch = decode(&bytes(v, "requestHex")?).map_err(|x| e(&x))?;
    let mut env: BallotEnvelope = decode(&bytes(v, "envelopeHex")?).map_err(|x| e(&x))?;
    let [mut sent] =
        <[BallotEnvelope; 1]>::try_from(req.envelopes).map_err(|_| "one envelope expected")?;
    if hex::encode(req.election_id) != id {
        return Err("the request is for another election".into());
    }
    sent.validity_proof = None;
    env.validity_proof = None;
    let want = submit_request(id, &encode(&env).map_err(|x| e(&x))?).map_err(|x| e(&x))?;
    let got = encode(&SubmitBatch {
        election_id: req.election_id,
        envelopes: vec![sent],
    })
    .map_err(|x| e(&x))?;
    if got != want {
        return Err("the request differs from the Rust request after normalization".into());
    }
    Ok(())
}

fn run(dir: &Path) -> Res<usize> {
    type Check = fn(&Value) -> Res<()>;
    let files: [(&str, Check); 4] = [
        ("keys.json", check_keys),
        ("prepared.json", check_prepared),
        ("envelopes.json", check_envelopes),
        ("requests.json", check_requests),
    ];
    let mut n = 0;
    for (name, check) in files {
        for (i, v) in load(dir, name)?.iter().enumerate() {
            check(v).map_err(|e| format!("{name}[{i}]: {e}"))?;
            n += 1;
        }
    }
    Ok(n)
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
                || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"),
                PathBuf::from,
            );
            target.join("sdk-conformance")
        });
    match run(&dir) {
        Ok(n) => println!("check-js: {n} outputs verified in {}", dir.display()),
        Err(e) => {
            eprintln!("check-js: {e}");
            std::process::exit(1);
        }
    }
}

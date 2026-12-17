//! CSP exports (SDK spec §7, §9): the credential request for the CSP key's signer, the
//! 3,381-byte credential once signed, and its check against a CSP key, an election and a voter.
//! Signing only: conditions and one credential per identity are the `csp` crate's `Issuer`.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::Serialize;
use wardens_protocol::credential::{Credential, CspPublicKey};
use wardens_protocol::crypto::UserPublicKey;
use wardens_protocol::params::MAX_CENSUS_WEIGHT;
use wardens_protocol::{ElectionId, VoterId};
use wardens_sdk::flow;

use crate::errors::{Error, json};
use crate::keys::Purpose;
use crate::verify::parse_hex32;

fn ids(election_id_hex: &str, voter_id_hex: &str) -> Result<(ElectionId, VoterId), Error> {
    let eid = (parse_hex32(election_id_hex))
        .ok_or_else(|| Error::invalid("election_id", "32-byte hex expected"))?;
    let vid = (parse_hex32(voter_id_hex))
        .ok_or_else(|| Error::invalid("voter_id", "32-byte hex expected"))?;
    Ok((eid, vid))
}

fn csp_key(pk: &[u8]) -> Result<CspPublicKey, Error> {
    let pk = UserPublicKey::from_bytes(pk)
        .map_err(|_| Error::signer("bad_public_key", "a 1952-byte ML-DSA-65 key expected"))?;
    Ok(CspPublicKey::from_user_key(&pk))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SigningJson {
    purpose: Purpose,
    election_id: String,
    tag: &'static str,
    body: String,
    message: String,
}

/// The `csp-credential` request (a `SigningJson`) for the CSP key's signer: tag
/// `csp-credential` over `eid || voter_id || weight`, the weight in `1..=MAX_CENSUS_WEIGHT`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn credential_signing(
    election_id_hex: &str,
    voter_id_hex: &str,
    weight: u64,
) -> Result<String, Error> {
    let (eid, vid) = ids(election_id_hex, voter_id_hex)?;
    if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
        return Err(Error::invalid("weight", "outside 1..=MAX_CENSUS_WEIGHT"));
    }
    let s = flow::credential_signing(&eid, &vid, weight);
    json(&SigningJson {
        purpose: Purpose::CspCredential,
        election_id: hex::encode(eid),
        tag: s.tag,
        body: hex::encode(&s.body),
        message: hex::encode(wardens_protocol::crypto::signing_message(s.tag, &s.body)),
    })
}

/// The credential's bytes once `sig` is CSP key `csp_pk`'s signature of
/// [`credential_signing`]'s request; another signature is `signer` `bad_signature`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn credential_assemble(
    election_id_hex: &str,
    voter_id_hex: &str,
    weight: u64,
    sig: &[u8],
    csp_pk: &[u8],
) -> Result<Vec<u8>, Error> {
    let (eid, vid) = ids(election_id_hex, voter_id_hex)?;
    if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
        return Err(Error::invalid("weight", "outside 1..=MAX_CENSUS_WEIGHT"));
    }
    (csp_key(csp_pk)?.verify(&eid, &vid, weight, sig))
        .map_err(|e| Error::signer("bad_signature", e.to_string()))?;
    Ok(Credential {
        eid,
        voter_id: vid,
        weight,
        signature: sig.to_vec(),
    }
    .to_bytes())
}

/// The weight of `credential`, once it names this election and voter and CSP key `csp_pk`
/// signed it (`CspIssuer.verifyCredential`).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn credential_verify(
    credential: &[u8],
    csp_pk: &[u8],
    election_id_hex: &str,
    voter_id_hex: &str,
) -> Result<u64, Error> {
    let (eid, vid) = ids(election_id_hex, voter_id_hex)?;
    let key = csp_key(csp_pk)?;
    let c = Credential::from_bytes(credential)
        .map_err(|e| Error::invalid("credential", e.to_string()))?;
    (c.verify(&key, &eid, &vid)).map_err(|e| Error::invalid("credential", e.to_string()))
}

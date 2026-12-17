//! ML-DSA-65 keys held in the instance (`SecretKey` handles) and the signer contract of SDK spec
//! §2: `sign_request_check` derives what a request signs from its body, rebuilt with the
//! `wardens_sdk::flow` signing functions, and `SecretKey::sign_request` runs it before signing.
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;

use serde::{Deserialize, Serialize};
use wardens_protocol::ElectionId;
use wardens_protocol::credential::CREDENTIAL_TUPLE_LEN;
use wardens_protocol::crypto::{USER_PK_LEN, UserPublicKey, UserSigningKey, os_rng, random_bytes};
use wardens_protocol::package::{parse_package, pkg_digest};
use wardens_protocol::params::{
    ElectionParams, MAX_CENSUS_WEIGHT, compute_election_id, voter_id as voter_id_of,
};
use wardens_sdk::flow::{self, Signing};
use zeroize::{Zeroize, Zeroizing};

use crate::errors::{Error, json};
use crate::verify::parse_hex32;

/// What a request asks to sign (SDK spec §2 `SignRequest['purpose']`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    CreateElection,
    CloseElection,
    ExtendTallyDeadline,
    CspCredential,
    Ballot,
    /// A mail gate invitation list: `election_id || H("gate-invitations", ...)`, whose list the
    /// signer cannot see; the request builder is `gate_invitations_signing`.
    GateInvitations,
}

/// The JSON part of a request; `body`, `message` and the ballot's package and params are bytes.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestJson {
    purpose: Purpose,
    election_id: String,
    tag: String,
}

/// What [`sign_request_check`] derived from the signed body; u64 values as decimal strings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequestInfo {
    pub purpose: Purpose,
    pub election_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tally_deadline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voter_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cast_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkg_digest: Option<String>,
}

/// A checked request: what to sign, what it means, and the key it binds when it names one.
struct Checked {
    signing: Signing,
    info: SignRequestInfo,
    /// Create: the params' organizer key. Ballot: the package's voter id.
    binds: Option<Binding>,
}

enum Binding {
    Organizer(Vec<u8>),
    Voter([u8; 32]),
}

fn bad(detail: &str) -> Error {
    Error::signer("bad_request", detail)
}

/// The signer contract: the tag is the purpose's, `message` is `signing_message(tag, body)`, and
/// the body decodes for the purpose and belongs to `electionId`. A ballot also needs its public
/// package, whose digest is the body, and the params its header's election id must match.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn sign_request_check(
    request_json: &str,
    body: &[u8],
    message: &[u8],
    public_package: Option<Vec<u8>>,
    params: Option<Vec<u8>>,
) -> Result<String, Error> {
    let c = check(
        request_json,
        body,
        message,
        public_package.as_deref(),
        params.as_deref(),
    )?;
    json(&c.info)
}

fn check(
    request_json: &str,
    body: &[u8],
    message: &[u8],
    public_package: Option<&[u8]>,
    params: Option<&[u8]>,
) -> Result<Checked, Error> {
    let req: RequestJson =
        serde_json::from_str(request_json).map_err(|e| bad(&format!("request: {e}")))?;
    let id =
        parse_hex32(&req.election_id).ok_or_else(|| bad("electionId: 32-byte hex expected"))?;
    let mut info = SignRequestInfo {
        purpose: req.purpose,
        election_id: hex::encode(id),
        issued_at: None,
        tally_deadline: None,
        voter_id: None,
        weight: None,
        cast_at: None,
        pkg_digest: None,
    };
    let (signing, binds) = match req.purpose {
        Purpose::CreateElection => {
            let p = ElectionParams::decode_canonical(body)
                .map_err(|e| bad(&format!("body: params: {e}")))?;
            if p.election_id != id {
                return Err(bad("body: params of another election"));
            }
            let nonce_id = compute_election_id(&p.organizer_pk, &p.organizer_nonce);
            if nonce_id != p.election_id {
                return Err(bad(
                    "body: election id is not the organizer key's and nonce's",
                ));
            }
            (
                flow::create_signing(&p),
                Some(Binding::Organizer(p.organizer_pk)),
            )
        }
        Purpose::CloseElection => {
            let (eid, issued_at) = id_and_u64(body)?;
            info.issued_at = Some(issued_at.to_string());
            same_election(&eid, &id)?;
            (flow::close_signing(&eid, issued_at), None)
        }
        Purpose::ExtendTallyDeadline => {
            let (eid, deadline) = id_and_u64(body)?;
            info.tally_deadline = Some(deadline.to_string());
            same_election(&eid, &id)?;
            (flow::extend_signing(&eid, deadline), None)
        }
        Purpose::CspCredential => {
            let (eid, vid, weight) = credential_parts(body)?;
            same_election(&eid, &id)?;
            if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
                return Err(bad("body: weight out of range"));
            }
            info.voter_id = Some(hex::encode(vid));
            info.weight = Some(weight.to_string());
            (flow::credential_signing(&eid, &vid, weight), None)
        }
        Purpose::GateInvitations => {
            let (eid, digest) = body
                .split_first_chunk::<32>()
                .filter(|(_, d)| d.len() == 32)
                .ok_or_else(|| bad("body: 64 bytes expected"))?;
            same_election(eid, &id)?;
            let signing = Signing {
                tag: wardens_protocol::tags::sig::GATE_INVITATIONS,
                body: [eid.as_slice(), digest].concat(),
            };
            (signing, None)
        }
        Purpose::Ballot => {
            let params = params.ok_or_else(|| bad("ballot: params missing"))?;
            let p = ElectionParams::decode_canonical(params)
                .map_err(|e| bad(&format!("ballot: params: {e}")))?;
            if p.election_id != id {
                return Err(bad("ballot: params of another election"));
            }
            let public = public_package.ok_or_else(|| bad("ballot: public package missing"))?;
            let pkg =
                parse_package(&p, public).map_err(|e| bad(&format!("ballot: package: {e}")))?;
            let digest = pkg_digest(public);
            info.voter_id = Some(hex::encode(pkg.voter_id));
            info.weight = Some(pkg.weight.to_string());
            info.cast_at = Some(pkg.cast_at.to_string());
            info.pkg_digest = Some(hex::encode(digest));
            (
                flow::ballot_signing(&digest),
                Some(Binding::Voter(pkg.voter_id)),
            )
        }
    };
    if req.tag != signing.tag {
        return Err(bad("tag is not the purpose's"));
    }
    if body != signing.body.as_slice() {
        return Err(bad(match req.purpose {
            Purpose::Ballot => "body is not the public package's digest",
            _ => "body is not the canonical encoding of what it holds",
        }));
    }
    let expected = wardens_protocol::crypto::signing_message(signing.tag, &signing.body);
    if message != expected.as_slice() {
        return Err(bad("message is not signing_message(tag, body)"));
    }
    Ok(Checked {
        signing,
        info,
        binds,
    })
}

fn same_election(eid: &ElectionId, id: &ElectionId) -> Result<(), Error> {
    if eid != id {
        return Err(bad("body: of another election"));
    }
    Ok(())
}

/// `election_id || u64 LE`: the close and extend bodies.
fn id_and_u64(body: &[u8]) -> Result<(ElectionId, u64), Error> {
    let (eid, n) = body
        .split_first_chunk::<32>()
        .ok_or_else(|| bad("body: 40 bytes expected"))?;
    let n: [u8; 8] = n.try_into().map_err(|_| bad("body: 40 bytes expected"))?;
    Ok((*eid, u64::from_le_bytes(n)))
}

/// `eid || voter_id || weight u64 LE`.
fn credential_parts(body: &[u8]) -> Result<(ElectionId, [u8; 32], u64), Error> {
    let t: &[u8; CREDENTIAL_TUPLE_LEN] = body
        .try_into()
        .map_err(|_| bad("body: 72 bytes expected"))?;
    let (eid, rest) = t.split_first_chunk::<32>().ok_or_else(|| bad("body"))?;
    let (vid, w) = rest.split_first_chunk::<32>().ok_or_else(|| bad("body"))?;
    let w: [u8; 8] = w.try_into().map_err(|_| bad("body"))?;
    Ok((*eid, *vid, u64::from_le_bytes(w)))
}

/// An ML-DSA-65 key in the instance. Its seed is kept only when extractable; `destroy` and the
/// handle's `free` drop both, which zeroizes them.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct SecretKey {
    inner: Option<Inner>,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

struct Inner {
    sk: UserSigningKey,
    pk: UserPublicKey,
    seed: Option<Zeroizing<[u8; 32]>>,
}

impl SecretKey {
    fn from_seed(seed: Zeroizing<[u8; 32]>, extractable: bool) -> SecretKey {
        let sk = UserSigningKey::from_seed(&seed);
        let pk = sk.public_key();
        SecretKey {
            inner: Some(Inner {
                sk,
                pk,
                seed: extractable.then_some(seed),
            }),
        }
    }

    fn inner(&self) -> Result<&Inner, Error> {
        (self.inner.as_ref()).ok_or_else(|| Error::signer("destroyed", "the key was destroyed"))
    }

    /// The seed of an extractable key; `signer` `not_extractable` otherwise.
    pub fn seed(&self) -> Result<&Zeroizing<[u8; 32]>, Error> {
        (self.inner()?.seed.as_ref())
            .ok_or_else(|| Error::signer("not_extractable", "the key was created non-extractable"))
    }
}

/// A fresh key drawn from the OS CSPRNG inside the instance.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn key_generate(extractable: bool) -> SecretKey {
    SecretKey::from_seed(Zeroizing::new(random_bytes::<32>()), extractable)
}

/// The key of a 32-byte seed. `seed` is zeroed on success and on error (wasm-bindgen copies the
/// zeroes back to the caller's array).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn key_from_seed(seed: &mut [u8], extractable: bool) -> Result<SecretKey, Error> {
    let mut kept = Zeroizing::new([0u8; 32]);
    let ok = seed.len() == 32;
    if ok {
        kept.copy_from_slice(seed);
    }
    seed.zeroize();
    if !ok {
        return Err(Error::invalid("seed", "a 32-byte seed expected"));
    }
    Ok(SecretKey::from_seed(kept, extractable))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl SecretKey {
    /// The 1,952-byte verifying key.
    pub fn public_key(&self) -> Result<Vec<u8>, Error> {
        Ok(self.inner()?.pk.as_bytes().to_vec())
    }

    /// [`sign_request_check`], then: a create request must carry this key as the organizer's
    /// and a ballot this key's voter id. Returns the 3,309-byte signature of `message`.
    pub fn sign_request(
        &self,
        request_json: &str,
        body: &[u8],
        message: &[u8],
        public_package: Option<Vec<u8>>,
        params: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let k = self.inner()?;
        let c = check(
            request_json,
            body,
            message,
            public_package.as_deref(),
            params.as_deref(),
        )?;
        match c.binds {
            Some(Binding::Organizer(pk)) if pk != k.pk.as_bytes() => {
                return Err(bad("the params name another organizer key"));
            }
            Some(Binding::Voter(v)) if v != voter_id_of(k.pk.as_bytes()) => {
                return Err(bad("the package is of another voter"));
            }
            _ => {}
        }
        (c.signing.sign(&k.sk, &mut os_rng())).map_err(|e| Error::signer("rejected", e.to_string()))
    }

    /// Drops and zeroizes the key and its seed; later calls fail with `signer` `destroyed`.
    pub fn destroy(&mut self) {
        self.inner = None;
    }
}

/// `"vocdoni-wardens v1 " + tag || 0x00 || body`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn signing_message(tag: &str, body: &[u8]) -> Vec<u8> {
    wardens_protocol::crypto::signing_message(tag, body)
}

/// Checks `sig` by ML-DSA-65 key `pk` over `tag` and `body`.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn verify_signature(pk: &[u8], tag: &str, body: &[u8], sig: &[u8]) -> Result<(), Error> {
    let pk = public_key(pk)?;
    (pk.verify(tag, body, sig)).map_err(|e| Error::signer("bad_signature", e.to_string()))
}

/// `H("voter-id", pk)` of a 1,952-byte key, lowercase hex.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn voter_id(pk: &[u8]) -> Result<String, Error> {
    Ok(hex::encode(voter_id_of(public_key(pk)?.as_bytes())))
}

fn public_key(pk: &[u8]) -> Result<UserPublicKey, Error> {
    UserPublicKey::from_bytes(pk).map_err(|_| {
        Error::signer(
            "bad_public_key",
            format!("a {USER_PK_LEN}-byte ML-DSA-65 key expected"),
        )
    })
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl SecretKey {
    /// A copy of the seed, built straight from the kept one; the only export of a secret.
    pub fn export_seed(&self) -> Result<js_sys::Uint8Array, Error> {
        Ok(js_sys::Uint8Array::from(&self.seed()?[..]))
    }
}

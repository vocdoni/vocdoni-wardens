//! Known-answer vectors for credentials (AC3) and tag uniqueness (AC12).
use csp::CspSigningKey;
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_crypto::{USER_PK_LEN, UserSigningKey, h, signing_message};
use wardens_protocol::credential::{
    CREDENTIAL_LEN, CREDENTIAL_TUPLE_LEN, Credential, CredentialError, CspPublicKey,
    credential_tuple,
};
use wardens_protocol::params::MAX_CENSUS_WEIGHT;
use wardens_protocol::tags;

const CREDENTIAL_TAG: &str = tags::sig::CSP_CREDENTIAL;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/credential_v2.json"
);
const EID: [u8; 32] = [0x11; 32];
const VID: [u8; 32] = [0x22; 32];

fn seed() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn load() -> Value {
    let text = std::fs::read_to_string(PATH).expect("vector file");
    serde_json::from_str(&text).expect("vector json")
}

fn field(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().expect(name)).expect(name)
}

/// Writes the vector file. Run once with `--ignored` and commit the result.
#[test]
#[ignore]
fn regenerate_credential_vectors() {
    let seed = seed();
    let key = UserSigningKey::from_seed(&seed);
    let tuple = credential_tuple(&EID, &VID, 7);
    let signature = key
        .sign(CREDENTIAL_TAG, &tuple, &mut ChaCha20Rng::seed_from_u64(1))
        .unwrap();
    let credential = Credential {
        eid: EID,
        voter_id: VID,
        weight: 7,
        signature,
    };
    let max_tuple = credential_tuple(&EID, &VID, MAX_CENSUS_WEIGHT);
    let prehashed = Credential {
        signature: key
            .sign(
                CREDENTIAL_TAG,
                &h(CREDENTIAL_TAG, &[&tuple]),
                &mut ChaCha20Rng::seed_from_u64(2),
            )
            .unwrap(),
        ..credential.clone()
    };
    let v = json!({
        "seed": hex::encode(seed),
        "public_key": hex::encode(key.public_key().as_bytes()),
        "eid": hex::encode(EID),
        "voter_id": hex::encode(VID),
        "weight": 7,
        "weight_le": hex::encode(7u64.to_le_bytes()),
        "tuple": hex::encode(tuple),
        "message": hex::encode(signing_message(CREDENTIAL_TAG, &tuple)),
        "credential": hex::encode(credential.to_bytes()),
        "prehashed_credential": hex::encode(prehashed.to_bytes()),
        "max_weight_vector": {
            "weight": MAX_CENSUS_WEIGHT,
            "weight_le": hex::encode(MAX_CENSUS_WEIGHT.to_le_bytes()),
            "tuple": hex::encode(max_tuple),
            "message": hex::encode(signing_message(CREDENTIAL_TAG, &max_tuple)),
        },
    });
    let mut text = serde_json::to_string_pretty(&v).unwrap();
    text.push('\n');
    std::fs::write(PATH, text).unwrap();
}

#[test]
fn credential_vector_matches() {
    let v = load();
    let seed: [u8; 32] = field(&v, "seed").try_into().unwrap();
    let eid: [u8; 32] = field(&v, "eid").try_into().unwrap();
    let vid: [u8; 32] = field(&v, "voter_id").try_into().unwrap();
    let weight = v["weight"].as_u64().unwrap();
    assert_eq!(weight, 7);
    assert_eq!(field(&v, "weight_le"), weight.to_le_bytes());

    let pk_bytes = field(&v, "public_key");
    assert_eq!(pk_bytes.len(), USER_PK_LEN);
    let key = CspSigningKey::from_seed(&seed);
    assert_eq!(key.public_key().as_bytes().as_slice(), pk_bytes);
    let pk = CspPublicKey::from_bytes(&pk_bytes).unwrap();

    let tuple = credential_tuple(&eid, &vid, weight);
    assert_eq!(tuple.len(), CREDENTIAL_TUPLE_LEN);
    assert_eq!(field(&v, "tuple"), tuple);
    let message = field(&v, "message");
    assert_eq!(message.len(), 106);
    assert_eq!(message, signing_message(CREDENTIAL_TAG, &tuple));
    assert_eq!(&message[..34], b"vocdoni-wardens v1 csp-credential\0");
    assert_eq!(message[34..66], eid);
    assert_eq!(message[66..98], vid);
    assert_eq!(message[98..106], weight.to_le_bytes());

    let bytes = field(&v, "credential");
    assert_eq!(bytes.len(), CREDENTIAL_LEN);
    let c = Credential::from_bytes(&bytes).unwrap();
    assert_eq!(c.verify(&pk, &eid, &vid), Ok(weight));
    assert_eq!(c.to_bytes(), bytes);
}

#[test]
fn max_weight_vector_matches() {
    let v = load();
    let eid: [u8; 32] = field(&v, "eid").try_into().unwrap();
    let vid: [u8; 32] = field(&v, "voter_id").try_into().unwrap();
    let m = &v["max_weight_vector"];
    assert_eq!(m["weight"].as_u64(), Some(MAX_CENSUS_WEIGHT));
    assert_eq!(MAX_CENSUS_WEIGHT, 4_294_967_295);
    assert_eq!(field(m, "weight_le"), MAX_CENSUS_WEIGHT.to_le_bytes());
    assert_eq!(field(m, "weight_le"), [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    let tuple = credential_tuple(&eid, &vid, MAX_CENSUS_WEIGHT);
    assert_eq!(field(m, "tuple"), tuple);
    assert_eq!(field(m, "message"), signing_message(CREDENTIAL_TAG, &tuple));
}

/// A signature over a hash of the tuple instead of the tuple itself is refused.
#[test]
fn prehashed_vector_is_refused() {
    let v = load();
    let eid: [u8; 32] = field(&v, "eid").try_into().unwrap();
    let vid: [u8; 32] = field(&v, "voter_id").try_into().unwrap();
    let pk = CspPublicKey::from_bytes(&field(&v, "public_key")).unwrap();
    let c = Credential::from_bytes(&field(&v, "prehashed_credential")).unwrap();
    assert_eq!(c.weight, 7);
    assert_eq!(
        c.verify(&pk, &eid, &vid),
        Err(CredentialError::BadSignature)
    );
}

/// The credential and identity tags are protocol tags, unique among all of them.
#[test]
fn tags_are_unique_across_the_protocol() {
    for t in [tags::sig::CSP_CREDENTIAL, tags::hash::CSP_IDENTITY] {
        assert_eq!(tags::ALL.iter().filter(|x| **x == t).count(), 1, "{t}");
    }
    assert_eq!(CREDENTIAL_TAG, "csp-credential");
    assert_eq!(tags::hash::CSP_IDENTITY, "csp-identity");
}

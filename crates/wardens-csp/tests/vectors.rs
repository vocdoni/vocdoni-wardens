//! Known-answer vectors for credentials (AC3) and tag uniqueness (AC12).
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use serde_json::{Value, json};
use wardens_crypto::{USER_PK_LEN, UserSigningKey, signing_message};
use wardens_csp::{
    CREDENTIAL_LEN, CREDENTIAL_TAG, Credential, CspPublicKey, CspSigningKey, IDENTITY_TAG,
    MAX_WEIGHT, credential_digest,
};
use wardens_protocol::tags;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/credential_v1.json"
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
    let digest = credential_digest(&EID, &VID, 7);
    let signature = key
        .sign(CREDENTIAL_TAG, &digest, &mut ChaCha20Rng::seed_from_u64(1))
        .unwrap();
    let credential = Credential {
        eid: EID,
        voter_id: VID,
        weight: 7,
        signature,
    };
    let max_digest = credential_digest(&EID, &VID, MAX_WEIGHT);
    let v = json!({
        "seed": hex::encode(seed),
        "public_key": hex::encode(key.public_key().as_bytes()),
        "eid": hex::encode(EID),
        "voter_id": hex::encode(VID),
        "weight": 7,
        "weight_le": hex::encode(7u64.to_le_bytes()),
        "digest": hex::encode(digest),
        "message": hex::encode(signing_message(CREDENTIAL_TAG, &digest)),
        "credential": hex::encode(credential.to_bytes()),
        "max_weight_vector": {
            "weight": MAX_WEIGHT,
            "weight_le": hex::encode(MAX_WEIGHT.to_le_bytes()),
            "digest": hex::encode(max_digest),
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
    assert_eq!(key.public_key().as_bytes(), pk_bytes);
    let pk = CspPublicKey::from_bytes(&pk_bytes).unwrap();

    let digest = credential_digest(&eid, &vid, weight);
    assert_eq!(field(&v, "digest"), digest);
    let message = field(&v, "message");
    assert_eq!(message.len(), 66);
    assert_eq!(message, signing_message(CREDENTIAL_TAG, &digest));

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
    assert_eq!(m["weight"].as_u64(), Some(MAX_WEIGHT));
    assert_eq!(MAX_WEIGHT, 4_294_967_295);
    assert_eq!(field(m, "weight_le"), MAX_WEIGHT.to_le_bytes());
    assert_eq!(field(m, "weight_le"), [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    assert_eq!(
        field(m, "digest"),
        credential_digest(&eid, &vid, MAX_WEIGHT)
    );
}

#[test]
fn tags_are_unique_across_the_protocol() {
    let used = [
        tags::hash::ELECTION_ID,
        tags::hash::PARAMS,
        tags::hash::WARDEN_ID,
        tags::hash::VOTER_ID,
        tags::hash::CENSUS,
        tags::hash::SEED_COMMIT,
        tags::hash::SHARE_COMMIT,
        tags::hash::PKG_DIGEST,
        tags::hash::BATCH_DIGEST,
        tags::hash::KEY_SET_DIGEST,
        tags::hash::MANIFEST,
        tags::hash::EXCLUSION,
        tags::sig::CREATE,
        tags::sig::CLOSE,
        tags::sig::BALLOT,
        tags::sig::SESSION,
        tags::sig::KEY_CEREMONY,
        tags::sig::ACK,
        tags::sig::EXCLUSION_REPORT,
        tags::sig::ABSTAIN,
        tags::sig::PARTIAL,
    ];
    for t in used {
        assert_ne!(CREDENTIAL_TAG, t);
        assert_ne!(IDENTITY_TAG, t);
    }
    assert_ne!(CREDENTIAL_TAG, IDENTITY_TAG);
}

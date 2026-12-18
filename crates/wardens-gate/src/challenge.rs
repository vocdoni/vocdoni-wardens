//! ALTCHA-compatible proof of work (SPEC.md "Gate"): `challenge = SHA-256(salt || number)`,
//! `signature = HMAC-SHA-256(key, challenge)`, the expiry inside the salt. It slows automation;
//! it identifies nobody.
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::GateError;

/// How long a challenge may be solved and used, in seconds.
pub const CHALLENGE_TTL: u64 = 300;
pub const ALGORITHM: &str = "SHA-256";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub algorithm: String,
    pub challenge: String,
    pub maxnumber: u64,
    pub salt: String,
    pub signature: String,
}

/// The decoded `solution` of a request: the widget's base64 JSON.
#[derive(Deserialize)]
struct Payload {
    algorithm: String,
    challenge: String,
    number: u64,
    salt: String,
    signature: String,
    /// The ALTCHA widget adds its solving time; ignored.
    #[serde(default)]
    #[allow(dead_code)]
    took: Option<serde_json::Value>,
}

/// A solution that passed: its challenge (the replay key) and its expiry.
#[derive(Debug, PartialEq, Eq)]
pub struct Solved {
    pub challenge: String,
    pub expires: u64,
}

fn sha_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn mac(key: &[u8; 32], challenge: &str) -> Result<Vec<u8>, GateError> {
    let mut m = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| GateError::new(500, "internal", "hmac key"))?;
    m.update(challenge.as_bytes());
    Ok(m.finalize().into_bytes().to_vec())
}

/// A fresh challenge expiring `CHALLENGE_TTL` after `now`, its number uniform in `0..=max`.
pub fn issue<R: CryptoRng + ?Sized>(
    key: &[u8; 32],
    max: u64,
    now: u64,
    rng: &mut R,
) -> Result<Challenge, GateError> {
    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce);
    // The trailing `&` ends the salt: without it digits of the number could move into the expiry.
    let salt = format!("{}?expires={}&", hex::encode(nonce), now + CHALLENGE_TTL);
    let number = rng.next_u64() % max.saturating_add(1).max(1);
    let challenge = sha_hex(&format!("{salt}{number}"));
    Ok(Challenge {
        algorithm: ALGORITHM.into(),
        signature: hex::encode(mac(key, &challenge)?),
        challenge,
        maxnumber: max,
        salt,
    })
}

fn bad(message: &str) -> GateError {
    GateError::bad("bad_solution", message)
}

/// Checks a solution: our signature over the challenge, the hash of salt and number, and the
/// expiry. Consuming it (the replay check) is the store's.
pub fn verify(key: &[u8; 32], solution: &str, now: u64) -> Result<Solved, GateError> {
    if solution.len() > 4096 {
        return Err(bad("solution too long"));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(solution.trim())
        .map_err(|_| bad("solution is not base64"))?;
    let p: Payload = serde_json::from_slice(&raw).map_err(|_| bad("solution is not a payload"))?;
    if p.algorithm != ALGORITHM {
        return Err(bad("unknown algorithm"));
    }
    let sig = hex::decode(&p.signature).map_err(|_| bad("signature is not hex"))?;
    if !bool::from(mac(key, &p.challenge)?.ct_eq(&sig)) {
        return Err(bad("not a challenge of this gate"));
    }
    if sha_hex(&format!("{}{}", p.salt, p.number)) != p.challenge {
        return Err(bad("wrong number"));
    }
    let expires = p
        .salt
        .split_once("?expires=")
        .and_then(|(nonce, e)| (nonce.len() == 32).then_some(e))
        .and_then(|e| e.strip_suffix('&'))
        .filter(|e| !e.is_empty() && e.len() <= 12 && e.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|e| e.parse::<u64>().ok())
        .ok_or_else(|| bad("no expiry"))?;
    if expires <= now {
        return Err(GateError::bad("solution_expired", "the challenge expired"));
    }
    Ok(Solved {
        challenge: p.challenge,
        expires,
    })
}

/// Solves `c` by trying every number; tests and native clients.
pub fn solve(c: &Challenge) -> Option<String> {
    let number = (0..=c.maxnumber).find(|n| sha_hex(&format!("{}{n}", c.salt)) == c.challenge)?;
    let payload = serde_json::json!({
        "algorithm": c.algorithm, "challenge": c.challenge, "number": number,
        "salt": c.salt, "signature": c.signature,
    });
    Some(base64::engine::general_purpose::STANDARD.encode(payload.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> impl CryptoRng {
        wardens_crypto::os_rng()
    }

    #[test]
    fn the_largest_max_number_does_not_panic() {
        assert!(issue(&[7u8; 32], u64::MAX, 1_000, &mut rng()).is_ok());
    }

    #[test]
    fn only_this_gates_unexpired_challenges_with_the_right_number_pass() {
        let key = [7u8; 32];
        let c = issue(&key, 100, 1_000, &mut rng()).unwrap();
        let s = solve(&c).unwrap();
        assert_eq!(verify(&key, &s, 1_000).unwrap().challenge, c.challenge);
        assert_eq!(
            verify(&key, &s, 1_000 + CHALLENGE_TTL).unwrap_err().code,
            "solution_expired"
        );
        assert_eq!(
            verify(&[8u8; 32], &s, 1_000).unwrap_err().code,
            "bad_solution"
        );
        // Another number for the same challenge does not hash to it.
        let p: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(&s)
                .unwrap(),
        )
        .unwrap();
        let mut off = p.clone();
        off["number"] = (p["number"].as_u64().unwrap() + 1).into();
        let off = base64::engine::general_purpose::STANDARD.encode(off.to_string());
        assert_eq!(
            verify(&key, &off, 1_000).unwrap_err().message,
            "wrong number"
        );
    }

    #[test]
    fn digits_of_the_number_cannot_move_into_the_expiry() {
        let key = [7u8; 32];
        // A salt without the closing `&`: expiry 1300 and number 45, or expiry 13004 and number 5.
        let challenge = sha_hex("00112233445566778899aabbccddeeff?expires=130045");
        let payload = |salt: &str, number: u64| {
            let p = serde_json::json!({
                "algorithm": ALGORITHM, "challenge": challenge, "number": number, "salt": salt,
                "signature": hex::encode(mac(&key, &challenge).unwrap()),
            });
            base64::engine::general_purpose::STANDARD.encode(p.to_string())
        };
        for (salt, number) in [
            ("00112233445566778899aabbccddeeff?expires=1300", 45),
            ("00112233445566778899aabbccddeeff?expires=13004", 5),
        ] {
            let e = verify(&key, &payload(salt, number), 2_000).unwrap_err();
            assert_eq!(e.message, "no expiry", "{salt}");
        }
        assert!(
            issue(&key, 100, 1_000, &mut rng())
                .unwrap()
                .salt
                .ends_with('&')
        );
    }
}

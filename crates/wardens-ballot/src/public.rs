//! Public values layout of the T_tmss instance (spec F6, plan §Public values).
//!
//! One field element each: params_digest as 8 words; eid, voter_id, nonce as 32 bytes each;
//! `e_{i,l}` warden-major (`Package.e` order); `h_i` as 8 words per warden; at L2 the weight.
//! A word is the little-endian u32 of 4 consecutive bytes (BLAKE3 word order).
use wardens_protocol::package::Package;

use crate::params::{Level, StarkElectionParams};

/// Offset of the params_digest words.
pub const PV_PARAMS_DIGEST: usize = 0;
/// Offset of the eid bytes.
pub const PV_EID: usize = 8;
/// Offset of the voter_id bytes.
pub const PV_VOTER_ID: usize = 40;
/// Offset of the nonce bytes.
pub const PV_NONCE: usize = 72;
/// Offset of `e_{1,1}`.
pub const PV_E: usize = 104;

/// Why public values cannot be built from a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error("package is for another election")]
    WrongElection,
    #[error("package has the wrong number of e elements")]
    ECount,
    #[error("package has the wrong number of commitments")]
    HCount,
    #[error("weight missing, unexpected or out of range for the level")]
    Weight,
}

/// Offset of the `h_1` words.
pub fn pv_h(nu: usize, lanes: usize) -> usize {
    PV_E.saturating_add(nu.saturating_mul(lanes))
}

/// Offset of the L2 weight.
pub fn pv_weight(nu: usize, lanes: usize) -> usize {
    pv_h(nu, lanes).saturating_add(nu.saturating_mul(8))
}

/// `8 + 96 + ν·L + 8ν`, plus one at L2.
pub fn num_public_values(nu: usize, lanes: usize, level: Level) -> usize {
    pv_weight(nu, lanes).saturating_add(usize::from(level == Level::L2))
}

/// The 8 little-endian u32 words of 32 bytes.
pub fn words_le(bytes: &[u8; 32]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (o, c) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *o = u64::from(u32::from_le_bytes(*c));
    }
    out
}

/// Builds the public values from the parsed package and the verifier's own policy, never from
/// a proof. `weight_l2` is required at L2 (in `1..=max_weight`) and refused at other levels.
pub fn public_values(
    p: &StarkElectionParams,
    pkg: &Package,
    weight_l2: Option<u64>,
) -> Result<Vec<u64>, LayoutError> {
    let nu = usize::from(p.wardens.nu);
    let lanes = usize::from(p.packing().lanes);
    if pkg.election_id != p.wardens.election_id {
        return Err(LayoutError::WrongElection);
    }
    if pkg.e.len() != nu.saturating_mul(lanes) {
        return Err(LayoutError::ECount);
    }
    if pkg.h.len() != nu {
        return Err(LayoutError::HCount);
    }
    let weight = match (p.level, weight_l2) {
        (Level::L2, Some(w)) if (1..=p.max_weight).contains(&w) => Some(w),
        (Level::L2, _) | (_, Some(_)) => return Err(LayoutError::Weight),
        (_, None) => None,
    };
    let mut pv = Vec::with_capacity(num_public_values(nu, lanes, p.level));
    pv.extend(words_le(&p.digest()));
    for bytes in [&pkg.election_id, &pkg.voter_id, &pkg.nonce] {
        pv.extend(bytes.iter().map(|&b| u64::from(b)));
    }
    pv.extend(pkg.e.iter().map(|e| e.value()));
    for h in &pkg.h {
        pv.extend(words_le(h));
    }
    pv.extend(weight);
    Ok(pv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_offsets_for_nu5_l2() {
        assert_eq!(pv_h(5, 2), 114);
        assert_eq!(pv_weight(5, 2), 154);
        assert_eq!(num_public_values(5, 2, Level::L0), 154);
        assert_eq!(num_public_values(5, 2, Level::L1), 154);
        assert_eq!(num_public_values(5, 2, Level::L2), 155);
    }

    #[test]
    fn words_are_little_endian() {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&[1, 2, 3, 4]);
        b[28..].copy_from_slice(&[0xff; 4]);
        let w = words_le(&b);
        assert_eq!(w[0], 0x0403_0201);
        assert_eq!(w[7], 0xffff_ffff);
        assert_eq!(w[1..7], [0; 6]);
    }
}

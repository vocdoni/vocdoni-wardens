//! Public values layout of the T_tmss instance (spec F6, plan §Public values).
//!
//! One field element each: params_digest as 8 words; eid, voter_id, nonce as 32 bytes each;
//! ctx as 8 words; the package digest as 8 words; `e_{i,l}` warden-major (`Package.e` order);
//! `h_i` as 8 words per warden; the voter's census weight. A word is the little-endian u32 of 4
//! consecutive bytes.
use wardens_crypto::{CT_LEN, ballot_ctx};
use wardens_protocol::encoding::Writer;
use wardens_protocol::package::{HEADER_LEN, PACKAGE_VERSION, Package, pkg_digest};

use crate::params::StarkElectionParams;

/// Offset of the params_digest words.
pub const PV_PARAMS_DIGEST: usize = 0;
/// Offset of the eid bytes.
pub const PV_EID: usize = 8;
/// Offset of the voter_id bytes.
pub const PV_VOTER_ID: usize = 40;
/// Offset of the nonce bytes.
pub const PV_NONCE: usize = 72;
/// Offset of the ballot context words, `ballot_ctx(eid, voter_id, nonce)` (F10, F14).
pub const PV_CTX: usize = 104;
/// Offset of the words of `pkg_digest(package_bytes(pkg))`, the digest the hub computes. No
/// constraint reads them: only the transcript binds them, and with them the ciphertexts.
pub const PV_PKG_DIGEST: usize = 112;
/// Offset of `e_{1,1}`.
pub const PV_E: usize = 120;

/// Why public values cannot be built from a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error("package is for another election")]
    WrongElection,
    #[error("package has the wrong number of e elements")]
    ECount,
    #[error("package has the wrong number of commitments")]
    HCount,
    #[error("package has the wrong number of ciphertexts")]
    CtCount,
    #[error("weight outside [1, max_weight]")]
    Weight,
}

/// Offset of the `h_1` words.
pub fn pv_h(nu: usize, lanes: usize) -> usize {
    PV_E.saturating_add(nu.saturating_mul(lanes))
}

/// Offset of the census weight, `120 + ν·L + 8ν` (`TMSS-W`).
pub fn pv_weight(nu: usize, lanes: usize) -> usize {
    pv_h(nu, lanes).saturating_add(nu.saturating_mul(8))
}

/// `121 + ν·L + 8ν`.
pub fn num_public_values(nu: usize, lanes: usize) -> usize {
    pv_weight(nu, lanes).saturating_add(1)
}

/// The 8 little-endian u32 words of 32 bytes.
pub fn words_le(bytes: &[u8; 32]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (o, c) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *o = u64::from(u32::from_le_bytes(*c));
    }
    out
}

/// The wire bytes `parse_package` read `pkg` from: that parse is strict, so this is its inverse.
pub fn package_bytes(pkg: &Package) -> Vec<u8> {
    let len = HEADER_LEN
        .saturating_add(pkg.e.len().saturating_mul(8))
        .saturating_add(pkg.cts.len().saturating_mul(CT_LEN))
        .saturating_add(pkg.h.len().saturating_mul(32));
    let mut w = Writer::with_capacity(len);
    w.u8(PACKAGE_VERSION)
        .raw(&pkg.election_id)
        .raw(&pkg.voter_id)
        .raw(&pkg.nonce);
    for &e in &pkg.e {
        w.fp(e);
    }
    for ct in &pkg.cts {
        w.raw(ct.as_bytes());
    }
    for h in &pkg.h {
        w.raw(h);
    }
    w.finish()
}

/// Builds the public values from the parsed package, the voter's census weight and the
/// verifier's own policy, never from a proof; ctx is computed here, never taken from a caller.
/// The weight's range is checked here because no constraint checks it.
pub fn public_values(
    p: &StarkElectionParams,
    pkg: &Package,
    weight: u64,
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
    if pkg.cts.len() != nu {
        return Err(LayoutError::CtCount);
    }
    if weight == 0 || weight > p.max_weight {
        return Err(LayoutError::Weight);
    }
    let mut pv = Vec::with_capacity(num_public_values(nu, lanes));
    pv.extend(words_le(&p.digest()));
    for bytes in [&pkg.election_id, &pkg.voter_id, &pkg.nonce] {
        pv.extend(bytes.iter().map(|&b| u64::from(b)));
    }
    pv.extend(words_le(&ballot_ctx(
        &pkg.election_id,
        &pkg.voter_id,
        &pkg.nonce,
    )));
    pv.extend(words_le(&pkg_digest(&package_bytes(pkg))));
    pv.extend(pkg.e.iter().map(|e| e.value()));
    for h in &pkg.h {
        pv.extend(words_le(h));
    }
    pv.push(weight);
    Ok(pv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_offsets_for_nu5_l2() {
        assert_eq!(PV_CTX + 8, PV_PKG_DIGEST);
        assert_eq!(PV_PKG_DIGEST + 8, PV_E);
        assert_eq!(pv_h(5, 2), 130);
        assert_eq!(pv_weight(5, 2), 170);
        assert_eq!(num_public_values(5, 2), 171);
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

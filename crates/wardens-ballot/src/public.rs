//! Public values layout of the T_prod instance (circuit STATEMENT.md §Public values).
//!
//! One field element each: params_digest as 8 words; the package digest as 8 words; every
//! warden's `t0` in NTT form as in the package (warden, row, slot order); `t1_{i,l}`
//! warden-major; the voter's census weight. A word is the little-endian u32 of 4 consecutive
//! bytes.
use wardens_crypto::lattice::{Commitment, T0_LEN};
use wardens_protocol::encoding::Writer;
use wardens_protocol::package::{PACKAGE_VERSION, Package, PackageLayout, pkg_digest};

use crate::params::StarkElectionParams;

/// Offset of the params_digest words.
pub const PV_PARAMS_DIGEST: usize = 0;
/// Offset of the words of `pkg_digest` over the package bytes, the digest the hub computes.
/// No constraint reads them: only the transcript binds them, and with them the ciphertexts.
pub const PV_PKG_DIGEST: usize = 8;
/// Offset of `t0_1[0][0]`.
pub const PV_T0: usize = 16;

/// Why public values cannot be built from a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error("package is for another election")]
    WrongElection,
    #[error("package has the wrong number of ciphertexts")]
    CtCount,
    #[error("package has the wrong number or shape of commitments")]
    Commitments,
    #[error("weight outside [1, max_weight]")]
    Weight,
}

/// Offset of `t1_{1,0}`, `16 + 1280ν`.
pub fn pv_t1(nu: usize) -> usize {
    PV_T0.saturating_add(nu.saturating_mul(T0_LEN))
}

/// Offset of the census weight, `16 + 1280ν + νL` (`PROD-W`).
pub fn pv_weight(nu: usize, lanes: usize) -> usize {
    pv_t1(nu).saturating_add(nu.saturating_mul(lanes))
}

/// `17 + 1280ν + νL`.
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

/// The bytes `parse_package` read `pkg` from; that parse is strict, so this is its inverse.
fn encode(pkg: &Package, layout: &PackageLayout) -> Vec<u8> {
    let mut w = Writer::with_capacity(layout.len());
    w.u8(PACKAGE_VERSION)
        .raw(&pkg.election_id)
        .raw(&pkg.voter_id)
        .raw(&pkg.nonce);
    let mut slot = Vec::with_capacity(layout.slot_len());
    for (ct, c) in pkg.cts.iter().zip(&pkg.commitments) {
        slot.clear();
        slot.extend_from_slice(ct.as_bytes());
        c.write(&mut slot);
        w.raw(&slot);
    }
    w.finish()
}

/// Builds the public values from the parsed package, the voter's census weight and the
/// verifier's own policy, never from a proof. The weight's range is checked here because no
/// constraint checks it.
pub fn public_values(
    p: &StarkElectionParams,
    pkg: &Package,
    weight: u64,
) -> Result<Vec<u64>, LayoutError> {
    let layout = PackageLayout::new(&p.wardens);
    let (nu, lanes) = (layout.nu, usize::from(p.packing().lanes));
    if pkg.election_id != p.wardens.election_id {
        return Err(LayoutError::WrongElection);
    }
    if pkg.cts.len() != nu {
        return Err(LayoutError::CtCount);
    }
    let shaped = |c: &Commitment| c.t0.len() == T0_LEN && c.t1.len() == lanes;
    if pkg.commitments.len() != nu || !pkg.commitments.iter().all(shaped) || layout.nf != lanes {
        return Err(LayoutError::Commitments);
    }
    if weight == 0 || weight > p.max_weight {
        return Err(LayoutError::Weight);
    }
    let mut pv = Vec::with_capacity(num_public_values(nu, lanes));
    pv.extend(words_le(&p.digest()));
    pv.extend(words_le(&pkg_digest(&encode(pkg, &layout))));
    for c in &pkg.commitments {
        pv.extend(c.t0.iter().map(|x| x.value()));
    }
    for c in &pkg.commitments {
        pv.extend(c.t1.iter().map(|x| x.value()));
    }
    pv.push(weight);
    Ok(pv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_offsets_for_nu5_l2() {
        assert_eq!(PV_PARAMS_DIGEST + 8, PV_PKG_DIGEST);
        assert_eq!(PV_PKG_DIGEST + 8, PV_T0);
        assert_eq!(pv_t1(5), 16 + 5 * 1280);
        assert_eq!(pv_weight(5, 2), 6426);
        assert_eq!(num_public_values(5, 2), 6427);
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

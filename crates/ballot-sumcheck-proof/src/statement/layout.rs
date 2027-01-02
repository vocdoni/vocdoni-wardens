//! Witness-vector layout (STATEMENT.md "Witness vector"). Every block starts at a multiple of
//! its own power-of-two size, so a block's MLE is `w̃` with its prefix bits fixed to
//! constants. The layout is a pure function of the policy and the profile; it is shared by
//! prover and verifier.
//!
//! Bit-width helpers for `vlo`/`vhi`/`clo`/`chi` are reimplemented here, matching
//! `wardens_circuit::tables::ballot::{value_bits, cost_bits}` exactly, so the crate does not
//! depend on `wardens-circuit`.

use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_crypto::lattice::{D, RANK};

use crate::config::Profile;

/// Aligned block of entries: base offset in `w`, number of live entries, power-of-two length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub offset: usize,
    pub live: usize,
    pub len: usize,
}

/// Bits per field of `v - min` and of `max - v` (STATEMENT.md "Checks" §ZC-F). `max - min ≤ 1` takes
/// no bit column; `max - min = 2^b - 1` needs only the lower decomposition.
pub fn value_bits(mode: &BallotMode) -> (usize, usize) {
    let d = mode.max_value.saturating_sub(mode.min_value);
    let b = bitlen(d);
    match d {
        0 | 1 => (0, 0),
        _ if d.checked_add(1).is_some_and(u64::is_power_of_two) => (b, 0),
        _ => (b, b),
    }
}

/// Bits of `cost - min_sum` and of `limit - cost` (STATEMENT.md "Checks" §ZC-F).
pub fn cost_bits(mode: &BallotMode, max_weight: u64) -> usize {
    let limit = if mode.cost_from_weight {
        max_weight
    } else {
        mode.max_value_sum
    };
    bitlen(limit.saturating_sub(mode.min_value_sum))
}

fn bitlen(x: u64) -> usize {
    (u64::BITS - x.leading_zeros()) as usize
}

/// Uniform base entries past every block opened at a point: an opened value is one `K`
/// element, two base equations, which two uniform pads span (STATEMENT.md "Zero knowledge").
pub const PADS: usize = 2;
/// The most points `w` or `h` is opened at: the PCS point, ZC-G's and SC-SUM's two pair
/// points each, and ZC-T's for `h`.
pub const POINT_OPENINGS: usize = 7;

/// Smallest `2^k >= live`.
pub fn pow2_ceil(live: usize) -> usize {
    live.max(1).next_power_of_two()
}

/// Witness-vector layout for one policy and profile.
#[derive(Clone, Debug)]
pub struct Layout {
    pub profile: Profile,
    pub nu: usize,
    pub theta: usize,
    pub lanes: usize,
    pub n_fields: usize,
    pub unique: bool,
    pub lo_bits: usize,
    pub hi_bits: usize,
    pub cost_bits: usize,
    pub e: u8,
    /// `R` block: `18ν·256` live entries, the unpadded prefix of `w`.
    pub r: Block,
    pub a: Block,
    pub v: Block,
    pub vlo: Vec<Block>,
    pub vhi: Vec<Block>,
    pub p2: Option<Block>,
    pub p3: Option<Block>,
    pub dif: Option<Block>,
    pub inv: Option<Block>,
    pub s: Block,
    pub mu: Block,
    /// Mask block for the five Libra sumchecks (STATEMENT.md "Zero knowledge").
    pub g: Block,
    /// Aligned random pad block (STATEMENT.md "Zero knowledge"): queries plus PCS
    /// opening points fit inside it.
    pub padw: Block,
    /// `h`'s HT block in group space (`h` is indexed by pairs of `w` rows): offset
    /// `mu.offset / 2`, 512 groups with the 256 table entries live (STATEMENT.md "Checks").
    pub ht: Block,
    /// `h`'s random block in group space: `h` is indexed by pairs, so the block holds
    /// `pad_len / 2` groups, each a cell in both halves of `h`, `pad_len` uniform cells
    /// in all (STATEMENT.md "Zero knowledge").
    pub h_random: Block,
    pub n: usize,
}

impl Layout {
    /// Builds the layout from a validated policy. Returns `Err` if a mode option is unsupported
    /// or the pad cannot fit the profile's queries and opening points.
    pub fn new(p: &StarkElectionParams, profile: Profile) -> Result<Self, LayoutError> {
        // ZC-G's and SC-SUM's Libra masks have `5·(log N − 1) + 1` and `4·(log N − 1) + 1`
        // coefficients, and `log N` is only known once the blocks are placed: build with a
        // guess, rebuild with the real value when it was short (a larger G never shrinks N).
        let mut l_w = 17usize;
        loop {
            let lay = Self::build(p, profile, l_w)?;
            let log_n = lay.n.trailing_zeros() as usize;
            if log_n <= l_w {
                // The masks are written as K-pairs at `g.offset + k` and
                // `g.offset + g.len/2 + k` (`ballot::write_k_at`); every coefficient must
                // land inside G.
                if crate::statement::claims::widths_for(&lay, &p.mode).total > lay.g.len / 2 {
                    return Err(LayoutError::MaskSpace);
                }
                return Ok(lay);
            }
            l_w = log_n;
        }
    }

    /// The layout with the group sumchecks' masks sized for `log N = l_w` (`new` picks it).
    fn build(p: &StarkElectionParams, profile: Profile, l_w: usize) -> Result<Self, LayoutError> {
        let nu = usize::from(p.wardens.nu);
        let theta = usize::from(p.wardens.theta);
        let lanes = usize::from(p.packing().lanes);
        let n_fields = usize::from(p.mode.num_fields);
        let unique = p.mode.unique_values;
        let (lo_bits, hi_bits) = value_bits(&p.mode);
        let cb = cost_bits(&p.mode, p.max_weight);
        // Every block opened at a point needs `PADS` uniform entries past its live rows: an
        // opened value lies in K, two base equations, so one base pad leaves one equation on
        // the live cells (STATEMENT.md "Zero knowledge"). `ZK-PADS` off is the one-pad layout.
        let pads = if crate::groups::on("ZK-PADS") {
            PADS
        } else {
            1
        };
        let fb = bitlen(n_fields as u64 + pads as u64 - 1);
        let fb_len = 1usize << fb;

        let mut off = 0usize;
        let r_live = nu.saturating_mul(RANK).saturating_mul(D);
        // R is a plain prefix at offset 0, not rounded to a power of two: no claim opens it
        // as a whole (ZC-G and SC-SUM use its live-group prefix, the linear map its
        // 256-aligned sub-blocks), and rounding would double N at ν ∈ {9, …, 16}.
        let r_len = r_live;
        let r = Block {
            offset: off,
            live: r_live,
            len: r_len,
        };
        off = r.offset + r.len;

        let a_live = lanes.saturating_mul(theta.saturating_sub(1));
        let a_len = pow2_ceil(a_live.saturating_add(pads));
        off = align_up(off, a_len);
        let a = Block {
            offset: off,
            live: a_live,
            len: a_len,
        };
        off = a.offset + a.len;

        let v = place(&mut off, n_fields, fb_len);

        let mut vlo = Vec::with_capacity(lo_bits);
        for _ in 0..lo_bits {
            vlo.push(place(&mut off, n_fields, fb_len));
        }
        let mut vhi = Vec::with_capacity(hi_bits);
        for _ in 0..hi_bits {
            vhi.push(place(&mut off, n_fields, fb_len));
        }

        let p2 = if p.mode.cost_exponent >= 2 {
            Some(place(&mut off, n_fields, fb_len))
        } else {
            None
        };
        let p3 = if p.mode.cost_exponent == 3 {
            Some(place(&mut off, n_fields, fb_len))
        } else {
            None
        };

        let (dif, inv) = if unique {
            let pairs = n_fields.saturating_mul(n_fields.saturating_sub(1)) / 2;
            let plen = pow2_ceil(pairs.saturating_add(pads));
            (
                Some(place(&mut off, pairs, plen)),
                Some(place(&mut off, pairs, plen)),
            )
        } else {
            (None, None)
        };

        let s_live = 1usize.saturating_add(2usize.saturating_mul(cb));
        let s_len = pow2_ceil(s_live.saturating_add(pads));
        let s = Block {
            offset: {
                off = align_up(off, s_len);
                off
            },
            live: s_live,
            len: s_len,
        };
        off = s.offset + s.len;

        // MU: 256 live multiplicities in a 512-slot block on a 1024 boundary, the next 512
        // slots random: `h` is indexed by pairs of `w` rows, so its HT block (256 live
        // entries) is the 512-group block at `mu.offset / 2`, padded past its live entries.
        let mu_len = 512usize;
        let mu_live = 256usize;
        off = align_up(off, 2 * mu_len);
        let mu = Block {
            offset: off,
            live: mu_live,
            len: mu_len,
        };
        off = mu.offset + 2 * mu_len;
        let ht = Block {
            offset: mu.offset / 2,
            live: mu_live,
            len: mu_len,
        };

        // G: Σ_ZC (s · d + 1) K-elements stored as two base halves, each check at its round
        // degree (ZC-G at 5, the rest at 4); the pessimistic sum uses the full extent.
        let pb = if unique {
            bitlen(n_fields.saturating_mul(n_fields.saturating_sub(1)) as u64 / 2)
        } else {
            0
        };
        let sb = bitlen(s_len.saturating_sub(1) as u64);
        // One K-pair per Libra coefficient of the six sumchecks (`ballot::mask_widths`);
        // ZC-G and SC-SUM run over the `l_w − 1` group variables, ZC-T over 9.
        let zc_g_w = 5 * l_w.saturating_sub(1) + 1;
        let sum_w = 4 * l_w.saturating_sub(1) + 1;
        let g_live = 2 * (4 * fb + 1 + 4 * pb + 1 + 4 * sb + 1 + zc_g_w + sum_w + 4 * 9 + 1);
        // One pad row past the live mask coefficients: the block's σ claim is masked.
        let g_len = pow2_ceil(g_live.saturating_add(1));
        off = align_up(off, g_len);
        let g = Block {
            offset: off,
            live: g_live,
            len: g_len,
        };
        off = g.offset + g.len;

        // PADW: aligned random block. 256 is also the h-random block size; both must cover
        // the backend's clear reveals plus two base pads per point `w` or `h` is opened at
        // (STATEMENT.md "Zero knowledge", `Profile::w_reveals`).
        let pad_min = profile.w_reveals().saturating_add(pads * POINT_OPENINGS);
        let pad_len = pow2_ceil(pad_min.max(256));
        off = align_up(off, pad_len);
        let padw = Block {
            offset: off,
            live: 0,
            len: pad_len,
        };
        off = padw.offset + padw.len;

        // h_random in group space: group g maps to h[g] and h[N/2 + g], so the block
        // covering the same region as PADW is at padw.offset/2 and has pad_len/2 groups,
        // spanning pad_len cells across both halves (STATEMENT.md "Zero knowledge").
        let h_random = Block {
            offset: padw.offset / 2,
            live: 0,
            len: pad_len / 2,
        };

        // Round N up to a power of two.
        let n = pow2_ceil(off);
        // h_random must be past the live R groups and HT, and within [0, N/2)
        // (STATEMENT.md "Zero knowledge").
        let hr_end = h_random.offset + h_random.len;
        let ht_end = ht.offset + ht.len;
        if h_random.offset < r.live / 2
            || (h_random.offset < ht_end && hr_end > ht.offset)
            || hr_end > n / 2
        {
            return Err(LayoutError::HRandomNotFree);
        }
        if pad_len < pad_min {
            return Err(LayoutError::PadTooSmall);
        }
        // Every block opened at a point needs `PADS` pads past the live entries; R is never
        // opened as a block, and G is read only through claims with public values.
        let opened: Vec<Block> = {
            let mut bs = vec![a, v, s, mu];
            bs.extend_from_slice(&vlo);
            bs.extend_from_slice(&vhi);
            bs.extend(p2);
            bs.extend(p3);
            bs.extend(dif);
            bs.extend(inv);
            bs
        };
        for b in &opened {
            if b.len < b.live.saturating_add(pads) {
                return Err(LayoutError::BlockWithoutPad);
            }
        }
        if g.len <= g.live {
            return Err(LayoutError::BlockWithoutPad);
        }
        Ok(Self {
            profile,
            nu,
            theta,
            lanes,
            n_fields,
            unique,
            lo_bits,
            hi_bits,
            cost_bits: cb,
            e: p.mode.cost_exponent,
            r,
            a,
            v,
            vlo,
            vhi,
            p2,
            p3,
            dif,
            inv,
            s,
            mu,
            g,
            padw,
            ht,
            h_random,
            n,
        })
    }
}

/// Why a policy produced no layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error("pad is smaller than the profile needs")]
    PadTooSmall,
    #[error("an opened block has no pad past its live entries")]
    BlockWithoutPad,
    #[error("the Libra masks do not fit the G block")]
    MaskSpace,
    #[error("h's random block overlaps live groups")]
    HRandomNotFree,
}

fn place(off: &mut usize, live: usize, len: usize) -> Block {
    *off = align_up(*off, len);
    let b = Block {
        offset: *off,
        live,
        len,
    };
    *off = b.offset + b.len;
    b
}

fn align_up(x: usize, len: usize) -> usize {
    let mask = len.saturating_sub(1);
    (x.saturating_add(mask)) & !mask
}

#[cfg(test)]
mod tests {
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture_with_census;

    use super::*;
    use crate::config::B16;

    fn bench_policy() -> StarkElectionParams {
        let mode = BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 72,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        fixture_with_census(5, 3, mode, 10, 6, 6, 1).policy.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn mode_builder(
        n: u8,
        max: u64,
        min: u64,
        unique: bool,
        e: u8,
        max_sum: u64,
        min_sum: u64,
        weighted: bool,
        from_weight: bool,
    ) -> BallotMode {
        BallotMode {
            num_fields: n,
            min_value: min,
            max_value: max,
            unique_values: unique,
            cost_exponent: e,
            max_value_sum: max_sum,
            min_value_sum: min_sum,
            cost_from_weight: from_weight,
            weighted,
        }
    }

    #[test]
    fn layout_covers_bench_fixture_both_profiles() {
        let p = bench_policy();
        for profile in crate::config::ALL_PROFILES {
            let lay = Layout::new(&p, profile).expect(profile.name);
            assert!(
                lay.n.is_power_of_two(),
                "{}: N must be power of two",
                profile.name
            );
            assert_eq!(lay.r.len, lay.r.live, "{}: R is unpadded", profile.name);
            assert_eq!(lay.r.len % 256, 0, "{}: R sub-blocks aligned", profile.name);
            assert_eq!(lay.r.offset, 0, "{}: R starts at zero", profile.name);
            assert!(lay.padw.len >= profile.w_reveals() + 2);
            // `HT` is the group-space block at half of `MU`'s address (STATEMENT.md "Checks").
            assert_eq!(lay.ht.offset, lay.mu.offset / 2);
            assert_eq!(lay.ht.offset % lay.ht.len, 0);
        }
    }

    /// "Choose exactly one of four" at ν = 16: the G block must hold ZC-G's `4·log N + 1`
    /// mask coefficients (a fixed `4·17 + 1` reservation once overflowed it at N = 2^18).
    #[test]
    fn g_block_fits_the_masks_at_nu16_small_mode() {
        use wardens_ballot::mode::BallotMode;
        use wardens_ballot::testing::fixture_with_census;
        let mode = BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 1,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 1,
            min_value_sum: 1,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture_with_census(16, 9, mode, 20, 6, 6, 2);
        let lay = Layout::new(&f.policy, B16).unwrap();
        assert_eq!(lay.n, 1 << 17);
        let widths = crate::statement::claims::widths_for(&lay, &f.policy.mode);
        assert!(
            widths.total <= lay.g.len / 2,
            "masks need {} K-slots, G holds {}",
            widths.total,
            lay.g.len / 2
        );
    }

    #[test]
    fn value_bits_matches_the_statement_cases() {
        // d = 0 and d = 1: no bit columns.
        assert_eq!(
            value_bits(&mode_builder(4, 0, 0, false, 1, 0, 0, false, false)),
            (0, 0)
        );
        assert_eq!(
            value_bits(&mode_builder(4, 1, 0, false, 1, 4, 0, false, false)),
            (0, 0)
        );
        // d = 2^b - 1: only the lower decomposition.
        assert_eq!(
            value_bits(&mode_builder(4, 7, 0, false, 1, 28, 0, false, false)),
            (3, 0)
        );
        // generic d: both.
        assert_eq!(
            value_bits(&mode_builder(4, 5, 0, false, 1, 20, 0, false, false)),
            (3, 3)
        );
    }

    #[test]
    fn every_block_is_aligned_to_its_length() {
        let p = bench_policy();
        let lay = Layout::new(&p, B16).unwrap();
        for b in [lay.r, lay.a, lay.v, lay.s, lay.mu, lay.g, lay.padw] {
            assert_eq!(b.offset & b.len.saturating_sub(1), 0, "{b:?}");
        }
    }

    /// `h_random` in group space must start past the live R groups, not overlap HT, and
    /// stay within [0, N/2) (STATEMENT.md "Zero knowledge").
    #[test]
    fn h_random_block_is_past_the_live_groups() {
        let base_mode = BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 72,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        };
        for (nu, theta) in [(3u8, 2u8), (5, 3), (7, 4), (8, 5), (16, 9)] {
            let f = fixture_with_census(nu, theta, base_mode, 10, 6, 6, 42);
            for profile in crate::config::ALL_PROFILES {
                let lay = Layout::new(&f.policy, profile).expect(profile.name);
                let n = lay.n;
                let hr = lay.h_random;
                let hr_end = hr.offset + hr.len;
                assert!(
                    hr.offset >= lay.r.live / 2,
                    "ν={nu} {}: h_random starts in live R groups",
                    profile.name
                );
                let ht = lay.ht;
                let no_overlap = hr.offset >= ht.offset + ht.len || hr_end <= ht.offset;
                assert!(no_overlap, "ν={nu} {}: h_random overlaps HT", profile.name);
                assert!(
                    hr_end <= n / 2,
                    "ν={nu} {}: h_random exceeds N/2",
                    profile.name
                );
            }
        }
    }
}

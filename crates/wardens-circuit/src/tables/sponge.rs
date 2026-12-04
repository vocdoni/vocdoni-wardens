//! T_sponge (STATEMENT.md §SPONGE): the only table that knows SHAKE256. Row `r = P·ℓ + p` holds
//! lane `ℓ` of permutation `p` (P = 8 at L1, 9 at L0): its input limbs, output bits and absorbed
//! block bits. The verifier fixes in preprocessed columns where every block limb comes from (a
//! constant, the previous output, the credential digest or a w1 limb) and whether a permutation
//! starts a sponge or chains the previous one, so μ, the w1 absorb and the padding are fixed.

use ballot::keccak_ref::{RATE_SHAKE256, keccak_f1600};
use ballot::mldsa_ref::{C_TILDE_LEN, MSG_LEN, W1_ENC_LEN, credential_message};
use p3_air::WindowAccess;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::blind::RING_MAIN;
use crate::bus::{
    CTILDE_BUS, DIGEST_BUS, KECCAK_BUS, SIB_BYTE_BUS, SIB_SIGN_BUS, TAG_CT, TAG_DIGEST, TAG_KECCAK,
    TAG_SIBB, TAG_SIGN, TAG_W1, W1_BUS,
};
use crate::config::Val;
use crate::groups;

pub const SPG_BITS: &str = "SPG-BITS";
pub const SPG_FIX: &str = "SPG-FIX";
pub const SPG_COPY: &str = "SPG-COPY";
pub const SPG_FRESH: &str = "SPG-FRESH";
pub const SPG_CHAIN: &str = "SPG-CHAIN";
pub const SPG_KIN: &str = "SPG-KIN";
pub const SPG_KOUT: &str = "SPG-KOUT";
pub const SPG_DIG: &str = "SPG-DIG";
pub const SPG_W1: &str = "SPG-W1";
pub const SPG_CT: &str = "SPG-CT";
pub const SPG_SIGN: &str = "SPG-SIGN";
pub const SPG_BYTES: &str = "SPG-BYTES";

/// μ and the seven blocks of `SHAKE256(μ || w1Encode(w1))`.
pub const PERMS_L1: usize = 8;
/// L1's permutations and the SampleInBall squeeze block.
pub const PERMS_L0: usize = 9;
pub const SPONGE_HEIGHT: usize = 256;

const LANES: usize = 25;
const RATE_LANES: usize = RATE_SHAKE256 / 8;
/// `tr || 0x00 || 0x00 || M`: the μ message.
const MU_MSG_LEN: usize = 64 + 2 + MSG_LEN;
/// The digest is the end of `M`, 32-bit aligned in the μ block.
const DIGEST_AT: usize = MU_MSG_LEN - 32;
const _: () = assert!(DIGEST_AT == 100 && MU_MSG_LEN < RATE_SHAKE256);

// Main columns.
const IN: usize = 0;
const OB: usize = IN + 4;
const BB: usize = OB + 64;
pub const SPONGE_WIDTH: usize = BB + 64;

// Preprocessed columns.
const USED: usize = 0;
const FRESH: usize = 1;
const CHAIN_NEXT: usize = 2;
const COPY_NEXT: usize = 3;
const FIX: usize = 4;
const CBLK: usize = FIX + 4;
const DSEL: usize = CBLK + 4;
const DTAG: usize = DSEL + 2;
const WSEL: usize = DTAG + 2;
const WTAG0: usize = WSEL + 1;
const TAG_IN: usize = WTAG0 + 1;
const TAG_OUT: usize = TAG_IN + 1;
const SIGN_SEND: usize = TAG_OUT + 1;
const BYTE_SEND: usize = SIGN_SEND + 1;
const BTAG0: usize = BYTE_SEND + 1;
const CT_SEND: usize = BTAG0 + 1;
const CTAG: usize = CT_SEND + 1;
pub const SPONGE_PRE_WIDTH: usize = CTAG + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpongeError {
    #[error("permutation count not supported")]
    Perms,
    #[error("keccak inputs do not match the table")]
    Inputs,
}

/// Where one 16-bit limb of an absorbed block comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    /// A constant: `tr`, the credential tag, zero or SHAKE padding.
    Fix(u16),
    /// The same limb of the previous permutation's output.
    Copy,
    /// Half `half` (low 0, high 1) of credential digest word `word`.
    Digest { word: u8, half: u8 },
    /// w1Encode limb `j`: bytes `2j`, `2j + 1`.
    W1(u16),
}

/// One permutation's block: `fresh` starts a sponge (input = block), otherwise the input is
/// the previous output XOR the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub fresh: bool,
    pub lanes: [[Src; 4]; LANES],
}

/// Block `b` of a one-shot SHAKE256 absorb of `len` bytes (`len` even) whose limb at byte
/// `pos` is `msg(pos)`: then `0x1F`, zeros, `0x80` at the end of the last block; capacity zero.
fn absorb_block(len: usize, b: usize, fresh: bool, msg: impl Fn(usize) -> Src) -> Block {
    let end = (len / RATE_SHAKE256 + 1) * RATE_SHAKE256;
    let pad = |q: usize| (u16::from(q == len) * 0x1F) ^ (u16::from(q + 1 == end) * 0x80);
    let lanes = core::array::from_fn(|l| {
        core::array::from_fn(|t| {
            let pos = b * RATE_SHAKE256 + 8 * l + 2 * t;
            if l >= RATE_LANES {
                Src::Fix(0)
            } else if pos < len {
                msg(pos)
            } else {
                Src::Fix(pad(pos) | pad(pos + 1) << 8)
            }
        })
    });
    Block { fresh, lanes }
}

/// The normative schedule: perm 0 is `μ = SHAKE256(tr || 0 || 0 || M, 64)` with the digest
/// at bytes 100..131; perms 1..7 absorb `μ || w1Encode(w1)` (μ copied from perm 0's output);
/// perm 8 (L0) absorbs `c̃'`, copied from perm 7's output.
pub fn schedule(perms: usize, tr: &[u8; 64]) -> Vec<Block> {
    let mut mu_msg = [0u8; MU_MSG_LEN];
    mu_msg[..64].copy_from_slice(tr);
    mu_msg[66..].copy_from_slice(&credential_message(&[0; 32]));
    let mu = |pos: usize| match pos.checked_sub(DIGEST_AT) {
        Some(o) => Src::Digest {
            word: (o / 4) as u8,
            half: (o % 4 / 2) as u8,
        },
        None => Src::Fix(u16::from_le_bytes([mu_msg[pos], mu_msg[pos + 1]])),
    };
    let ct = |pos: usize| match pos.checked_sub(64) {
        Some(o) => Src::W1((o / 2) as u16),
        None => Src::Copy,
    };
    let ct_len = 64 + W1_ENC_LEN;
    let mut out = vec![absorb_block(MU_MSG_LEN, 0, true, mu)];
    out.extend((0..=ct_len / RATE_SHAKE256).map(|b| absorb_block(ct_len, b, b == 0, ct)));
    if perms == PERMS_L0 {
        out.push(absorb_block(C_TILDE_LEN, 0, true, |_| Src::Copy));
    }
    out
}

/// Preprocessed rows as integers (`SPONGE_HEIGHT` rows, unused rows zero).
fn pre_rows(perms: usize, tr: &[u8; 64]) -> Vec<[u32; SPONGE_PRE_WIDTH]> {
    let mut rows = vec![[0u32; SPONGE_PRE_WIDTH]; SPONGE_HEIGHT];
    for (p, block) in schedule(perms, tr).iter().enumerate() {
        for (l, lane) in block.lanes.iter().enumerate() {
            let r = perms * l + p;
            let mut row = [0u32; SPONGE_PRE_WIDTH];
            row[USED] = 1;
            row[FRESH] = u32::from(block.fresh);
            row[TAG_IN] = TAG_KECCAK + 64 * p as u32 + 2 * l as u32;
            row[TAG_OUT] = row[TAG_IN] + 1;
            for (t, src) in lane.iter().enumerate() {
                match *src {
                    Src::Fix(v) => {
                        row[FIX + t] = 1;
                        row[CBLK + t] = v.into();
                    }
                    Src::Digest { word, half: 0 } => {
                        row[DSEL + t / 2] = 1;
                        row[DTAG + t / 2] = TAG_DIGEST + u32::from(word);
                    }
                    Src::W1(j) if t == 0 => {
                        row[WSEL] = 1;
                        row[WTAG0] = TAG_W1 + u32::from(j);
                    }
                    _ => {}
                }
            }
            if perms == PERMS_L1 && p == 7 && l < C_TILDE_LEN / 8 {
                row[CT_SEND] = 1;
                row[CTAG] = TAG_CT + l as u32;
            }
            if perms == PERMS_L0 && p == 8 && l < RATE_LANES {
                row[SIGN_SEND] = u32::from(l == 0);
                row[BYTE_SEND] = u32::from(l > 0);
                row[BTAG0] = TAG_SIBB + 8 * l as u32;
            }
            if let Some(prev) = r
                .checked_sub(1)
                .filter(|_| p > 0)
                .and_then(|q| rows.get_mut(q))
            {
                prev[CHAIN_NEXT] = u32::from(!block.fresh);
                prev[COPY_NEXT] = u32::from(lane[0] == Src::Copy);
            }
            if let Some(dst) = rows.get_mut(r) {
                *dst = row;
            }
        }
    }
    rows
}

/// The sponge table of one statement, for the CSP key's `tr`.
#[derive(Clone, Debug)]
pub struct SpongeAir {
    perms: usize,
    tr: [u8; 64],
}

impl SpongeAir {
    pub fn new(perms: usize, tr: &[u8; 64]) -> Result<Self, SpongeError> {
        if perms != PERMS_L1 && perms != PERMS_L0 {
            return Err(SpongeError::Perms);
        }
        Ok(Self { perms, tr: *tr })
    }

    pub fn perms(&self) -> usize {
        self.perms
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (pre_rows(self.perms, &self.tr).iter())
            .flat_map(|row| row.map(F::from_u32))
            .collect();
        RowMajorMatrix::new(values, SPONGE_PRE_WIDTH)
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if local.len() < SPONGE_WIDTH || next.len() < SPONGE_WIDTH || pre.len() < SPONGE_PRE_WIDTH {
            // Unreachable: windows are sized from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let pow = |j: usize| AB::F::from_u32(1 << j);
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        let limb = |row: &[AB::Var], at: usize, t: usize| -> AB::Expr {
            (0..16).map(|j| row[at + 16 * t + j].into() * pow(j)).sum()
        };
        let out: [AB::Expr; 4] = core::array::from_fn(|t| limb(&local, OB, t));
        let blk: [AB::Expr; 4] = core::array::from_fn(|t| limb(&local, BB, t));
        let input = || (0..4).map(|t| -> AB::Expr { local[IN + t].into() });

        if groups::on(SPG_BITS) {
            for &v in &local[OB..SPONGE_WIDTH] {
                b.assert_bool(v);
            }
        }
        for t in 0..4 {
            if groups::on(SPG_FIX) {
                b.assert_zero(x(FIX + t) * (blk[t].clone() - x(CBLK + t)));
            }
            if groups::on(SPG_COPY) {
                b.assert_zero(x(COPY_NEXT) * (limb(&next, BB, t) - out[t].clone()));
            }
            if groups::on(SPG_FRESH) {
                b.assert_zero(x(FRESH) * (local[IN + t].into() - blk[t].clone()));
            }
            if groups::on(SPG_CHAIN) {
                let xor: AB::Expr = (0..16)
                    .map(|j| {
                        let o: AB::Expr = local[OB + 16 * t + j].into();
                        let n: AB::Expr = next[BB + 16 * t + j].into();
                        (o.clone() + n.clone() - o * n * AB::F::TWO) * pow(j)
                    })
                    .sum();
                b.assert_zero(x(CHAIN_NEXT) * (next[IN + t].into() - xor));
            }
        }
        let used = || -Count::bounded(x(USED), 1);
        if groups::on(SPG_KIN) {
            let fields = core::iter::once(x(TAG_IN)).chain(input());
            b.push_interaction(KECCAK_BUS, fields, used());
        }
        if groups::on(SPG_KOUT) {
            let fields = core::iter::once(x(TAG_OUT)).chain(out.clone());
            b.push_interaction(KECCAK_BUS, fields, used());
        }
        if groups::on(SPG_DIG) {
            for s in 0..2 {
                let word = blk[2 * s].clone() + blk[2 * s + 1].clone() * pow(16);
                let count = -Count::bounded(x(DSEL + s), 1);
                b.push_interaction(DIGEST_BUS, [x(DTAG + s), word], count);
            }
        }
        if groups::on(SPG_W1) {
            for (t, limb) in blk.iter().enumerate() {
                let tag = x(WTAG0) + AB::Expr::from_usize(t);
                let count = -Count::bounded(x(WSEL), 1);
                b.push_interaction(W1_BUS, [tag, limb.clone()], count);
            }
        }
        if self.perms == PERMS_L1 && groups::on(SPG_CT) {
            let fields = core::iter::once(x(CTAG)).chain(out.clone());
            b.push_interaction(CTILDE_BUS, fields, Count::bounded(x(CT_SEND), 1));
        }
        if self.perms == PERMS_L0 {
            if groups::on(SPG_SIGN) {
                let fields = core::iter::once(AB::Expr::from_u32(TAG_SIGN)).chain(out.clone());
                b.push_interaction(SIB_SIGN_BUS, fields, Count::bounded(x(SIGN_SEND), 1));
            }
            if groups::on(SPG_BYTES) {
                for u in 0..8 {
                    let byte: AB::Expr =
                        (0..8).map(|j| local[OB + 8 * u + j].into() * pow(j)).sum();
                    let tag = x(BTAG0) + AB::Expr::from_usize(u);
                    let count = Count::bounded(x(BYTE_SEND), 1);
                    b.push_interaction(SIB_BYTE_BUS, [tag, byte], count);
                }
            }
        }
    }
}

/// Full-width trace of `Table::Sponge` (zero ring columns) for exactly `air.perms()` inputs.
pub fn sponge_trace(
    air: &SpongeAir,
    inputs: &[[u64; 25]],
) -> Result<RowMajorMatrix<Val>, SpongeError> {
    if inputs.len() != air.perms {
        return Err(SpongeError::Inputs);
    }
    Ok(fill_sponge(air, inputs))
}

/// Rows from the permutation inputs: outputs by Keccak-f, blocks as `in` (fresh) or
/// `in XOR previous out`; the constraints decide whether they follow the schedule.
pub(crate) fn fill_sponge(air: &SpongeAir, inputs: &[[u64; 25]]) -> RowMajorMatrix<Val> {
    let width = SPONGE_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(SPONGE_HEIGHT * width), width);
    let mut rows: Vec<&mut [Val]> = t.values.chunks_exact_mut(width).collect();
    let mut prev = Zeroizing::new([0u64; LANES]);
    for (p, (input, block)) in inputs.iter().zip(schedule(air.perms, &air.tr)).enumerate() {
        let mut out = Zeroizing::new(*input);
        keccak_f1600(&mut out);
        for (l, (&x, &y)) in input.iter().zip(out.iter()).enumerate() {
            let blk = if block.fresh { x } else { x ^ prev[l] };
            if let Some(row) = rows.get_mut(air.perms * l + p) {
                write_lane(row, x, y, blk);
            }
        }
        *prev = *out;
    }
    t
}

fn write_lane(row: &mut [Val], input: u64, out: u64, blk: u64) {
    for (t, cell) in row[IN..OB].iter_mut().enumerate() {
        *cell = Val::from_u64((input >> (16 * t)) & 0xFFFF);
    }
    write_bits(&mut row[OB..BB], out);
    write_bits(&mut row[BB..SPONGE_WIDTH], blk);
}

fn write_bits(cells: &mut [Val], x: u64) {
    for (i, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> i) & 1 == 1);
    }
}

/// Test-only sender of the `digest` and `w1` buses (it plays T_tmss and T_poly) from
/// preprocessed values. Gated by `SPG-DIG` / `SPG-W1`, so a kill switch removes both ends.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct Feed {
    pub digest: [u32; 8],
    pub w1: Box<[u64; crate::tables::pubdata::W1_LIMBS]>,
}

#[cfg(test)]
impl Feed {
    pub const HEIGHT: usize = 512;
    pub const PRE_WIDTH: usize = 4;

    /// `(tag, value, wsend, dsend)`: the w1 limbs, then the digest words.
    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut values = F::zero_vec(Self::HEIGHT * Self::PRE_WIDTH);
        let w1 = (self.w1.iter().enumerate()).map(|(j, &v)| {
            [
                F::from_u32(TAG_W1 + j as u32),
                F::from_u64(v),
                F::ONE,
                F::ZERO,
            ]
        });
        let dig = (self.digest.iter().enumerate()).map(|(w, &v)| {
            [
                F::from_u32(TAG_DIGEST + w as u32),
                F::from_u32(v),
                F::ZERO,
                F::ONE,
            ]
        });
        for (dst, row) in values
            .as_chunks_mut::<{ Self::PRE_WIDTH }>()
            .0
            .iter_mut()
            .zip(w1.chain(dig))
        {
            dst.copy_from_slice(&row);
        }
        RowMajorMatrix::new(values, Self::PRE_WIDTH)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        if groups::on(SPG_W1) {
            b.push_interaction(W1_BUS, [x(0), x(1)], Count::bounded(x(2), 1));
        }
        if groups::on(SPG_DIG) {
            b.push_interaction(DIGEST_BUS, [x(0), x(1)], Count::bounded(x(3), 1));
        }
    }
}

/// Permutation inputs the schedule gives for `digest` and the w1 limbs: the native oracle of
/// the constraints. `tweak(p, state)` edits perm `p`'s input before it runs (forgeries).
#[cfg(test)]
pub(crate) fn absorb(
    perms: usize,
    tr: &[u8; 64],
    digest: &[u8; 32],
    w1: &[u64],
    mut tweak: impl FnMut(usize, &mut [u64; 25]),
) -> Vec<[u64; 25]> {
    let mut inputs = Vec::with_capacity(perms);
    let mut prev = [0u64; LANES];
    for (p, block) in schedule(perms, tr).iter().enumerate() {
        let mut state = [0u64; LANES];
        for (l, (lane, s)) in block.lanes.iter().zip(state.iter_mut()).enumerate() {
            let blk = (lane.iter().enumerate())
                .map(|(t, src)| {
                    let v = match *src {
                        Src::Fix(v) => u64::from(v),
                        Src::Copy => (prev[l] >> (16 * t)) & 0xFFFF,
                        Src::Digest { word, half } => {
                            let at = 4 * usize::from(word) + 2 * usize::from(half);
                            u64::from(u16::from_le_bytes([digest[at], digest[at + 1]]))
                        }
                        Src::W1(j) => w1[usize::from(j)],
                    };
                    v << (16 * t)
                })
                .fold(0, |a, v| a | v);
            *s = if block.fresh { blk } else { prev[l] ^ blk };
        }
        tweak(p, &mut state);
        inputs.push(state);
        prev = state;
        keccak_f1600(&mut prev);
    }
    inputs
}

/// Batch harness of the T_keccak and T_sponge tests: Keccak + Sponge + PubCt + Feed, from a
/// real CSP signature.
#[cfg(test)]
pub(crate) mod testkit {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::OnceLock;

    use ballot::cspvk::CspVk;
    use ballot::mldsa_ref::verify_with_witness;
    use p3_field::PrimeField64;
    use p3_keccak_air::{KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS};
    use p3_matrix::Matrix;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_crypto::UserSigningKey;

    use super::*;
    use crate::blind::RingValues;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::keccak::{KeccakTable, fill_keccak};
    use crate::tables::pubdata::{PUBCT_HEIGHT, PubCtAir, w1_limbs};
    use crate::tables::{Table, fill_ring};

    /// `tr`, digest, w1 limbs and the 9 permutation inputs of one real signature.
    pub(crate) struct Base {
        pub tr: [u8; 64],
        pub digest: [u8; 32],
        pub w1: Box<[u64; crate::tables::pubdata::W1_LIMBS]>,
        pub inputs: Vec<[u64; 25]>,
    }

    pub(crate) fn base() -> &'static Base {
        static BASE: OnceLock<Base> = OnceLock::new();
        BASE.get_or_init(|| {
            let sk = UserSigningKey::from_seed(&[5; 32]);
            let vk = CspVk::from_bytes(sk.public_key().as_bytes()).unwrap();
            let digest = [0xC3; 32];
            let mut rng = StdRng::seed_from_u64(9);
            let sig = sk.sign(csp::CREDENTIAL_TAG, &digest, &mut rng).unwrap();
            let w = verify_with_witness(&vk, &credential_message(&digest), &sig).unwrap();
            Base {
                tr: vk.tr,
                digest,
                w1: w1_limbs(&w.w1),
                inputs: w.keccak_inputs.clone(),
            }
        })
    }

    pub(crate) struct Case {
        pub air: SpongeAir,
        pub inputs: Vec<[u64; 25]>,
        pub keccak: RowMajorMatrix<Val>,
        pub sponge: RowMajorMatrix<Val>,
        pub c_tilde: [u8; C_TILDE_LEN],
        pub feed: Feed,
    }

    /// `c̃'`: output lanes 0..5 of perm 7.
    pub(crate) fn c_tilde_of(inputs: &[[u64; 25]]) -> [u8; C_TILDE_LEN] {
        let mut s = inputs[PERMS_L1 - 1];
        keccak_f1600(&mut s);
        let bytes: Vec<u8> = s.iter().flat_map(|l| l.to_le_bytes()).collect();
        bytes[..C_TILDE_LEN].try_into().unwrap()
    }

    /// The L1 sponge of `digest` and `w1`, with `tweak` on the inputs; PubCt carries what the
    /// trace outputs (a verifier that agrees) and Feed the honest digest and w1.
    pub(crate) fn forged(
        digest: &[u8; 32],
        w1: &[u64],
        tweak: impl FnMut(usize, &mut [u64; 25]),
    ) -> Case {
        let b = base();
        let air = SpongeAir::new(PERMS_L1, &b.tr).unwrap();
        let inputs = absorb(PERMS_L1, &b.tr, digest, w1, tweak);
        let words = core::array::from_fn(|w| {
            u32::from_le_bytes(b.digest[4 * w..4 * w + 4].try_into().unwrap())
        });
        Case {
            keccak: fill_keccak(&inputs),
            sponge: fill_sponge(&air, &inputs),
            c_tilde: c_tilde_of(&inputs),
            feed: Feed {
                digest: words,
                w1: b.w1.clone(),
            },
            inputs,
            air,
        }
    }

    pub(crate) fn honest() -> Case {
        let b = base();
        forged(&b.digest, &b.w1[..], |_, _| {})
    }

    impl Case {
        pub fn row(&mut self, lane: usize, p: usize) -> &mut [Val] {
            let w = self.sponge.width;
            let r = self.air.perms() * lane + p;
            &mut self.sponge.values[r * w..(r + 1) * w]
        }

        pub fn flip_out_bit(&mut self, lane: usize, p: usize, k: usize) {
            let cell = &mut self.row(lane, p)[OB + k];
            *cell = Val::ONE - *cell;
        }

        /// Writes the block bits of `(lane, p)` and nothing else.
        pub fn set_block(&mut self, lane: usize, p: usize, v: u64) {
            write_bits(&mut self.row(lane, p)[BB..SPONGE_WIDTH], v);
        }

        pub fn block_bit(&mut self, lane: usize, p: usize, k: usize) -> &mut Val {
            &mut self.row(lane, p)[BB + k]
        }

        /// Flips bit 0 of output limb 0 of `lane` on perm `p`'s final round row of T_keccak.
        pub fn flip_keccak_output_bit(&mut self, p: usize, lane: usize) {
            let w = self.keccak.width;
            let r = p * NUM_ROUNDS + NUM_ROUNDS - 1;
            let cols: &mut KeccakCols<Val> = core::borrow::BorrowMut::borrow_mut(
                &mut self.keccak.values[r * w..r * w + NUM_KECCAK_COLS],
            );
            let (x, y) = (lane % 5, lane / 5);
            let cell = if (x, y) == (0, 0) {
                &mut cols.a_prime_prime_prime_0_0_limbs[0]
            } else {
                &mut cols.a_prime_prime[y][x][0]
            };
            *cell = Val::from_u64(cell.as_canonical_u64() ^ 1);
        }

        pub fn batch(&self) -> (Vec<Table>, Vec<RowMajorMatrix<Val>>) {
            let airs = vec![
                Table::Keccak(KeccakTable::new(self.air.perms()).unwrap()),
                Table::Sponge(self.air.clone()),
                Table::PubCt(PubCtAir::new(&self.c_tilde)),
                Table::SpongeFeed(self.feed.clone()),
            ];
            let ring = |h: usize| RowMajorMatrix::new(Val::zero_vec(h * RING_MAIN), RING_MAIN);
            let traces = vec![
                self.keccak.clone(),
                self.sponge.clone(),
                ring(PUBCT_HEIGHT),
                ring(Feed::HEIGHT),
            ];
            (airs, traces)
        }
    }

    pub(crate) fn run(c: &Case) -> Result<(), StarkError> {
        let (airs, mut traces) = c.batch();
        fill_ring(&airs, &mut traces, &RingValues::from_os(airs.len())?);
        let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
        let pvs = vec![vec![]; airs.len()];
        let pd = setup(&PublicConfig::new(), &airs, &heights)?;
        let proof = prove(&ProverConfig::from_os()?, &pd, &airs, &traces, &pvs)?;
        let vd = setup(&PublicConfig::new(), &airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            &airs,
            &heights,
            &proof,
            &pvs,
        )
    }

    /// Release: the verifier rejects with `want` in its error. Debug: the prover's constraint
    /// check may panic first.
    pub(crate) fn assert_rejected(c: &Case, want: &str) {
        match catch_unwind(AssertUnwindSafe(|| run(c))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
            Ok(other) => panic!("cheat not rejected: {other:?}"),
        }
    }

    /// The cheat breaks a constraint, and verifies once `group` is off: it is what rejects it.
    pub(crate) fn assert_caught_by(group: &'static str, c: &Case) {
        assert_rejected(c, "OodEvaluationMismatch");
        with_disabled(&[group], || run(c)).unwrap();
    }

    /// The cheat unbalances a bus, and verifies once `groups` (both ends) are off.
    pub(crate) fn assert_bus_caught(groups: &[&'static str], c: &Case) {
        assert_rejected(c, "Lookup");
        with_disabled(groups, || run(c)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use p3_air::symbolic::AirLayout;
    use p3_lookup::InteractionSymbolicBuilder;

    use super::testkit::*;
    use super::*;
    use crate::config::Challenge;
    use crate::groups::with_disabled;
    use crate::tables::Table;
    use crate::tables::keccak::{KEC_SEND, fill_keccak};
    use crate::tables::pubdata::PUB_CT;

    fn code(lane: &[Src; 4]) -> String {
        match lane {
            [Src::Fix(0), Src::Fix(0), Src::Fix(0), Src::Fix(0)] => "0".into(),
            [Src::Copy, ..] => "C".into(),
            [Src::W1(j), ..] => format!("W{}", j / 4),
            _ => (lane.iter())
                .map(|s| match s {
                    Src::Fix(v) => format!("{v:04x}"),
                    Src::Digest { word, half } => format!("d{word}{}", ["l", "h"][*half as usize]),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// The schedule, printed, evaluated natively on a real signature's tr, digest and w1,
    /// gives exactly the nine permutation inputs `mldsa_ref` records.
    #[test]
    fn schedule_matches_mldsa_ref_states() {
        let b = base();
        for (p, block) in schedule(PERMS_L0, &b.tr).iter().enumerate() {
            let lanes: Vec<String> = block.lanes[..RATE_LANES].iter().map(code).collect();
            let kind = if block.fresh { "fresh" } else { "chain" };
            eprintln!("perm {p} {kind}: {}", lanes.join(" "));
        }
        assert_eq!(
            absorb(PERMS_L0, &b.tr, &b.digest, &b.w1[..], |_, _| {}),
            b.inputs
        );
        let l1 = absorb(PERMS_L1, &b.tr, &b.digest, &b.w1[..], |_, _| {});
        assert_eq!(l1, b.inputs[..PERMS_L1]);
    }

    /// Every used row has one input rule and every block limb exactly one source; digest and
    /// w1 tags are each received once.
    #[test]
    fn every_block_limb_has_exactly_one_source() {
        let tr = base().tr;
        for perms in [PERMS_L1, PERMS_L0] {
            let rows = pre_rows(perms, &tr);
            let (mut dtags, mut wtags) = (vec![], vec![]);
            for (r, row) in rows.iter().enumerate() {
                let (l, p) = (r / perms, r % perms);
                if r >= LANES * perms {
                    assert_eq!(row, &[0; SPONGE_PRE_WIDTH], "row {r}");
                    continue;
                }
                assert_eq!(row[USED], 1);
                assert_eq!(row[TAG_IN], TAG_KECCAK + 64 * p as u32 + 2 * l as u32);
                let prev = if p > 0 {
                    rows[r - 1]
                } else {
                    [0; SPONGE_PRE_WIDTH]
                };
                assert_eq!(row[FRESH] + prev[CHAIN_NEXT], 1, "row {r}");
                assert_eq!(row[FRESH], u32::from(matches!(p, 0 | 1 | 8)), "row {r}");
                for t in 0..4 {
                    let n = row[FIX + t] + prev[COPY_NEXT] + row[DSEL + t / 2] + row[WSEL];
                    assert_eq!(n, 1, "row {r} limb {t}");
                }
                for s in 0..2 {
                    if row[DSEL + s] == 1 {
                        dtags.push(row[DTAG + s]);
                    }
                }
                if row[WSEL] == 1 {
                    wtags.extend((0..4).map(|t| row[WTAG0] + t));
                }
                if l >= RATE_LANES {
                    assert_eq!(row[FIX..CBLK], [1; 4]);
                    assert_eq!(row[CBLK..DSEL], [0; 4], "capacity block of row {r}");
                }
            }
            assert_eq!(dtags, (0..8).map(|w| TAG_DIGEST + w).collect::<Vec<_>>());
            wtags.sort_unstable();
            assert_eq!(wtags, (0..384).map(|j| TAG_W1 + j).collect::<Vec<_>>());
        }
        assert_eq!(SpongeAir::new(7, &tr).err(), Some(SpongeError::Perms));
        let air = SpongeAir::new(PERMS_L1, &tr).unwrap();
        assert_eq!(
            sponge_trace(&air, &[[0; 25]; 9]).err(),
            Some(SpongeError::Inputs)
        );
    }

    #[test]
    fn constraint_degree_at_most_3() {
        let t = Table::Sponge(SpongeAir::new(PERMS_L1, &base().tr).unwrap());
        let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
            &t,
            AirLayout::from_air::<Val>(&t),
        );
        let max = (sym.base_constraints().iter())
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
    }

    #[test]
    fn honest_l1_sponge_verifies() {
        let c = honest();
        assert_eq!(c.inputs, base().inputs[..PERMS_L1]);
        run(&c).unwrap();
    }

    /// The final block's padding byte `0x1F` absorbed as `0x1E`.
    #[test]
    fn neg_spg_fix_padding_byte_1e() {
        let b = base();
        let c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 7 {
                s[2] ^= 1;
            }
        });
        assert_caught_by(SPG_FIX, &c);
    }

    #[test]
    fn neg_spg_fix_tr_limb_changed() {
        let b = base();
        let c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 0 {
                s[2] ^= 1 << 16;
            }
        });
        assert_caught_by(SPG_FIX, &c);
    }

    /// A capacity lane altered between blocks 3 and 4, absorbed as a non-zero capacity block.
    #[test]
    fn neg_spg_fix_capacity_block_nonzero() {
        let b = base();
        let c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 3 {
                s[20] ^= 1;
            }
        });
        assert_caught_by(SPG_FIX, &c);
    }

    /// The same alteration with the honest zero block: the chain rule is what rejects it.
    fn altered_chain() -> Case {
        let b = base();
        let mut c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 3 {
                s[20] ^= 1;
            }
        });
        c.set_block(20, 3, 0);
        c
    }

    #[test]
    fn neg_spg_chain_capacity_altered_between_blocks() {
        assert_rejected(&altered_chain(), "OodEvaluationMismatch");
    }

    #[test]
    fn kill_spg_chain_altered_chain_verifies() {
        with_disabled(&[SPG_CHAIN], || run(&altered_chain())).unwrap();
    }

    /// One limb of μ in block 0 of the challenge sponge differs from perm 0's output.
    #[test]
    fn neg_spg_copy_mu_limb_not_copied() {
        let b = base();
        let c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 1 {
                s[3] ^= 1;
            }
        });
        assert_caught_by(SPG_COPY, &c);
    }

    /// The μ sponge starts from a non-zero capacity lane while its block stays zero.
    #[test]
    fn neg_spg_fresh_capacity_nonzero_start() {
        let b = base();
        let mut c = forged(&b.digest, &b.w1[..], |p, s| {
            if p == 0 {
                s[20] ^= 1;
            }
        });
        c.set_block(20, 0, 0);
        assert_caught_by(SPG_FRESH, &c);
    }

    /// A block bit of 2 standing for the next bit: the limb value, hence every other
    /// constraint, is unchanged.
    #[test]
    fn neg_spg_bits_non_boolean_block_bit() {
        let mut c = honest();
        let k = (0..63)
            .find(|&k| {
                k % 16 != 15
                    && *c.block_bit(8, 0, k) == Val::ZERO
                    && *c.block_bit(8, 0, k + 1) == Val::ONE
            })
            .unwrap();
        *c.block_bit(8, 0, k) = Val::TWO;
        *c.block_bit(8, 0, k + 1) = Val::ZERO;
        assert_caught_by(SPG_BITS, &c);
    }

    /// One output bit of a perm-7 capacity lane, used nowhere else, flipped in T_sponge only.
    #[test]
    fn neg_spg_kout_output_bit_flipped() {
        let mut c = honest();
        c.flip_out_bit(24, PERMS_L1 - 1, 5);
        assert_bus_caught(&[KEC_SEND, SPG_KIN, SPG_KOUT], &c);
    }

    /// T_keccak permutes another perm-7 input; T_sponge keeps the honest input but takes the
    /// new outputs (and PubCt the new c̃'), so only the input lane disagrees.
    #[test]
    fn neg_spg_kin_keccak_on_another_input() {
        let mut c = honest();
        let mut other = c.inputs.clone();
        other[PERMS_L1 - 1][24] ^= 1;
        c.keccak = fill_keccak(&other);
        let mut out = other[PERMS_L1 - 1];
        keccak_f1600(&mut out);
        for (l, &v) in out.iter().enumerate() {
            write_bits(&mut c.row(l, PERMS_L1 - 1)[OB..BB], v);
        }
        c.c_tilde = c_tilde_of(&other);
        assert_bus_caught(&[KEC_SEND, SPG_KIN, SPG_KOUT], &c);
    }

    /// The μ block absorbs another digest than T_tmss sends.
    #[test]
    fn neg_spg_dig_digest_limb_changed() {
        let b = base();
        let mut digest = b.digest;
        digest[9] ^= 1;
        let c = forged(&digest, &b.w1[..], |_, _| {});
        assert_bus_caught(&[SPG_DIG], &c);
    }

    /// Two w1 lanes absorbed in swapped places.
    #[test]
    fn neg_spg_w1_two_lanes_swapped() {
        let b = base();
        let mut w1 = b.w1.clone();
        let (x, y) = (10, 50);
        assert_ne!(w1[4 * x..4 * x + 4], w1[4 * y..4 * y + 4]);
        for t in 0..4 {
            w1.swap(4 * x + t, 4 * y + t);
        }
        let c = forged(&b.digest, &w1[..], |_, _| {});
        assert_bus_caught(&[SPG_W1], &c);
    }

    #[test]
    fn neg_spg_ct_public_c_tilde_changed() {
        let mut c = honest();
        c.c_tilde[0] ^= 1;
        assert_bus_caught(&[SPG_CT, PUB_CT], &c);
    }

    #[test]
    fn neg_pub_ct_last_limb_changed() {
        let mut c = honest();
        c.c_tilde[C_TILDE_LEN - 1] ^= 0x80;
        assert_bus_caught(&[SPG_CT, PUB_CT], &c);
    }
}

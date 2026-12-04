//! T_sponge (STATEMENT.md §SPONGE): the only table that knows SHAKE256. Row `r = P·ℓ + p` holds
//! lane `ℓ` of permutation `p` (P = 10): its input limbs, output bits and absorbed
//! block bits. The verifier fixes in preprocessed columns where every block limb comes from (a
//! constant, the previous output, a credential word on `cred` or a w1 limb) and whether a
//! permutation starts a sponge or chains the previous one, so μ, the w1 absorb and the padding
//! are fixed.

use ballot::keccak_ref::{RATE_SHAKE256, keccak_f1600};
use ballot::mldsa_ref::{C_TILDE_LEN, MSG_LEN, W1_ENC_LEN, credential_message};
use p3_air::WindowAccess;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::blind::RING_MAIN;
use crate::bus::{
    CRED_BUS, KECCAK_BUS, SIB_BYTE_BUS, SIB_SIGN_BUS, TAG_CRED, TAG_KECCAK, TAG_SIBB, TAG_SIGN,
    TAG_W1, W1_BUS,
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
pub const SPG_CRED: &str = "SPG-CRED";
pub const SPG_W1: &str = "SPG-W1";
pub const SPG_SIGN: &str = "SPG-SIGN";
pub const SPG_BYTES: &str = "SPG-BYTES";

/// The two μ blocks, the seven blocks of `SHAKE256(μ || w1Encode(w1))` and the SampleInBall
/// squeeze block.
pub const SPONGE_PERMS: usize = 10;
/// Last block of the `c̃'` sponge: its output lanes 0..5 are `c̃'`.
pub const PERM_CT_LAST: usize = 8;
/// The SampleInBall squeeze block, absorbing `c̃'`.
pub const PERM_SIB: usize = 9;
pub const SPONGE_HEIGHT: usize = 256;

const LANES: usize = 25;
const RATE_LANES: usize = RATE_SHAKE256 / 8;
/// `tr || 0x00 || 0x00 || M`: the μ message.
const MU_MSG_LEN: usize = 64 + 2 + MSG_LEN;
/// `M` ends with the credential tuple `eid || voter_id || weight u64 LE`.
const EID_AT: usize = MU_MSG_LEN - csp::CREDENTIAL_TUPLE_LEN;
const VID_AT: usize = EID_AT + 32;
const WEIGHT_AT: usize = VID_AT + 32;
/// Words on `cred`: voter_id words 0..7, then the weight's low word (its high word is `fix` 0).
pub const CRED_WORDS: usize = 9;
const _: () = assert!(MU_MSG_LEN == 172 && MU_MSG_LEN < 2 * RATE_SHAKE256);
// Every `cred` word is 32-bit aligned, so it fills limbs (0, 1) or (2, 3) of one lane.
const _: () = assert!(EID_AT == 100 && VID_AT.is_multiple_of(4) && WEIGHT_AT == VID_AT + 4 * 8);
const _: () = assert!(SPONGE_PERMS * LANES <= SPONGE_HEIGHT && PERM_SIB + 1 == SPONGE_PERMS);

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
pub const SPONGE_PRE_WIDTH: usize = BTAG0 + 1;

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
    /// A constant: `tr`, the credential tag, `eid`, zero or SHAKE padding.
    Fix(u16),
    /// The same limb of the previous permutation's output.
    Copy,
    /// Half `half` (low 0, high 1) of `cred` word `word` (voter_id words 0..7, weight 8).
    Cred { word: u8, half: u8 },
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

/// The normative schedule (STATEMENT.md §SPONGE): perms 0, 1 absorb μ's input with `eid` fixed
/// and voter_id and weight from `cred`; perms 2..8 absorb `μ || w1Encode(w1)` (μ copied from
/// perm 1's output); perm 9 absorbs `c̃'`, copied from perm 8's output.
pub fn schedule(tr: &[u8; 64], eid: &[u8; 32]) -> Vec<Block> {
    let mut mu_msg = [0u8; MU_MSG_LEN];
    mu_msg[..64].copy_from_slice(tr);
    mu_msg[66..].copy_from_slice(&credential_message(eid, &[0; 32], 0));
    let mu = |pos: usize| match pos.checked_sub(VID_AT) {
        Some(o) if pos < WEIGHT_AT + 4 => Src::Cred {
            word: (o / 4) as u8,
            half: (o % 4 / 2) as u8,
        },
        _ => Src::Fix(u16::from_le_bytes([mu_msg[pos], mu_msg[pos + 1]])),
    };
    let ct = |pos: usize| match pos.checked_sub(64) {
        Some(o) => Src::W1((o / 2) as u16),
        None => Src::Copy,
    };
    let ct_len = 64 + W1_ENC_LEN;
    let mut out: Vec<Block> = (0..=MU_MSG_LEN / RATE_SHAKE256)
        .map(|b| absorb_block(MU_MSG_LEN, b, b == 0, mu))
        .collect();
    out.extend((0..=ct_len / RATE_SHAKE256).map(|b| absorb_block(ct_len, b, b == 0, ct)));
    out.push(absorb_block(C_TILDE_LEN, 0, true, |_| Src::Copy));
    out
}

/// Preprocessed rows as integers (`SPONGE_HEIGHT` rows, unused rows zero).
fn pre_rows(tr: &[u8; 64], eid: &[u8; 32]) -> Vec<[u32; SPONGE_PRE_WIDTH]> {
    let mut rows = vec![[0u32; SPONGE_PRE_WIDTH]; SPONGE_HEIGHT];
    for (p, block) in schedule(tr, eid).iter().enumerate() {
        for (l, lane) in block.lanes.iter().enumerate() {
            let r = SPONGE_PERMS * l + p;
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
                    Src::Cred { word, half: 0 } => {
                        row[DSEL + t / 2] = 1;
                        row[DTAG + t / 2] = TAG_CRED + u32::from(word);
                    }
                    Src::W1(j) if t == 0 => {
                        row[WSEL] = 1;
                        row[WTAG0] = TAG_W1 + u32::from(j);
                    }
                    _ => {}
                }
            }
            if p == PERM_SIB && l < RATE_LANES {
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

/// The sponge table of one statement, for the CSP key's `tr` and the election's `eid`.
#[derive(Clone, Debug)]
pub struct SpongeAir {
    tr: [u8; 64],
    eid: [u8; 32],
}

impl SpongeAir {
    pub fn new(tr: &[u8; 64], eid: &[u8; 32]) -> Self {
        Self { tr: *tr, eid: *eid }
    }

    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (pre_rows(&self.tr, &self.eid).iter())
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
        if groups::on(SPG_CRED) {
            for s in 0..2 {
                let word = blk[2 * s].clone() + blk[2 * s + 1].clone() * pow(16);
                let count = -Count::bounded(x(DSEL + s), 1);
                b.push_interaction(CRED_BUS, [x(DTAG + s), word], count);
            }
        }
        if groups::on(SPG_W1) {
            for (t, limb) in blk.iter().enumerate() {
                let tag = x(WTAG0) + AB::Expr::from_usize(t);
                let count = -Count::bounded(x(WSEL), 1);
                b.push_interaction(W1_BUS, [tag, limb.clone()], count);
            }
        }
        if groups::on(SPG_SIGN) {
            let fields = core::iter::once(AB::Expr::from_u32(TAG_SIGN)).chain(out.clone());
            b.push_interaction(SIB_SIGN_BUS, fields, Count::bounded(x(SIGN_SEND), 1));
        }
        if groups::on(SPG_BYTES) {
            for u in 0..8 {
                let byte: AB::Expr = (0..8).map(|j| local[OB + 8 * u + j].into() * pow(j)).sum();
                let tag = x(BTAG0) + AB::Expr::from_usize(u);
                let count = Count::bounded(x(BYTE_SEND), 1);
                b.push_interaction(SIB_BYTE_BUS, [tag, byte], count);
            }
        }
    }
}

/// Full-width trace of `Table::Sponge` (zero ring columns) for exactly `SPONGE_PERMS` inputs.
pub fn sponge_trace(
    air: &SpongeAir,
    inputs: &[[u64; 25]],
) -> Result<RowMajorMatrix<Val>, SpongeError> {
    if inputs.len() != SPONGE_PERMS {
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
    for (p, (input, block)) in inputs.iter().zip(schedule(&air.tr, &air.eid)).enumerate() {
        let mut out = Zeroizing::new(*input);
        keccak_f1600(&mut out);
        for (l, (&x, &y)) in input.iter().zip(out.iter()).enumerate() {
            let blk = if block.fresh { x } else { x ^ prev[l] };
            if let Some(row) = rows.get_mut(SPONGE_PERMS * l + p) {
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

/// The `cred` words T_tmss sends for `voter_id` and `weight` (TMSS-CRED; the weight below 2^32).
#[cfg(test)]
pub(crate) fn cred_words(voter_id: &[u8; 32], weight: u64) -> [u32; CRED_WORDS] {
    core::array::from_fn(|w| match voter_id.get(4 * w..4 * w + 4) {
        Some(b) => u32::from_le_bytes(b.try_into().unwrap()),
        None => u32::try_from(weight).unwrap(),
    })
}

/// Test-only sender of the `cred` and `w1` buses (it plays T_tmss and T_poly) and, with
/// `squeeze`, receiver of the `sib_sign` and `sib_byte` buses (T_sib). Each end is gated by the
/// T_sponge group it talks to, so a kill switch removes both ends.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct Feed {
    pub cred: [u32; CRED_WORDS],
    pub w1: Box<[u64; crate::tables::pubdata::W1_LIMBS]>,
    pub squeeze: Option<[u8; ballot::mldsa_ref::SIB_BLOCK]>,
}

#[cfg(test)]
impl Feed {
    pub const HEIGHT: usize = 1024;
    /// `(tag, v0..v3, wsend, csend, sign_recv, byte_recv)`.
    pub const PRE_WIDTH: usize = 9;

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut values = F::zero_vec(Self::HEIGHT * Self::PRE_WIDTH);
        let rows = values.as_chunks_mut::<{ Self::PRE_WIDTH }>().0;
        let z = F::ZERO;
        let w1 = (self.w1.iter().enumerate()).map(|(j, &v)| {
            [
                F::from_u32(TAG_W1 + j as u32),
                F::from_u64(v),
                z,
                z,
                z,
                F::ONE,
                z,
                z,
                z,
            ]
        });
        let cred = (self.cred.iter().enumerate()).map(|(w, &v)| {
            [
                F::from_u32(TAG_CRED + w as u32),
                F::from_u32(v),
                z,
                z,
                z,
                z,
                F::ONE,
                z,
                z,
            ]
        });
        let mut sib = vec![];
        if let Some(sq) = &self.squeeze {
            let limb = |t: usize| F::from_u16(u16::from_le_bytes([sq[2 * t], sq[2 * t + 1]]));
            sib.push([
                F::from_u32(TAG_SIGN),
                limb(0),
                limb(1),
                limb(2),
                limb(3),
                z,
                z,
                F::ONE,
                z,
            ]);
            for (r, &byte) in sq[8..].iter().enumerate() {
                let tag = F::from_usize(TAG_SIBB as usize + 8 + r);
                sib.push([tag, F::from_u8(byte), z, z, z, z, z, z, F::ONE]);
            }
        }
        for (dst, row) in rows.iter_mut().zip(w1.chain(cred).chain(sib)) {
            *dst = row;
        }
        RowMajorMatrix::new(values, Self::PRE_WIDTH)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        if groups::on(SPG_W1) {
            b.push_interaction(W1_BUS, [x(0), x(1)], Count::bounded(x(5), 1));
        }
        if groups::on(SPG_CRED) {
            b.push_interaction(CRED_BUS, [x(0), x(1)], Count::bounded(x(6), 1));
        }
        if groups::on(SPG_SIGN) {
            b.push_interaction(SIB_SIGN_BUS, (0..5).map(x), -Count::bounded(x(7), 1));
        }
        if groups::on(SPG_BYTES) {
            b.push_interaction(SIB_BYTE_BUS, [x(0), x(1)], -Count::bounded(x(8), 1));
        }
    }
}

/// Permutation inputs the schedule gives for `eid`, the `cred` words and the w1 limbs: the
/// native oracle of the constraints. `tweak(p, state)` edits perm `p`'s input before it runs.
#[cfg(test)]
pub(crate) fn absorb(
    tr: &[u8; 64],
    eid: &[u8; 32],
    cred: &[u32; CRED_WORDS],
    w1: &[u64],
    mut tweak: impl FnMut(usize, &mut [u64; 25]),
) -> Vec<[u64; 25]> {
    let mut inputs = Vec::with_capacity(SPONGE_PERMS);
    let mut prev = [0u64; LANES];
    for (p, block) in schedule(tr, eid).iter().enumerate() {
        let mut state = [0u64; LANES];
        for (l, (lane, s)) in block.lanes.iter().zip(state.iter_mut()).enumerate() {
            let blk = (lane.iter().enumerate())
                .map(|(t, src)| {
                    let v = match *src {
                        Src::Fix(v) => u64::from(v),
                        Src::Copy => (prev[l] >> (16 * t)) & 0xFFFF,
                        Src::Cred { word, half } => {
                            u64::from((cred[usize::from(word)] >> (16 * u32::from(half))) & 0xFFFF)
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

/// Batch harness of the T_keccak and T_sponge tests: Keccak + Sponge + Feed, from a
/// real CSP signature.
#[cfg(test)]
pub(crate) mod testkit {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::OnceLock;

    use ballot::cspvk::CspVk;
    use ballot::mldsa_ref::{SIB_BLOCK, verify_with_witness};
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
    use crate::tables::pubdata::w1_limbs;
    use crate::tables::{Table, fill_ring};

    /// `tr`, the credential tuple, its `cred` words, w1 limbs and the 10 permutation inputs of
    /// one real signature.
    pub(crate) struct Base {
        pub tr: [u8; 64],
        pub eid: [u8; 32],
        pub cred: [u32; CRED_WORDS],
        pub w1: Box<[u64; crate::tables::pubdata::W1_LIMBS]>,
        pub inputs: Vec<[u64; 25]>,
    }

    pub(crate) fn base() -> &'static Base {
        static BASE: OnceLock<Base> = OnceLock::new();
        BASE.get_or_init(|| {
            let sk = UserSigningKey::from_seed(&[5; 32]);
            let vk = CspVk::from_bytes(sk.public_key().as_bytes()).unwrap();
            let eid = [0xC3; 32];
            let voter_id: [u8; 32] = core::array::from_fn(|i| 7 * i as u8 + 1);
            let weight = 0x1234_5678;
            let tuple = csp::credential_tuple(&eid, &voter_id, weight);
            let mut rng = StdRng::seed_from_u64(9);
            let sig = sk.sign(csp::CREDENTIAL_TAG, &tuple, &mut rng).unwrap();
            let msg = credential_message(&eid, &voter_id, weight);
            let w = verify_with_witness(&vk, &msg, &sig).unwrap();
            Base {
                tr: vk.tr,
                eid,
                cred: cred_words(&voter_id, weight),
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
        pub feed: Feed,
    }

    /// The squeeze block: perm 9's output, bytes 0..135.
    pub(crate) fn squeeze_of(inputs: &[[u64; 25]]) -> [u8; SIB_BLOCK] {
        let mut s = inputs[PERM_SIB];
        keccak_f1600(&mut s);
        let bytes: Vec<u8> = s.iter().flat_map(|l| l.to_le_bytes()).collect();
        bytes[..SIB_BLOCK].try_into().unwrap()
    }

    /// The sponge of `eid`, `cred` and `w1`, with `tweak` on the inputs, under the AIR of the
    /// base election; Feed receives what the trace squeezes (a T_sib that agrees) and sends the
    /// honest `cred` words and w1.
    pub(crate) fn forged(
        eid: &[u8; 32],
        cred: &[u32; CRED_WORDS],
        w1: &[u64],
        tweak: impl FnMut(usize, &mut [u64; 25]),
    ) -> Case {
        let b = base();
        let air = SpongeAir::new(&b.tr, &b.eid);
        let inputs = absorb(&b.tr, eid, cred, w1, tweak);
        Case {
            keccak: fill_keccak(&inputs, KeccakTable::new(SPONGE_PERMS).unwrap().height()),
            sponge: fill_sponge(&air, &inputs),
            feed: Feed {
                cred: b.cred,
                w1: b.w1.clone(),
                squeeze: Some(squeeze_of(&inputs)),
            },
            inputs,
            air,
        }
    }

    /// The honest sponge with `tweak` on its inputs.
    pub(crate) fn tweaked(tweak: impl FnMut(usize, &mut [u64; 25])) -> Case {
        let b = base();
        forged(&b.eid, &b.cred, &b.w1[..], tweak)
    }

    pub(crate) fn honest() -> Case {
        tweaked(|_, _| {})
    }

    impl Case {
        pub fn row(&mut self, lane: usize, p: usize) -> &mut [Val] {
            let w = self.sponge.width;
            let r = SPONGE_PERMS * lane + p;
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
                Table::Keccak(KeccakTable::new(SPONGE_PERMS).unwrap()),
                Table::Sponge(self.air.clone()),
                Table::SpongeFeed(self.feed.clone()),
            ];
            let ring = |h: usize| RowMajorMatrix::new(Val::zero_vec(h * RING_MAIN), RING_MAIN);
            let traces = vec![self.keccak.clone(), self.sponge.clone(), ring(Feed::HEIGHT)];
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
    use crate::tables::keccak::{KEC_SEND, KeccakTable, fill_keccak};

    const OOD: &str = "OodEvaluationMismatch";

    fn code(lane: &[Src; 4]) -> String {
        match lane {
            [Src::Fix(0), Src::Fix(0), Src::Fix(0), Src::Fix(0)] => "0".into(),
            [Src::Copy, ..] => "C".into(),
            [Src::W1(j), ..] => format!("W{}", j / 4),
            _ => (lane.iter())
                .map(|s| match s {
                    Src::Fix(v) => format!("{v:04x}"),
                    Src::Cred { word, half } => format!("c{word}{}", ["l", "h"][*half as usize]),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join(","),
        }
    }

    /// The schedule, printed, evaluated natively on a real signature's tr, tuple and w1,
    /// gives exactly the ten permutation inputs `mldsa_ref` records.
    #[test]
    fn schedule_matches_mldsa_ref_states() {
        let b = base();
        let sched = schedule(&b.tr, &b.eid);
        assert_eq!(sched.len(), SPONGE_PERMS);
        for (p, block) in sched.iter().enumerate() {
            let lanes: Vec<String> = block.lanes[..RATE_LANES].iter().map(code).collect();
            let kind = if block.fresh { "fresh" } else { "chain" };
            eprintln!("perm {p} {kind}: {}", lanes.join(" "));
        }
        assert_eq!(b.inputs.len(), SPONGE_PERMS);
        assert_eq!(
            absorb(&b.tr, &b.eid, &b.cred, &b.w1[..], |_, _| {}),
            b.inputs
        );
    }

    /// The two μ blocks limb by limb (STATEMENT.md §SPONGE): `tr`, `00 00`, the tag and `00`,
    /// `eid` fixed, voter_id words and the weight's low word on `cred`, its high word 0, padding.
    #[test]
    fn mu_blocks_follow_the_layout() {
        let b = base();
        let sched = schedule(&b.tr, &b.eid);
        assert!(sched[0].fresh && !sched[1].fresh && sched[2].fresh);
        assert!(!sched[PERM_CT_LAST].fresh && sched[PERM_SIB].fresh);
        let mut fixed = b.tr.to_vec();
        fixed.extend_from_slice(&[0, 0]);
        fixed.extend_from_slice(wardens_crypto::DOMAIN_PREFIX.as_bytes());
        fixed.extend_from_slice(csp::CREDENTIAL_TAG.as_bytes());
        fixed.push(0);
        fixed.extend_from_slice(&b.eid);
        assert_eq!(fixed.len(), VID_AT);
        for (blk, block) in sched[..2].iter().enumerate() {
            for (l, lane) in block.lanes.iter().enumerate() {
                for (t, &src) in lane.iter().enumerate() {
                    let at = RATE_SHAKE256 * blk + 8 * l + 2 * t;
                    let want = match at {
                        _ if l >= RATE_LANES => Src::Fix(0),
                        0..VID_AT => Src::Fix(u16::from_le_bytes([fixed[at], fixed[at + 1]])),
                        VID_AT..168 => Src::Cred {
                            word: ((at - VID_AT) / 4) as u8,
                            half: (t % 2) as u8,
                        },
                        172 => Src::Fix(0x001F),
                        270 => Src::Fix(0x8000),
                        _ => Src::Fix(0),
                    };
                    assert_eq!(src, want, "block {blk} lane {l} limb {t}");
                }
            }
        }
        // Block 1 lane 4: the weight's high word (0, 0), then 0x1F and 0.
        let pad = [Src::Fix(0), Src::Fix(0), Src::Fix(0x001F), Src::Fix(0)];
        assert_eq!(sched[1].lanes[4], pad);
    }

    /// Every used row has one input rule and every block limb exactly one source; `cred` and
    /// w1 tags are each received once, `cred` exactly on the nine word positions of μ.
    #[test]
    fn every_block_limb_has_exactly_one_source() {
        let b = base();
        let perms = SPONGE_PERMS;
        let rows = pre_rows(&b.tr, &b.eid);
        let (mut creds, mut wtags) = (vec![], vec![]);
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
            assert_eq!(
                row[FRESH],
                u32::from(matches!(p, 0 | 2 | PERM_SIB)),
                "row {r}"
            );
            for t in 0..4 {
                let n = row[FIX + t] + prev[COPY_NEXT] + row[DSEL + t / 2] + row[WSEL];
                assert_eq!(n, 1, "row {r} limb {t}");
            }
            for s in 0..2 {
                if row[DSEL + s] == 1 {
                    creds.push((row[DTAG + s] - TAG_CRED, p, l, s));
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
        creds.sort_unstable();
        let want = [
            (0, 0, 16, 1),
            (1, 1, 0, 0),
            (2, 1, 0, 1),
            (3, 1, 1, 0),
            (4, 1, 1, 1),
            (5, 1, 2, 0),
            (6, 1, 2, 1),
            (7, 1, 3, 0),
            (8, 1, 3, 1),
        ];
        assert_eq!(creds, want);
        wtags.sort_unstable();
        assert_eq!(wtags, (0..384).map(|j| TAG_W1 + j).collect::<Vec<_>>());
        let air = SpongeAir::new(&b.tr, &b.eid);
        assert_eq!(
            sponge_trace(&air, &[[0; 25]; SPONGE_PERMS - 1]).err(),
            Some(SpongeError::Inputs)
        );
    }

    #[test]
    fn constraint_degree_at_most_3() {
        let t = Table::Sponge(SpongeAir::new(&base().tr, &base().eid));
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
    fn honest_sponge_verifies() {
        let c = honest();
        assert_eq!(c.inputs, base().inputs);
        run(&c).unwrap();
    }

    fn xor_at(perm: usize, lane: usize, bits: u64) -> impl FnMut(usize, &mut [u64; 25]) {
        move |p, s| {
            if p == perm {
                s[lane] ^= bits;
            }
        }
    }

    // --- SPG-FIX ---

    /// The μ padding byte `0x1F` (block 1, lane 4, limb 2) absorbed as `0x1E`.
    fn mu_padding_1e() -> Case {
        tweaked(xor_at(1, 4, 1 << 32))
    }

    #[test]
    fn neg_spg_fix_padding_byte_1e() {
        assert_rejected(&mu_padding_1e(), OOD);
    }

    #[test]
    fn kill_spg_fix_padding_byte_1e_verifies() {
        with_disabled(&[SPG_FIX], || run(&mu_padding_1e())).unwrap();
    }

    /// The `c̃'` sponge's padding byte `0x1F` absorbed as `0x1E`.
    #[test]
    fn neg_spg_fix_ct_padding_byte_1e() {
        assert_caught_by(SPG_FIX, &tweaked(xor_at(PERM_CT_LAST, 2, 1)));
    }

    #[test]
    fn neg_spg_fix_tr_limb_changed() {
        assert_caught_by(SPG_FIX, &tweaked(xor_at(0, 2, 1 << 16)));
    }

    /// μ over another election's id, proved against this election's AIR.
    #[test]
    fn neg_spg_fix_eid_of_another_election() {
        let b = base();
        for at in [0, 31] {
            let mut eid = b.eid;
            eid[at] ^= 0x04;
            let c = forged(&eid, &b.cred, &b.w1[..], |_, _| {});
            assert_ne!(c.inputs[0], b.inputs[0]);
            assert_caught_by(SPG_FIX, &c);
        }
    }

    /// A capacity lane of a chained `c̃'` block altered, absorbed as a non-zero capacity block.
    #[test]
    fn neg_spg_fix_capacity_block_nonzero() {
        assert_caught_by(SPG_FIX, &tweaked(xor_at(5, 20, 1)));
    }

    // --- SPG-CHAIN ---

    /// The same alteration with the honest zero block: the chain rule is what rejects it.
    fn altered_chain() -> Case {
        let mut c = tweaked(xor_at(5, 20, 1));
        c.set_block(20, 5, 0);
        c
    }

    #[test]
    fn neg_spg_chain_capacity_altered_between_blocks() {
        assert_rejected(&altered_chain(), OOD);
    }

    #[test]
    fn kill_spg_chain_altered_chain_verifies() {
        with_disabled(&[SPG_CHAIN], || run(&altered_chain())).unwrap();
    }

    /// μ's second block starts from another state than perm 0's output XOR its (honest) block.
    fn mu_second_block_altered() -> Case {
        let mut c = tweaked(xor_at(1, 5, 1 << 7));
        c.set_block(5, 1, 0);
        c
    }

    #[test]
    fn neg_spg_chain_mu_second_block_altered() {
        assert_rejected(&mu_second_block_altered(), OOD);
    }

    #[test]
    fn kill_spg_chain_mu_second_block_altered_verifies() {
        with_disabled(&[SPG_CHAIN], || run(&mu_second_block_altered())).unwrap();
    }

    // --- SPG-COPY, SPG-FRESH, SPG-BITS ---

    /// One limb of μ in block 0 of the `c̃'` sponge differs from perm 1's output.
    fn mu_limb_not_copied() -> Case {
        tweaked(xor_at(2, 3, 1))
    }

    #[test]
    fn neg_spg_copy_mu_limb_not_copied() {
        assert_rejected(&mu_limb_not_copied(), OOD);
    }

    #[test]
    fn kill_spg_copy_mu_limb_not_copied_verifies() {
        with_disabled(&[SPG_COPY], || run(&mu_limb_not_copied())).unwrap();
    }

    /// The μ sponge starts from a non-zero capacity lane while its block stays zero.
    fn fresh_capacity_nonzero() -> Case {
        let mut c = tweaked(xor_at(0, 20, 1));
        c.set_block(20, 0, 0);
        c
    }

    #[test]
    fn neg_spg_fresh_capacity_nonzero_start() {
        assert_rejected(&fresh_capacity_nonzero(), OOD);
    }

    #[test]
    fn kill_spg_fresh_capacity_nonzero_start_verifies() {
        with_disabled(&[SPG_FRESH], || run(&fresh_capacity_nonzero())).unwrap();
    }

    /// A block bit of 2 standing for the next bit: the limb value, hence every other
    /// constraint, is unchanged.
    fn non_boolean_block_bit() -> Case {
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
        c
    }

    #[test]
    fn neg_spg_bits_non_boolean_block_bit() {
        assert_rejected(&non_boolean_block_bit(), OOD);
    }

    #[test]
    fn kill_spg_bits_non_boolean_block_bit_verifies() {
        with_disabled(&[SPG_BITS], || run(&non_boolean_block_bit())).unwrap();
    }

    // --- SPG-KIN, SPG-KOUT ---

    /// One output bit of a perm-9 capacity lane, used nowhere else, flipped in T_sponge only.
    fn kout_bit_flipped() -> Case {
        let mut c = honest();
        c.flip_out_bit(24, PERM_SIB, 5);
        c
    }

    #[test]
    fn neg_spg_kout_output_bit_flipped() {
        assert_rejected(&kout_bit_flipped(), "Lookup");
    }

    #[test]
    fn kill_spg_kout_output_bit_flipped_verifies() {
        with_disabled(&[KEC_SEND, SPG_KIN, SPG_KOUT], || run(&kout_bit_flipped())).unwrap();
    }

    /// T_keccak permutes another perm-9 input; T_sponge keeps the honest input but takes the
    /// new outputs (and the squeeze receiver the new block), so only the input lane disagrees.
    fn keccak_on_another_input() -> Case {
        let mut c = honest();
        let mut other = c.inputs.clone();
        other[PERM_SIB][24] ^= 1;
        c.keccak = fill_keccak(&other, KeccakTable::new(SPONGE_PERMS).unwrap().height());
        let mut out = other[PERM_SIB];
        keccak_f1600(&mut out);
        for (l, &v) in out.iter().enumerate() {
            write_bits(&mut c.row(l, PERM_SIB)[OB..BB], v);
        }
        c.feed.squeeze = Some(squeeze_of(&other));
        c
    }

    #[test]
    fn neg_spg_kin_keccak_on_another_input() {
        assert_rejected(&keccak_on_another_input(), "Lookup");
    }

    #[test]
    fn kill_spg_kin_keccak_on_another_input_verifies() {
        let c = keccak_on_another_input();
        with_disabled(&[KEC_SEND, SPG_KIN, SPG_KOUT], || run(&c)).unwrap();
    }

    // --- SPG-CRED ---

    /// μ absorbs `cred` words other than T_tmss sends (the honest Feed).
    fn other_cred(edit: impl Fn(&mut [u32; CRED_WORDS])) -> Case {
        let b = base();
        let mut cred = b.cred;
        edit(&mut cred);
        let c = forged(&b.eid, &cred, &b.w1[..], |_, _| {});
        assert_ne!(c.inputs[..2], b.inputs[..2]);
        c
    }

    /// voter_id word 0 (block 0) and word 7 (block 1) of another voter.
    #[test]
    fn neg_spg_cred_voter_id_word_changed() {
        for w in [0, 7] {
            assert_rejected(&other_cred(|c| c[w] ^= 1 << 17), "Lookup");
        }
    }

    #[test]
    fn neg_spg_cred_weight_changed() {
        assert_rejected(&other_cred(|c| c[8] += 1), "Lookup");
    }

    #[test]
    fn kill_spg_cred_weight_changed_verifies() {
        with_disabled(&[SPG_CRED], || run(&other_cred(|c| c[8] += 1))).unwrap();
    }

    // --- SPG-W1 ---

    /// Two w1 lanes absorbed in swapped places.
    fn w1_lanes_swapped() -> Case {
        let b = base();
        let mut w1 = b.w1.clone();
        let (x, y) = (10, 50);
        assert_ne!(w1[4 * x..4 * x + 4], w1[4 * y..4 * y + 4]);
        for t in 0..4 {
            w1.swap(4 * x + t, 4 * y + t);
        }
        forged(&b.eid, &b.cred, &w1[..], |_, _| {})
    }

    #[test]
    fn neg_spg_w1_two_lanes_swapped() {
        assert_rejected(&w1_lanes_swapped(), "Lookup");
    }

    #[test]
    fn kill_spg_w1_two_lanes_swapped_verifies() {
        with_disabled(&[SPG_W1], || run(&w1_lanes_swapped())).unwrap();
    }
}

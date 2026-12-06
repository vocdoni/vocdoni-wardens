//! Soundness bits under the selection profile (`SELECTION_PROFILE`), from the ballot circuit's
//! shared `circuit::security`, and the bound of a whole proof: every chunk's error terms, the global
//! LogUp and the commitments' binding, summed (README §Soundness).

use std::collections::BTreeMap;

use circuit::config::Profile;
use circuit::security::{bounds_with, conjectured_terms, instance, times, union_bits};

use crate::logup::{Challenges, PERM_FIELDS};
use crate::plan::{Caps, ChunkPublic, ranges};
use crate::proof::{SELECTION_PROFILE, Statement};

/// Collision resistance of the SHAKE256 commitments `D_x`, `C_x` and of the BLAKE3 seed `T`.
pub const BINDING_BITS: f64 = 128.0;

/// Conjectured and proven list-decoding bits and their binding terms.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub proven: f64,
    pub conjectured_binding: &'static str,
    pub proven_binding: &'static str,
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven {:.2} (binding {})",
            self.conjectured, self.conjectured_binding, self.proven, self.proven_binding
        )
    }
}

pub fn bits(st: &Statement) -> Bits {
    bits_with(st, &SELECTION_PROFILE)
}

/// `bits` under another profile.
pub fn bits_with(st: &Statement, profile: &Profile) -> Bits {
    let i = instance(&st.tables, &st.heights);
    let (conjectured, proven, conjectured_binding, proven_binding, _) = bounds_with(profile, &i);
    Bits {
        conjectured,
        proven,
        conjectured_binding,
        proven_binding,
    }
}

/// One chunk's error in bits: the union of its conjectured terms, not just the smallest.
pub fn chunk_bits(st: &Statement, profile: &Profile) -> f64 {
    let i = instance(&st.tables, &st.heights);
    union_bits(conjectured_terms(profile, &i).into_iter().map(|t| t.1))
}

/// The global LogUp's Schwartz-Zippel term over `F_{p²}`: two sends per entry and a receive per
/// sorted row and per table row, each a fingerprint of at most `PERM_FIELDS` fields.
pub fn global_logup_bits(n: usize, table: usize) -> f64 {
    let msgs = (3 * n + table).max(1) as f64;
    128.0 - (msgs * PERM_FIELDS as f64).log2()
}

/// The bits of a whole proof of `n` entries and `table` table rows under `(ν, θ)` at the protocol
/// capacities: the union bound of every chunk's terms, the global LogUp and `BINDING_BITS`.
pub fn composed_security_bits(nu: u8, theta: u8, n: usize, table: usize) -> f64 {
    composed_with(
        nu,
        theta,
        n,
        table,
        Caps::protocol(usize::from(nu)),
        &SELECTION_PROFILE,
    )
}

/// `composed_security_bits` with other capacities and profile. Chunks of one shape (entries,
/// table rows, boundaries) have the same tables and heights, so each shape is built once.
pub fn composed_with(
    nu: u8,
    theta: u8,
    n: usize,
    table: usize,
    caps: Caps,
    profile: &Profile,
) -> f64 {
    let rs = ranges(n, table, caps);
    let m = rs.len();
    let mut shapes: BTreeMap<(usize, usize, bool, bool), usize> = BTreeMap::new();
    for (x, r) in rs.iter().enumerate() {
        *shapes
            .entry((r.e1 - r.e0, r.c1 - r.c0, x > 0, x + 1 < m))
            .or_default() += 1;
    }
    let chunks = shapes.iter().map(|(&(ne, nc, has_in, has_out), &count)| {
        let st = Statement::new(placeholder(nu, theta, ne, nc, has_in, has_out))
            .expect("a shape the plan derives");
        times(count, chunk_bits(&st, profile))
    });
    let global = [global_logup_bits(n, table), BINDING_BITS];
    union_bits(chunks.chain(global))
}

/// A chunk of `ne` entries and `nc` table rows with placeholder values: only the shape matters.
pub(crate) fn placeholder(
    nu: u8,
    theta: u8,
    ne: usize,
    nc: usize,
    has_in: bool,
    has_out: bool,
) -> ChunkPublic {
    let (x, chunks) = match (has_in, has_out) {
        (false, false) => (0, 1),
        (false, true) => (0, 2),
        (true, true) => (1, 3),
        (true, false) => (1, 2),
    };
    let nu = usize::from(nu);
    ChunkPublic {
        x,
        chunks,
        n_total: 8 * (ne + 1),
        nu,
        theta: usize::from(theta),
        e0: 0,
        eid: [1; 32],
        handles: vec![[2; 32]; ne],
        ords: (0..ne as u32).collect(),
        excl: vec![false; ne],
        flags: vec![0; ne * nu],
        tags: vec![[3; 32]; nu],
        table: vec![([4; 32], false); nc],
        t: [5; 32],
        d: [6; 32],
        c_in: has_in.then_some([7; 32]),
        c_out: has_out.then_some([8; 32]),
        n_selected: (!has_out).then_some(0),
        ch: Challenges::derive(&[9; 32]),
    }
}

//! The ballot statement's table layout under each proof suite (STATEMENT.md §R-NTT): the NTT
//! stages T_ntt holds, T_prod's chunk width and T_ntt's LogUp packing. The circuit builds its
//! tables from it and `cost` estimates their memory; no proof chooses it.

use wardens_crypto::lattice::D;

use crate::params::StarkElectionParams;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// NTT stages in the AIR: T_ntt holds the input and the output of every stage but the last,
    /// and sends the last as linear expressions of its input.
    pub stages: usize,
    /// `log2` of the chunk width: T_prod has one row per warden and chunk of NTT positions.
    pub chunk_log: usize,
    /// LogUp packing budget of T_ntt: its 256 range lookups share aux columns.
    pub pack: usize,
}

impl Layout {
    /// NTT positions per T_prod row.
    pub const fn chunk(&self) -> usize {
        1 << self.chunk_log
    }

    /// T_prod rows per warden.
    pub const fn chunks(&self) -> usize {
        D >> self.chunk_log
    }
}

/// The layout of the `0xB5` and `0xB6` ballot statements.
pub const LAYOUT_B6: Layout = Layout {
    stages: 2,
    chunk_log: 4,
    pack: 4,
};

/// The layout of the `0xB7` ballot statement with chunks of `2^chunk_log` positions.
pub const fn layout_b7(chunk_log: usize) -> Layout {
    Layout {
        stages: 2,
        chunk_log,
        pack: 8,
    }
}

/// The layout of `p`'s statement, fixed by its suite; `None` for a ballot version this build does
/// not know. At `0xB7` T_prod takes chunks of 8 when [`b7_rule_bytes`] is within 1 GiB, else 16.
pub fn layout(p: &StarkElectionParams) -> Option<Layout> {
    match p.suite()[0] {
        0xB5 | 0xB6 => Some(LAYOUT_B6),
        0xB7 if b7_rule_bytes(p) <= B7_RULE_BUDGET => Some(layout_b7(3)),
        0xB7 => Some(layout_b7(4)),
        _ => None,
    }
}

/// The `0xB7` chunk rule's bound on [`b7_rule_bytes`].
const B7_RULE_BUDGET: u64 = 1 << 30;

/// The `0xB7` chunk rule's figure: `cost::prover_memory_estimate` of the policy with chunks of 8,
/// copied when `0xB7` shipped. It picks the statement, so it never follows the cost model and
/// changes only with a new suite (`b7_chunk_rule_golden_vectors`).
pub fn b7_rule_bytes(p: &StarkElectionParams) -> u64 {
    // Ring main and preprocessed columns, smallest height, rank, and per table: main,
    // preprocessed, packed lookups, log quotient degree and height.
    const RING: (u64, u64) = (4, 2);
    const RANK: u64 = 18;
    let height = |rows: u64| rows.next_power_of_two().max(128);
    let nu = u64::from(p.wardens.nu);
    let theta = u64::from(p.wardens.theta);
    let lanes = u64::from(p.packing().lanes);
    let tables: [(u64, u64, u64, u32, u64); 4] = [
        (b7_ballot_width(p) + RING.0, 1 + RING.1, 2, 2, 128),
        (512 + RING.0, 2 + RING.1, 43, 3, height(nu * RANK)),
        (
            RANK * 8 + lanes + lanes * theta + 1 + RING.0,
            nu + 4 + RING.1,
            8,
            2,
            height(nu * 32),
        ),
        (1 + RING.0, 1 + RING.1, 3, 1, 256),
    ];
    let lde: u64 = (tables.iter())
        .map(|&(main, pre, lookups, log_q, h)| {
            let ext = (lookups + 1) + (2 << log_q);
            (main + pre + 2 * ext) * (2 * h) * 64 * 8
        })
        .sum();
    lde * 6 / 5 + (32 << 20)
}

/// T_ballot's own main width as `b7_rule_bytes` counts it.
fn b7_ballot_width(p: &StarkElectionParams) -> u64 {
    let bitlen = |x: u64| u64::from(u64::BITS - x.leading_zeros());
    let m = &p.mode;
    let n = u64::from(m.num_fields);
    let d = m.max_value.saturating_sub(m.min_value);
    let bits = match d {
        0 | 1 => 0,
        _ if d.checked_add(1).is_some_and(u64::is_power_of_two) => bitlen(d),
        _ => 2 * bitlen(d),
    };
    let limit = if m.cost_from_weight {
        p.max_weight
    } else {
        m.max_value_sum
    };
    let cost_bits = bitlen(limit.saturating_sub(m.min_value_sum));
    let inv = if m.unique_values { n * (n - 1) / 2 } else { 0 };
    let p2 = if m.cost_exponent >= 3 { n } else { 0 };
    n + n * bits + inv + p2 + 1 + 2 * cost_bits + 1 + u64::from(p.packing().lanes)
}

//! The voter prover's memory for a policy, estimated from the low-degree extensions (LDE) of its
//! four tables (SPEC.md "Ballot policy"). The table shapes mirror `wardens-circuit` under the
//! policy's suite and layout; that crate tests them against its statement and the estimate
//! against WASM runs.

use wardens_crypto::lattice::{D, RANK};

use crate::layout::{Layout, layout, layout_b7};
use crate::mode::BallotMode;
use crate::params::StarkElectionParams;

/// The browser prover's memory budget. The hub refuses to create an election whose estimate
/// is above it, and the voter SDK refuses to prove one.
pub const WASM_PROVER_BUDGET_BYTES: u64 = 1 << 30;

// Circuit constants: blind-ring columns and the smallest table height.
const RING_MAIN: usize = 4;
const RING_PRE: usize = 2;
const MIN_HEIGHT: usize = 128;

/// LDE bytes times this ratio, plus `BASE_BYTES`: calibrated to stay above the WASM runs that
/// `wardens-circuit` pins (`estimate_covers_the_measured_wasm_shapes`). Frozen while `0xB7`
/// proofs are verified: its chunk rule reads the estimate (`b7_chunk_log`).
const OVERHEAD: (u64, u64) = (6, 5);
const BASE_BYTES: u64 = 32 << 20;

/// What one table commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableShape {
    /// Main columns, blind ring included.
    pub main: usize,
    /// Preprocessed columns, blind ring included.
    pub preprocessed: usize,
    /// LogUp lookups after packing; the permutation trace has one extension column more.
    pub lookups: usize,
    /// Log2 of the quotient degree over the trace domain; ZK commits twice as many chunks.
    pub log_quotient: usize,
    pub height: usize,
}

impl TableShape {
    /// Base-field columns committed: main, preprocessed, permutation and quotient chunks, the
    /// last two in the quadratic extension.
    fn columns(&self) -> u64 {
        let ext = (self.lookups + 1) + (2 << self.log_quotient);
        (self.main + self.preprocessed + 2 * ext) as u64
    }

    /// Bytes of this table's LDEs at blowup `2^log_blowup`: ZK doubles the trace domain first.
    fn lde_bytes(&self, log_blowup: usize) -> u64 {
        self.columns() * (2 * self.height as u64) * (1 << log_blowup) * 8
    }
}

fn bitlen(x: u64) -> usize {
    (u64::BITS - x.leading_zeros()) as usize
}

fn height(rows: usize) -> usize {
    rows.next_power_of_two().max(MIN_HEIGHT)
}

/// T_ballot's own main width: values, their bit decompositions, uniqueness inverses, squares
/// for `e = 3`, the cost and its two decompositions, the weight and the lanes.
fn ballot_width(mode: &BallotMode, max_weight: u64, lanes: usize) -> usize {
    let n = usize::from(mode.num_fields);
    let d = mode.max_value.saturating_sub(mode.min_value);
    let bits = match d {
        0 | 1 => 0,
        _ if d.checked_add(1).is_some_and(u64::is_power_of_two) => bitlen(d),
        _ => 2 * bitlen(d),
    };
    let limit = if mode.cost_from_weight {
        max_weight
    } else {
        mode.max_value_sum
    };
    let cost_bits = bitlen(limit.saturating_sub(mode.min_value_sum));
    let inv = if mode.unique_values {
        n * (n - 1) / 2
    } else {
        0
    };
    let p2 = if mode.cost_exponent >= 3 { n } else { 0 };
    n + n * bits + inv + p2 + 1 + 2 * cost_bits + 1 + lanes
}

/// Log2 of the FRI blowup of the policy's ballot profile: 16 at `0xB5`, 64 after.
pub fn log_blowup(p: &StarkElectionParams) -> usize {
    if p.suite()[0] == 0xB5 { 4 } else { 6 }
}

/// T_ntt's LogUp columns after packing at budget `pack`: a column holds `pack - 1` fractions of
/// one bus (the range lookups, then the chunk sends), and one blind-ring column.
fn ntt_lookups(l: Layout) -> usize {
    D.div_ceil(l.pack - 1) + l.chunks().div_ceil(l.pack - 1) + 1
}

/// T_ballot, T_ntt, T_prod and T_range of the policy, in instance order.
pub fn table_shapes(p: &StarkElectionParams) -> [TableShape; 4] {
    table_shapes_at(p, layout(p))
}

fn table_shapes_at(p: &StarkElectionParams, l: Layout) -> [TableShape; 4] {
    let nu = usize::from(p.wardens.nu);
    let theta = usize::from(p.wardens.theta);
    let lanes = usize::from(p.packing().lanes);
    [
        TableShape {
            main: ballot_width(&p.mode, p.max_weight, lanes) + RING_MAIN,
            preprocessed: 1 + RING_PRE,
            lookups: 2,
            log_quotient: 2,
            height: MIN_HEIGHT,
        },
        TableShape {
            main: l.stages * D + RING_MAIN,
            preprocessed: 2 + RING_PRE,
            lookups: ntt_lookups(l),
            log_quotient: bitlen(l.pack as u64 - 2),
            height: height(nu * RANK),
        },
        TableShape {
            main: RANK * l.chunk() + lanes + lanes * theta + 1 + RING_MAIN,
            preprocessed: nu + 4 + RING_PRE,
            lookups: 8,
            log_quotient: 2,
            height: height(nu * l.chunks()),
        },
        TableShape {
            main: 1 + RING_MAIN,
            preprocessed: 1 + RING_PRE,
            lookups: 3,
            log_quotient: 1,
            height: 256,
        },
    ]
}

/// Estimated peak memory, in bytes, of one ballot proof for `p` on the single-threaded prover
/// (the WASM linear memory), from the LDE sizes of [`table_shapes`].
pub fn prover_memory_estimate(p: &StarkElectionParams) -> u64 {
    estimate_at(p, layout(p))
}

/// T_prod's chunk width at `0xB7`: 8 positions (`log2` 3) when the estimate with them is within
/// [`WASM_PROVER_BUDGET_BYTES`], else 16. The estimate's constants are part of the statement.
pub(crate) fn b7_chunk_log(p: &StarkElectionParams) -> usize {
    match estimate_at(p, layout_b7(3)) <= WASM_PROVER_BUDGET_BYTES {
        true => 3,
        false => 4,
    }
}

fn estimate_at(p: &StarkElectionParams, l: Layout) -> u64 {
    let lb = log_blowup(p);
    let lde: u64 = (table_shapes_at(p, l).iter())
        .map(|t| t.lde_bytes(lb))
        .sum();
    lde * OVERHEAD.0 / OVERHEAD.1 + BASE_BYTES
}

/// The policy's estimate is above [`WASM_PROVER_BUDGET_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a ballot proof of this policy needs an estimated {} MiB, over the {} MiB a voter's browser has",
    .estimate >> 20,
    .budget >> 20
)]
pub struct OverBudget {
    pub estimate: u64,
    pub budget: u64,
}

/// [`prover_memory_estimate`] if it is within [`WASM_PROVER_BUDGET_BYTES`].
pub fn check_prover_budget(p: &StarkElectionParams) -> Result<u64, OverBudget> {
    let estimate = prover_memory_estimate(p);
    if estimate > WASM_PROVER_BUDGET_BYTES {
        return Err(OverBudget {
            estimate,
            budget: WASM_PROVER_BUDGET_BYTES,
        });
    }
    Ok(estimate)
}

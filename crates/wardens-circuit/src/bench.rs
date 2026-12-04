//! Timing harness shared by the native example and the WASM prover: a batch shaped like the
//! target statement (see the design spec, Tables) filled with toy tables.

use core::fmt;

use p3_keccak_air::NUM_ROUNDS;
use p3_matrix::dense::RowMajorMatrix;

use crate::blake3_trace::{Compression, IV};
use crate::config::{MIN_TABLE_HEIGHT, ProverConfig, PublicConfig, Val};
use crate::stark::{StarkError, prove, setup, verify};
use crate::toy::{Batch, Table, WideAir, push_blake3, push_cube_pair, push_keccak};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchShape {
    pub keccak_perms: usize,
    pub blake3_rows: usize,
    pub blake3_used: usize,
    /// 0 drops the wide table.
    pub wide_cols: usize,
    pub wide_rows: usize,
    pub small_rows: usize,
}

impl BenchShape {
    /// Keccak 256 rows, Blake3 128 rows (42 compressions used), a 2048 x 256 table standing in
    /// for the ML-DSA polynomial table, and 128-row glue tables.
    pub const fn target() -> Self {
        Self {
            keccak_perms: 10,
            blake3_rows: 128,
            blake3_used: 42,
            wide_cols: 2048,
            wide_rows: 256,
            small_rows: 128,
        }
    }

    pub fn keccak_rows(&self) -> usize {
        (self.keccak_perms.max(3) * NUM_ROUNDS).next_power_of_two()
    }

    /// `target`, or `key=value` pairs over the target, e.g. `keccak=10,blake3=128,wide=2048x256`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut shape = Self::target();
        for kv in s
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != "target")
        {
            let (k, v) = kv
                .split_once('=')
                .ok_or(format!("expected key=value: {kv}"))?;
            let num = |v: &str| v.parse::<usize>().map_err(|e| format!("{k}: {e}"));
            match k {
                "keccak" => shape.keccak_perms = num(v)?,
                "blake3" => shape.blake3_rows = num(v)?,
                "blake3_used" => shape.blake3_used = num(v)?,
                "small" => shape.small_rows = num(v)?,
                "wide" => {
                    let (c, r) = v.split_once('x').ok_or("wide=<cols>x<rows>")?;
                    shape.wide_cols = num(c)?;
                    shape.wide_rows = num(r)?;
                }
                _ => return Err(format!("unknown key {k}")),
            }
        }
        let rows = [shape.blake3_rows, shape.small_rows]
            .into_iter()
            .chain((shape.wide_cols > 0).then_some(shape.wide_rows));
        for r in rows {
            if !r.is_power_of_two() || r < MIN_TABLE_HEIGHT {
                return Err(format!(
                    "{r} rows: need a power of two >= {MIN_TABLE_HEIGHT}"
                ));
            }
        }
        if shape.blake3_used > shape.blake3_rows || !shape.wide_cols.is_multiple_of(2) {
            return Err("blake3_used > blake3 rows, or odd wide column count".into());
        }
        Ok(shape)
    }

    pub fn build(&self) -> Batch {
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        push_cube_pair(&mut batch, self.small_rows);
        let mut x = 0x0123_4567_89ab_cdefu64;
        let compressions: Vec<Compression> = (0..self.blake3_used)
            .map(|i| Compression {
                cv: IV,
                block: core::array::from_fn(|_| splitmix(&mut x) as u32),
                counter: i as u64,
                block_len: 64,
                flags: 0,
            })
            .collect();
        push_blake3(&mut batch, &compressions, self.blake3_rows);
        let perms: Vec<[u64; 25]> = (0..self.keccak_perms)
            .map(|_| core::array::from_fn(|_| splitmix(&mut x)))
            .collect();
        push_keccak(&mut batch, &perms);
        if self.wide_cols > 0 {
            batch.push(
                Table::Wide(WideAir {
                    width: self.wide_cols,
                    height: self.wide_rows,
                }),
                wide_trace(self.wide_cols, self.wide_rows, &mut x),
            );
        }
        batch
    }
}

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn wide_trace(width: usize, rows: usize, x: &mut u64) -> RowMajorMatrix<Val> {
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    let h = width / 2;
    let mut v = Val::zero_vec(width * rows);
    for row in v.chunks_exact_mut(width) {
        for cell in &mut row[..h] {
            *cell = Val::from_u64(splitmix(x) % Val::ORDER_U64);
        }
        for i in 0..h {
            row[h + i] = row[i].square() * row[(i + 1) % h];
        }
    }
    RowMajorMatrix::new(v, width)
}

#[derive(Clone, Debug)]
pub struct BenchReport {
    pub cells: usize,
    pub tables: Vec<(usize, usize)>,
    pub trace_ms: f64,
    pub setup_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
}

impl fmt::Display for BenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cells={} tables(w,h)={:?} trace_ms={:.1} setup_ms={:.1} prove_ms={:.1} \
             verify_ms={:.1} proof_bytes={}",
            self.cells,
            self.tables,
            self.trace_ms,
            self.setup_ms,
            self.prove_ms,
            self.verify_ms,
            self.proof_bytes
        )
    }
}

/// Builds, proves and verifies `shape`; `now` returns milliseconds from any fixed origin.
pub fn run(shape: &BenchShape, now: &dyn Fn() -> f64) -> Result<BenchReport, StarkError> {
    use p3_matrix::Matrix;
    let t0 = now();
    let batch = shape.build();
    let t1 = now();
    let heights = batch.heights();
    let pvs = vec![vec![]; batch.airs.len()];
    let data = setup(&PublicConfig::new(), &batch.airs, &heights)?;
    let t2 = now();
    let proof = prove(
        &ProverConfig::from_os()?,
        &data,
        &batch.airs,
        &batch.traces,
        &pvs,
    )?;
    let t3 = now();
    verify(
        &PublicConfig::new(),
        &data.common,
        &batch.airs,
        &heights,
        &proof,
        &pvs,
    )?;
    let t4 = now();
    let proof_bytes = postcard::to_allocvec(&proof)
        .map_err(|e| StarkError::Prove(e.to_string()))?
        .len();
    Ok(BenchReport {
        cells: batch.cells(),
        tables: batch
            .traces
            .iter()
            .map(|t| (t.width(), t.height()))
            .collect(),
        trace_ms: t1 - t0,
        setup_ms: t2 - t1,
        prove_ms: t3 - t2,
        verify_ms: t4 - t3,
        proof_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_overrides_the_target() {
        let s = BenchShape::parse("keccak=4,wide=0x0").unwrap();
        assert_eq!(s.keccak_perms, 4);
        assert_eq!(s.wide_cols, 0);
        assert_eq!(BenchShape::parse("target").unwrap(), BenchShape::target());
        assert!(BenchShape::parse("blake3=64").is_err());
        assert!(BenchShape::parse("bogus=1").is_err());
    }

    #[test]
    fn small_bench_shape_proves() {
        let shape = BenchShape::parse("keccak=3,blake3_used=8,wide=16x128").unwrap();
        let start = std::time::Instant::now();
        let now = || start.elapsed().as_secs_f64() * 1e3;
        let report = run(&shape, &now).unwrap();
        assert!(report.proof_bytes > 0);
    }
}

//! Chunking (README §Chunks): the capacities, the ranges the verifier derives from `N`, the list
//! sizes and `ν`, and each chunk's public side. Chunk `x` holds log entries `[e0, e1)`, sorted rows
//! `[e0, e1)` and table rows `[c0, c1)`.

use p3_keccak_air::NUM_ROUNDS;

use crate::logup::Challenges;
use crate::native::{MAX_CENSUS, MAX_ENTRIES, MAX_WARDENS, PADS_PER_BLOCK, SelectionPublic};

/// T_keccak height of a full chunk, as the tally's: its LDE stays under about 12 GB at P16.
pub const CHUNK_LOG_HEIGHT: u32 = 14;
pub const MAX_PERMS: usize = (1 << CHUNK_LOG_HEIGHT) / NUM_ROUNDS;
/// Table rows (census then dummies) per chunk.
pub const CENSUS_CAP: usize = 2048;
/// Data limbs a commit block absorbs: 96 bytes.
pub const BLOCK_LIMBS: usize = 48;
/// Committed limbs of a sorted row: 16 of the voter id, 2 of `ord`, `dummy + 2b`.
pub const SORT_LIMBS: usize = 19;

/// The round-1 data of a chunk: one limb per entry, 19 per sorted row, 2 per table row.
pub const fn data_len(n: usize, nc: usize) -> usize {
    (1 + SORT_LIMBS) * n + 2 * nc
}

pub const fn blocks(n: usize, nc: usize) -> usize {
    let b = data_len(n, nc).div_ceil(BLOCK_LIMBS);
    if b == 0 { 1 } else { b }
}

/// Keccak-f permutations of a chunk: handles, tags and pads, commit blocks and the boundary
/// commitments.
pub const fn perms(n: usize, nc: usize, nu: usize, has_in: bool, has_out: bool) -> usize {
    let flags = if has_tags(n, has_in) {
        nu * (1 + n.div_ceil(PADS_PER_BLOCK))
    } else {
        0
    };
    n + flags + blocks(n, nc) + has_in as usize + has_out as usize
}

/// Whether a chunk opens the flag-key tags: with entries, and chunk 0 always, so an empty log
/// opens them too.
pub const fn has_tags(n: usize, has_in: bool) -> bool {
    n > 0 || !has_in
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub entries: usize,
    pub census: usize,
}

impl Caps {
    /// The protocol's capacities: the most entries (a multiple of 8) whose full chunk fits
    /// `MAX_PERMS`; 168 at `ν = 16`, 288 at `ν = 5`.
    pub const fn protocol(nu: usize) -> Self {
        let mut c = PADS_PER_BLOCK;
        while perms(c + PADS_PER_BLOCK, CENSUS_CAP, nu, true, true) <= MAX_PERMS {
            c += PADS_PER_BLOCK;
        }
        Self {
            entries: c,
            census: CENSUS_CAP,
        }
    }
}

/// The most chunks a proof the verifier accepts can have: 512, from the table cap at any `ν`.
pub const MAX_CHUNKS: usize = {
    let (mut nu, mut most) = (1, 0);
    while nu <= MAX_WARDENS {
        let e = MAX_ENTRIES.div_ceil(Caps::protocol(nu).entries);
        let t = MAX_CENSUS.div_ceil(CENSUS_CAP);
        let m = if e > t { e } else { t };
        if m > most {
            most = m;
        }
        nu += 1;
    }
    most
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub e0: usize,
    pub e1: usize,
    pub c0: usize,
    pub c1: usize,
}

/// `max(⌈N / c_e⌉, ⌈|table| / c_t⌉, 1)` chunks; entries and table rows fill them in order.
pub fn ranges(n: usize, table: usize, caps: Caps) -> Vec<Range> {
    let m = n
        .div_ceil(caps.entries)
        .max(table.div_ceil(caps.census))
        .max(1);
    (0..m)
        .map(|x| Range {
            e0: (x * caps.entries).min(n),
            e1: ((x + 1) * caps.entries).min(n),
            c0: (x * caps.census).min(table),
            c1: ((x + 1) * caps.census).min(table),
        })
        .collect()
}

/// One chunk's public side, built by the verifier from the statement and the blob's commitments.
#[derive(Clone, Debug)]
pub struct ChunkPublic {
    pub x: usize,
    pub chunks: usize,
    pub n_total: usize,
    pub nu: usize,
    pub theta: usize,
    pub e0: usize,
    pub eid: [u8; 32],
    pub handles: Vec<[u8; 32]>,
    pub ords: Vec<u32>,
    pub excl: Vec<bool>,
    /// `f~_{k,i}` of the chunk's entries at `v·ν + i − 1`.
    pub flags: Vec<u64>,
    pub tags: Vec<[u8; 32]>,
    pub table: Vec<([u8; 32], bool)>,
    /// The challenge seed `T`.
    pub t: [u8; 32],
    /// `D_x`, the round-1 commitment.
    pub d: [u8; 32],
    /// `C_x` unless `x = 0`.
    pub c_in: Option<[u8; 32]>,
    /// `C_{x+1}` unless last.
    pub c_out: Option<[u8; 32]>,
    /// Revealed by the last chunk only.
    pub n_selected: Option<u64>,
    pub ch: Challenges,
}

impl ChunkPublic {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        p: &SelectionPublic,
        r: &Range,
        x: usize,
        chunks: usize,
        table: &[([u8; 32], bool)],
        excl: &[bool],
        t: [u8; 32],
        d: [u8; 32],
        c_in: Option<[u8; 32]>,
        c_out: Option<[u8; 32]>,
        n_selected: Option<u64>,
    ) -> Self {
        let nu = p.nu();
        Self {
            x,
            chunks,
            n_total: p.n(),
            nu,
            theta: p.theta(),
            e0: r.e0,
            eid: p.eid,
            handles: p.handles[r.e0..r.e1].to_vec(),
            ords: p.ords[r.e0..r.e1].to_vec(),
            excl: excl[r.e0..r.e1].to_vec(),
            flags: p.flags[r.e0 * nu..r.e1 * nu].to_vec(),
            tags: p.flag_tags.clone(),
            table: table[r.c0..r.c1].to_vec(),
            t,
            d,
            c_in,
            c_out,
            n_selected,
            ch: Challenges::derive(&t),
        }
    }

    pub fn n(&self) -> usize {
        self.handles.len()
    }

    pub fn nc(&self) -> usize {
        self.table.len()
    }

    pub fn has_in(&self) -> bool {
        self.x > 0
    }

    pub fn has_out(&self) -> bool {
        self.x + 1 < self.chunks
    }

    pub fn is_final(&self) -> bool {
        !self.has_out()
    }

    /// Whether the chunk's last sorted row has a successor, in the next chunk.
    pub fn succ(&self) -> bool {
        self.n() > 0 && self.e0 + self.n() < self.n_total
    }

    /// Pad blocks of the chunk's entries, from block `e0 / 8`.
    pub fn pad_blocks(&self) -> usize {
        self.n().div_ceil(PADS_PER_BLOCK)
    }

    pub fn perms(&self) -> usize {
        perms(self.n(), self.nc(), self.nu, self.has_in(), self.has_out())
    }

    /// The shape is consistent: entries start on a pad block and the flags fit.
    pub fn well_formed(&self) -> bool {
        (self.n() == 0 || self.e0.is_multiple_of(PADS_PER_BLOCK))
            && self.flags.len() == self.n() * self.nu
            && self.ords.len() == self.n()
            && self.excl.len() == self.n()
            && self.tags.len() == self.nu
            && self.c_in.is_some() == self.has_in()
            && self.c_out.is_some() == self.has_out()
            && self.n_selected.is_some() == self.is_final()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities_fill_a_chunk() {
        for nu in 1..=16 {
            let c = Caps::protocol(nu);
            assert!(c.entries.is_multiple_of(8) && c.entries >= 8, "nu {nu}");
            assert!(perms(c.entries, CENSUS_CAP, nu, true, true) <= MAX_PERMS);
            assert!(perms(c.entries + 8, CENSUS_CAP, nu, true, true) > MAX_PERMS);
        }
        assert_eq!(Caps::protocol(16).entries, 168);
        assert_eq!(Caps::protocol(5).entries, 288);
    }

    #[test]
    fn ranges_cover_both_lists() {
        let caps = Caps {
            entries: 8,
            census: 4,
        };
        let r = ranges(20, 5, caps);
        assert_eq!(r.len(), 3);
        assert_eq!((r[2].e0, r[2].e1, r[2].c0, r[2].c1), (16, 20, 5, 5));
        let r = ranges(3, 13, caps);
        assert_eq!(r.len(), 4);
        assert_eq!((r[1].e0, r[1].e1, r[1].c0, r[1].c1), (3, 3, 4, 8));
        assert_eq!(ranges(0, 0, caps).len(), 1);
    }
}

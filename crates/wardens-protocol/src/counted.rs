//! The counted set as a Merkle tree over its package digests, sorted, so a voter can check its
//! package's membership, or its absence, with a path of about log2 |C| digests (SPEC.md "Light
//! receipt check"). The tree's shape follows from the leaf count alone: each level pairs its
//! nodes left to right and carries an odd last node up unchanged.
use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, h};

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::tags::hash as ht;

/// The root of an empty tree.
const EMPTY_ROOT: Digest = [0; 32];

fn node(left: &Digest, right: &Digest) -> Digest {
    h(ht::COUNTED_NODE, &[left, right])
}

/// `H("counted-root", election_id || count || root)`: the counted-set digest a freeze binds.
pub fn root_digest(election_id: &ElectionId, count: u64, root: &Digest) -> Digest {
    let mut w = Writer::with_capacity(72);
    w.raw(election_id).u64(count).raw(root);
    h(ht::COUNTED_ROOT, &[&w.finish()])
}

/// Nodes on each level of a tree over `count` leaves, leaves first, up to the root's level.
pub fn level_widths(count: u64) -> Vec<u64> {
    let mut widths = vec![count];
    let mut w = count;
    while w > 1 {
        w = w.div_ceil(2);
        widths.push(w);
    }
    widths
}

/// Every level of the tree, leaves (sorted digests) first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedTree {
    levels: Vec<Vec<Digest>>,
}

/// Every level over `leaves`, leaves first, pairing with `node`: the shape the counted tree and
/// the proofs tree (`crate::proofs`) share.
pub(crate) fn build_levels(
    leaves: Vec<Digest>,
    node: fn(&Digest, &Digest) -> Digest,
) -> Vec<Vec<Digest>> {
    let mut levels = vec![leaves];
    while let Some(top) = levels.last().filter(|l| l.len() > 1) {
        let next = top
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => node(l, r),
                [one] => *one,
                _ => EMPTY_ROOT,
            })
            .collect();
        levels.push(next);
    }
    levels
}

/// The root of `levels`; [`EMPTY_ROOT`] for no leaves.
pub(crate) fn root_of(levels: &[Vec<Digest>]) -> Digest {
    match levels.last().map(|l| l.as_slice()) {
        Some([root]) => *root,
        _ => EMPTY_ROOT,
    }
}

impl CountedTree {
    pub fn new(digests: impl IntoIterator<Item = Digest>) -> CountedTree {
        let mut leaves: Vec<Digest> = digests.into_iter().collect();
        leaves.sort_unstable();
        CountedTree {
            levels: build_levels(leaves, node),
        }
    }

    pub fn count(&self) -> u64 {
        self.levels
            .first()
            .map_or(0, |l| u64::try_from(l.len()).unwrap_or(u64::MAX))
    }

    pub fn root(&self) -> Digest {
        root_of(&self.levels)
    }

    pub fn digest(&self, election_id: &ElectionId) -> Digest {
        root_digest(election_id, self.count(), &self.root())
    }

    /// Leaves first; level `j` has `level_widths(count)[j]` nodes.
    pub fn levels(&self) -> &[Vec<Digest>] {
        &self.levels
    }

    pub fn prove(&self, receipt: &Digest) -> CountedProof {
        let read = |level: usize, i: u64| {
            usize::try_from(i)
                .ok()
                .and_then(|i| self.levels.get(level)?.get(i).copied())
                .ok_or(TallyError::BadCountedProof)
        };
        // Every index `prove_with` asks for is inside its level.
        prove_with(self.count(), receipt, read).unwrap_or(CountedProof::Absent {
            below: None,
            above: None,
        })
    }
}

/// One leaf and the siblings from it up to the root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafPath {
    pub position: u64,
    pub leaf: Digest,
    pub siblings: Vec<Digest>,
}

/// Membership of a package digest in the counted set, or its absence: the two neighbouring
/// leaves around it (one at either end of the sorted leaves, none for an empty set).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountedProof {
    Member(LeafPath),
    Absent {
        below: Option<LeafPath>,
        above: Option<LeafPath>,
    },
}

/// Builds the proof for `receipt` from a tree over `count` leaves whose node `i` of `level` is
/// `read(level, i)`, reading about 2 log2(count) nodes: the hub reads them from its store.
pub fn prove_with<E>(
    count: u64,
    receipt: &Digest,
    mut read: impl FnMut(usize, u64) -> Result<Digest, E>,
) -> Result<CountedProof, E> {
    // The first leaf not below `receipt`.
    let (mut lo, mut hi) = (0u64, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if read(0, mid)? < *receipt {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let found = lo < count && read(0, lo)? == *receipt;
    let mut path = |position: u64| path_at(count, position, &mut read);
    if found {
        return Ok(CountedProof::Member(path(lo)?));
    }
    let below = if lo > 0 { Some(path(lo - 1)?) } else { None };
    let above = if lo < count { Some(path(lo)?) } else { None };
    Ok(CountedProof::Absent { below, above })
}

/// The path of leaf `position` in a tree over `count` leaves whose node `i` of `level` is
/// `read(level, i)`; `position` must be below `count`.
pub(crate) fn path_at<E>(
    count: u64,
    position: u64,
    read: &mut impl FnMut(usize, u64) -> Result<Digest, E>,
) -> Result<LeafPath, E> {
    let leaf = read(0, position)?;
    let mut siblings = Vec::new();
    let (mut i, mut width, mut level) = (position, count, 0usize);
    while width > 1 {
        if i % 2 == 1 {
            siblings.push(read(level, i - 1)?);
        } else if i + 1 < width {
            siblings.push(read(level, i + 1)?);
        }
        i /= 2;
        width = width.div_ceil(2);
        level += 1;
    }
    Ok(LeafPath {
        position,
        leaf,
        siblings,
    })
}

impl LeafPath {
    /// The root this path gives in a tree over `count` leaves; `None` when the path does not
    /// have the shape that position and count fix.
    fn root(&self, count: u64) -> Option<Digest> {
        self.root_with(count, node)
    }

    /// [`Self::root`] for a tree whose inner nodes are `node`.
    pub(crate) fn root_with(
        &self,
        count: u64,
        node: fn(&Digest, &Digest) -> Digest,
    ) -> Option<Digest> {
        if self.position >= count {
            return None;
        }
        let mut siblings = self.siblings.iter();
        let (mut acc, mut i, mut width) = (self.leaf, self.position, count);
        while width > 1 {
            if i % 2 == 1 {
                acc = node(siblings.next()?, &acc);
            } else if i + 1 < width {
                acc = node(&acc, siblings.next()?);
            }
            i /= 2;
            width = width.div_ceil(2);
        }
        siblings.next().is_none().then_some(acc)
    }

    fn opens(&self, election_id: &ElectionId, count: u64, digest: &Digest) -> bool {
        self.root(count)
            .is_some_and(|root| root_digest(election_id, count, &root) == *digest)
    }
}

impl CountedProof {
    /// `true` if `receipt` is a leaf of the counted set whose digest (with `count` leaves) is
    /// `digest`, `false` if the proof shows it is not; an error if the proof shows neither.
    pub fn verify(
        &self,
        election_id: &ElectionId,
        count: u64,
        digest: &Digest,
        receipt: &Digest,
    ) -> Result<bool, TallyError> {
        let shown = match self {
            CountedProof::Member(p) => {
                (p.leaf == *receipt && p.opens(election_id, count, digest)).then_some(true)
            }
            CountedProof::Absent { below, above } => {
                let below_ok = below
                    .as_ref()
                    .is_none_or(|b| b.leaf < *receipt && b.opens(election_id, count, digest));
                let above_ok = above
                    .as_ref()
                    .is_none_or(|a| *receipt < a.leaf && a.opens(election_id, count, digest));
                // Neighbours, or the first or last leaf, or an empty set.
                let adjacent = match (below, above) {
                    (Some(b), Some(a)) => b.position.checked_add(1) == Some(a.position),
                    (None, Some(a)) => a.position == 0,
                    (Some(b), None) => b.position.checked_add(1) == Some(count),
                    (None, None) => {
                        count == 0 && root_digest(election_id, 0, &EMPTY_ROOT) == *digest
                    }
                };
                (below_ok && above_ok && adjacent).then_some(false)
            }
        };
        shown.ok_or(TallyError::BadCountedProof)
    }
}

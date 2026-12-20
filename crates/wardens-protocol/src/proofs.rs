//! The proofs root a freeze binds (SPEC.md "Admission rules"): a Merkle tree with the counted
//! tree's shape and leaf order (package digests, sorted), whose leaf for each counted package is
//! `H("proofs-leaf", pkg_digest || body_hash)`, so a freeze quorum attests which bodies it checked.
use wardens_crypto::{Digest, h};

use crate::counted::{LeafPath, build_levels, path_at, root_of};
use crate::tags::hash as ht;

/// The leaf of a counted package and the body it was checked from.
pub fn leaf(pkg: &Digest, body_hash: &Digest) -> Digest {
    h(ht::PROOFS_LEAF, &[pkg, body_hash])
}

fn node(left: &Digest, right: &Digest) -> Digest {
    h(ht::PROOFS_NODE, &[left, right])
}

/// Every level of the tree, leaves first, and the package digest of each leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofsTree {
    pkgs: Vec<Digest>,
    levels: Vec<Vec<Digest>>,
}

impl ProofsTree {
    /// Over `(package digest, body_hash)` pairs in any order; leaves sorted by package digest.
    pub fn new(pairs: impl IntoIterator<Item = (Digest, Digest)>) -> ProofsTree {
        let mut pairs: Vec<(Digest, Digest)> = pairs.into_iter().collect();
        pairs.sort_unstable();
        let leaves = pairs.iter().map(|(p, b)| leaf(p, b)).collect();
        ProofsTree {
            pkgs: pairs.into_iter().map(|(p, _)| p).collect(),
            levels: build_levels(leaves, node),
        }
    }

    /// `[0; 32]` for an empty counted set.
    pub fn root(&self) -> Digest {
        root_of(&self.levels)
    }

    pub fn count(&self) -> u64 {
        u64::try_from(self.pkgs.len()).unwrap_or(u64::MAX)
    }

    /// Leaves first; level `j` has `counted::level_widths(count)[j]` nodes.
    pub fn levels(&self) -> &[Vec<Digest>] {
        &self.levels
    }

    /// The inclusion path of package `pkg`'s leaf; `None` if it is not counted.
    pub fn path(&self, pkg: &Digest) -> Option<LeafPath> {
        let position = u64::try_from(self.pkgs.binary_search(pkg).ok()?).ok()?;
        let mut read = |level: usize, i: u64| {
            usize::try_from(i)
                .ok()
                .and_then(|i| self.levels.get(level)?.get(i).copied())
                .ok_or(())
        };
        path_at(self.count(), position, &mut read).ok()
    }
}

/// The path of leaf `position` in a tree over `count` leaves whose node `i` of `level` is
/// `read(level, i)`: the hub reads the nodes from its store. `position` must be below `count`.
pub fn path_with<E>(
    count: u64,
    position: u64,
    mut read: impl FnMut(usize, u64) -> Result<Digest, E>,
) -> Result<LeafPath, E> {
    path_at(count, position, &mut read)
}

/// `path` proves that `(pkg, body_hash)` is a leaf of the tree over `count` leaves with `root`;
/// a path whose shape does not fit its position and `count` proves nothing.
pub fn verify_path(
    root: &Digest,
    count: u64,
    pkg: &Digest,
    body_hash: &Digest,
    path: &LeafPath,
) -> bool {
    path.leaf == leaf(pkg, body_hash) && path.root_with(count, node).is_some_and(|r| r == *root)
}

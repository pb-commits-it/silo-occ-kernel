//! Ordered B-tree leaf directory with split-before-insert versioning for
//! phantom-free half-open `[low, high)` range scans.

use std::collections::BTreeMap;
use std::rc::Rc;

/// Stable identifier of a leaf node in [`RangeIndex`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RangeLeafId(pub u64);

/// Maximum number of keys stored in a single leaf before splitting prior to insert.
pub const MAX_LEAF_KEYS: usize = 8;

/// Result returned by [`RangeIndex::insert_key`] describing any pre-insert leaf split
/// and the destination leaf version after insertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsertOutcome {
    pub pre_split_leaf_id: RangeLeafId,
    /// `(right_leaf_id, split_key, right_leaf_final_version)` when a split occurred.
    pub split: Option<(RangeLeafId, Rc<str>, u64)>,
    pub dest_leaf_id: RangeLeafId,
    pub dest_new_version: u64,
}

#[derive(Clone, Debug)]
struct RangeLeaf {
    id: RangeLeafId,
    low: Option<Rc<str>>,
    high: Option<Rc<str>>,
    keys: Vec<Rc<str>>,
    version: u64,
}

impl RangeLeaf {
    fn overlaps_range(&self, low: &str, high: &str) -> bool {
        let low_lt_query_high = match &self.low {
            None => true,
            Some(lo) => lo.as_ref() < high,
        };
        let query_low_lt_high = match &self.high {
            None => true,
            Some(hi) => low < hi.as_ref(),
        };
        low_lt_query_high && query_low_lt_high
    }
}

/// Deterministic ordered leaf index partitioning `(-inf, +inf)` into non-overlapping
/// half-open intervals `[low, high)` in ascending UTF-8 byte order.
#[derive(Clone, Debug)]
pub struct RangeIndex {
    leaves: Vec<RangeLeaf>,
    id_to_pos: BTreeMap<RangeLeafId, usize>,
    next_leaf_id: u64,
}

impl Default for RangeIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl RangeIndex {
    pub fn new() -> Self {
        let root_id = RangeLeafId(1);
        let mut id_to_pos = BTreeMap::new();
        id_to_pos.insert(root_id, 0);
        Self {
            leaves: vec![RangeLeaf {
                id: root_id,
                low: None,
                high: None,
                keys: Vec::new(),
                version: 1,
            }],
            id_to_pos,
            next_leaf_id: 2,
        }
    }

    fn rebuild_id_index(&mut self) {
        self.id_to_pos.clear();
        for (idx, leaf) in self.leaves.iter().enumerate() {
            self.id_to_pos.insert(leaf.id, idx);
        }
    }

    fn leaf_pos_for_key(&self, key: &str) -> usize {
        self.leaves
            .partition_point(|leaf| leaf.high.as_deref().is_some_and(|hi| hi <= key))
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    pub fn leaf_for_key(&self, key: &str) -> (RangeLeafId, u64) {
        let idx = self.leaf_pos_for_key(key);
        let leaf = &self.leaves[idx];
        (leaf.id, leaf.version)
    }

    pub fn leaf_version(&self, id: RangeLeafId) -> Option<u64> {
        self.id_to_pos.get(&id).map(|&idx| self.leaves[idx].version)
    }

    pub fn leaf_overlaps_range(&self, id: RangeLeafId, low: &str, high: &str) -> bool {
        if low >= high {
            return false;
        }
        self.id_to_pos
            .get(&id)
            .is_some_and(|&idx| self.leaves[idx].overlaps_range(low, high))
    }

    /// Returns all `(leaf_id, version)` pairs whose interval intersects `[low, high)`
    /// in ascending key-interval order.
    pub fn overlapping_leaves(&self, low: &str, high: &str) -> Vec<(RangeLeafId, u64)> {
        if low >= high {
            return Vec::new();
        }
        let start = self.leaf_pos_for_key(low);
        let mut out = Vec::new();
        for leaf in &self.leaves[start..] {
            if let Some(ref lo) = leaf.low {
                if lo.as_ref() >= high {
                    break;
                }
            }
            if leaf.overlaps_range(low, high) {
                out.push((leaf.id, leaf.version));
            }
        }
        out
    }

    /// Returns all keys currently tracked in the index in ascending UTF-8 order.
    pub fn all_keys(&self) -> Vec<Rc<str>> {
        let mut out = Vec::new();
        for leaf in &self.leaves {
            out.extend(leaf.keys.iter().cloned());
        }
        out
    }

    /// Inserts `key` using split-before-insert versioning:
    /// 1. If the containing leaf has `>= MAX_LEAF_KEYS`, split it at `MAX_LEAF_KEYS / 2`
    ///    and bump the left leaf's version.
    /// 2. Route `key` to its post-split destination leaf, insert `key`, and bump only
    ///    the destination leaf's version.
    pub fn insert_key(&mut self, key: Rc<str>) -> InsertOutcome {
        self.insert_key_internal(key, false)
    }

    pub(crate) fn insert_key_internal(
        &mut self,
        key: Rc<str>,
        skip_split_bump: bool,
    ) -> InsertOutcome {
        let idx = self.leaf_pos_for_key(&key);
        let pre_split_leaf_id = self.leaves[idx].id;

        // If key already exists in this leaf, no split or duplicate insertion is needed.
        if self.leaves[idx]
            .keys
            .binary_search_by(|k| k.as_ref().cmp(key.as_ref()))
            .is_ok()
        {
            let ver = self.leaves[idx].version;
            return InsertOutcome {
                pre_split_leaf_id,
                split: None,
                dest_leaf_id: pre_split_leaf_id,
                dest_new_version: ver,
            };
        }

        let mut split_meta: Option<(usize, RangeLeafId, Rc<str>)> = None;
        let dest_idx = if self.leaves[idx].keys.len() >= MAX_LEAF_KEYS {
            let median = MAX_LEAF_KEYS / 2;
            let right_keys = self.leaves[idx].keys.split_off(median);
            let split_key = Rc::clone(&right_keys[0]);
            let old_high = self.leaves[idx].high.clone();
            self.leaves[idx].high = Some(Rc::clone(&split_key));
            if !skip_split_bump {
                self.leaves[idx].version = self.leaves[idx]
                    .version
                    .checked_add(1)
                    .expect("range leaf version overflow");
            }

            let right_id = RangeLeafId(self.next_leaf_id);
            self.next_leaf_id = self
                .next_leaf_id
                .checked_add(1)
                .expect("range leaf id overflow");
            let right_leaf = RangeLeaf {
                id: right_id,
                low: Some(Rc::clone(&split_key)),
                high: old_high,
                keys: right_keys,
                version: 1,
            };
            let right_pos = idx + 1;
            self.leaves.insert(right_pos, right_leaf);
            self.rebuild_id_index();

            let dest = if key.as_ref() < split_key.as_ref() {
                idx
            } else {
                right_pos
            };
            split_meta = Some((right_pos, right_id, split_key));
            dest
        } else {
            idx
        };

        let dest_leaf = &mut self.leaves[dest_idx];
        if let Err(pos) = dest_leaf
            .keys
            .binary_search_by(|k| k.as_ref().cmp(key.as_ref()))
        {
            dest_leaf.keys.insert(pos, key);
            dest_leaf.version = dest_leaf
                .version
                .checked_add(1)
                .expect("range leaf version overflow");
        }
        let dest_leaf_id = dest_leaf.id;
        let dest_new_version = dest_leaf.version;

        let split = split_meta.map(|(right_pos, right_id, split_key)| {
            (right_id, split_key, self.leaves[right_pos].version)
        });

        InsertOutcome {
            pre_split_leaf_id,
            split,
            dest_leaf_id,
            dest_new_version,
        }
    }

    /// Removes an uncommitted placeholder key on rollback and bumps its leaf version.
    pub fn remove_placeholder_key(&mut self, key: &str) {
        let idx = self.leaf_pos_for_key(key);
        let leaf = &mut self.leaves[idx];
        if let Ok(pos) = leaf.keys.binary_search_by(|k| k.as_ref().cmp(key)) {
            leaf.keys.remove(pos);
            leaf.version = leaf
                .version
                .checked_add(1)
                .expect("range leaf version overflow");
        }
    }

    /// Bumps the version of the leaf containing `key` (used on delete or tombstone resurrection).
    pub fn bump_leaf_for_key(&mut self, key: &str) {
        let idx = self.leaf_pos_for_key(key);
        let leaf = &mut self.leaves[idx];
        leaf.version = leaf
            .version
            .checked_add(1)
            .expect("range leaf version overflow");
    }

    /// Quiescent maintenance helper that merges empty leaves back into adjacent siblings
    /// while preserving the exact contiguous partition of `(-inf, +inf)`.
    ///
    /// Must only be called when zero active transactions hold a recorded `node_set`.
    pub fn prune_empty_leaves(&mut self) -> usize {
        let mut pruned = 0usize;
        let mut i = 0usize;
        while self.leaves.len() > 1 && i < self.leaves.len() {
            if self.leaves[i].keys.is_empty() {
                if i > 0 {
                    let removed = self.leaves.remove(i);
                    let prev = &mut self.leaves[i - 1];
                    prev.high = removed.high;
                    prev.version = prev
                        .version
                        .checked_add(1)
                        .expect("range leaf version overflow");
                } else {
                    let _removed = self.leaves.remove(0);
                    let next = &mut self.leaves[0];
                    next.low = None;
                    next.version = next
                        .version
                        .checked_add(1)
                        .expect("range leaf version overflow");
                }
                pruned += 1;
            } else {
                i += 1;
            }
        }
        if pruned > 0 {
            self.rebuild_id_index();
        }
        pruned
    }
}

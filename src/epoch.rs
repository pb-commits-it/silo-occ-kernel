//! Epoch watermarking, active-worker tracking, and MVCC history reclamation bounds.

use std::collections::BTreeMap;

/// Summary of a single MVCC historical-version garbage-collection pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcStats {
    pub reclaimed_history_entries: usize,
    pub new_gc_floor_epoch: u32,
}

/// Tracks active OCC start epochs, per-worker active epochs, active snapshot epochs,
/// and the monotonic GC floor epoch.
///
/// `gc_floor_epoch` initializes strictly to `0` and advances only when `gc_epochs`
/// runs, so snapshot lower-bound checks against `max_seed_epoch` remain orthogonal
/// prior to garbage collection.
#[derive(Clone, Debug)]
pub struct EpochTracker {
    active_occ_epochs: BTreeMap<u32, usize>,
    worker_active_epochs: Vec<BTreeMap<u32, usize>>,
    active_snapshot_epochs: BTreeMap<u32, usize>,
    gc_floor_epoch: u32,
}

impl EpochTracker {
    pub fn new(max_workers: usize) -> Self {
        Self {
            active_occ_epochs: BTreeMap::new(),
            worker_active_epochs: vec![BTreeMap::new(); max_workers],
            active_snapshot_epochs: BTreeMap::new(),
            gc_floor_epoch: 0,
        }
    }

    pub fn register_occ(&mut self, worker_id: u32, start_epoch: u32) {
        *self.active_occ_epochs.entry(start_epoch).or_insert(0) += 1;
        if let Some(slot) = self.worker_active_epochs.get_mut(worker_id as usize) {
            *slot.entry(start_epoch).or_insert(0) += 1;
        }
    }

    pub fn unregister_occ(&mut self, worker_id: u32, start_epoch: u32) {
        decrement_ref(&mut self.active_occ_epochs, start_epoch);
        if let Some(slot) = self.worker_active_epochs.get_mut(worker_id as usize) {
            decrement_ref(slot, start_epoch);
        }
    }

    pub fn register_snapshot(&mut self, snapshot_epoch: u32) {
        *self
            .active_snapshot_epochs
            .entry(snapshot_epoch)
            .or_insert(0) += 1;
    }

    pub fn unregister_snapshot(&mut self, snapshot_epoch: u32) {
        decrement_ref(&mut self.active_snapshot_epochs, snapshot_epoch);
    }

    pub fn active_occ_count(&self) -> usize {
        self.active_occ_epochs.values().sum()
    }

    pub fn active_snapshot_count(&self) -> usize {
        self.active_snapshot_epochs.values().sum()
    }

    pub fn worker_epoch(&self, worker_id: u32) -> Option<u32> {
        self.worker_active_epochs
            .get(worker_id as usize)
            .and_then(|m| m.keys().next().copied())
    }

    /// Minimum start epoch across all active OCC transactions, or `global_epoch` if none.
    pub fn min_active_worker_epoch(&self, global_epoch: u32) -> u32 {
        self.active_occ_epochs
            .keys()
            .next()
            .copied()
            .map_or(global_epoch, |ep| ep.min(global_epoch))
    }

    /// Minimum pinned epoch across all active snapshot transactions, if any.
    pub fn min_active_snapshot_epoch(&self) -> Option<u32> {
        self.active_snapshot_epochs.keys().next().copied()
    }

    pub fn gc_floor_epoch(&self) -> u32 {
        self.gc_floor_epoch
    }

    pub fn advance_gc_floor(&mut self, cutoff: u32) -> u32 {
        if cutoff > self.gc_floor_epoch {
            self.gc_floor_epoch = cutoff;
        }
        self.gc_floor_epoch
    }

    /// Highest epoch safe to pin for a read-only snapshot under active-worker watermarking.
    ///
    /// Returns `Some(min(global_epoch, min_active_worker_epoch) - 1)` when that epoch is
    /// at least `max(max_seed_epoch, gc_floor_epoch)`.
    pub fn safe_snapshot_epoch(&self, global_epoch: u32, max_seed_epoch: u32) -> Option<u32> {
        let min_w = self.min_active_worker_epoch(global_epoch);
        let candidate = global_epoch.min(min_w).checked_sub(1)?;
        let lower = max_seed_epoch.max(self.gc_floor_epoch);
        if candidate >= lower {
            Some(candidate)
        } else {
            None
        }
    }

    /// Highest epoch up to which historical versions strictly older than the newest version
    /// at or below the cutoff can be reclaimed without disturbing any active or future snapshot.
    pub fn reclaim_cutoff(
        &self,
        global_epoch: u32,
        max_seed_epoch: u32,
        ignore_active_snapshots: bool,
    ) -> Option<u32> {
        let safe_ep = self.safe_snapshot_epoch(global_epoch, max_seed_epoch)?;
        if ignore_active_snapshots {
            Some(safe_ep)
        } else {
            Some(match self.min_active_snapshot_epoch() {
                Some(min_snap) => safe_ep.min(min_snap),
                None => safe_ep,
            })
        }
    }
}

fn decrement_ref(map: &mut BTreeMap<u32, usize>, key: u32) {
    if let Some(count) = map.get_mut(&key) {
        if *count <= 1 {
            map.remove(&key);
        } else {
            *count -= 1;
        }
    }
}

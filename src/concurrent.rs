//! Multi-threaded 100% safe-Rust (`#![forbid(unsafe_code)]`, `Send + Sync`) Silo 3-phase OCC
//! engine with atomic 64-bit `TidWord` locking, Dekker-safe worker epoch watermarking,
//! abort-free MVCC snapshot reads, phantom-free range scans, per-worker WAL/history buffers,
//! and ownership-enforced quiescent history reclamation.
//!
//! Global lock acquisition hierarchy (strictly total-ordered, zero re-entrant acquisition):
//! `active_snapshots` -> `records` -> `range_index` -> `slot.payload` -> `wal_writer` -> `worker_bufs[0..W]`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::rc::Rc;
use std::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use crate::epoch::GcStats;
use crate::limits::{LimitError, StoreLimits};
use crate::oracle::{
    CommittedTxRecord, CommittedVersion, ExecutionHistory, RangeReadObservation, ReadObservation,
    RealTimeInterval, TxId, WriteRecord,
};
use crate::range::{RangeLeafId, MAX_LEAF_KEYS};
use crate::store::{ProtocolMode, StoreError};
use crate::telemetry::{AbortCategory, AtomicTelemetry, AtomicTelemetrySnapshot, BackoffPolicy};
use crate::tid::{TidVersion, TidWord, LOCK_BIT};
use crate::wal::{WalError, WalFlushStats, WalRecord, WalWriteEntry, WalWriter};

/// Key-value pair returned by concurrent range scans.
pub type ConcurrentScanRow = (Arc<str>, Arc<str>);
type StabilizedRead = (TidWord, Option<Arc<str>>, TxId, usize);

/// Thread-safe seed record (`Arc<str>`) for initializing a [`ConcurrentStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcurrentSeedRecord {
    pub key: Arc<str>,
    pub value: Option<Arc<str>>,
    pub tid: TidWord,
}

impl ConcurrentSeedRecord {
    pub fn present(key: &str, value: &str, tid: TidWord) -> Self {
        Self {
            key: Arc::from(key),
            value: Some(Arc::from(value)),
            tid,
        }
    }

    pub fn tombstone(key: &str, tid: TidWord) -> Self {
        Self {
            key: Arc::from(key),
            value: None,
            tid,
        }
    }
}

/// Thread-safe (`Send + Sync`) abort reason returned by [`ConcurrentTx`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcurrentAbortReason {
    LockedOnRead {
        key: Arc<str>,
    },
    NotLatest {
        key: Arc<str>,
    },
    ReadSetVersionChanged {
        key: Arc<str>,
        expected: TidWord,
        actual: TidWord,
    },
    ReadSetLockedByOther {
        key: Arc<str>,
    },
    WriteLockConflict {
        key: Arc<str>,
    },
    RangeNodeVersionChanged {
        node_id: RangeLeafId,
        expected: u64,
        actual: u64,
    },
    TidSeqOverflow {
        epoch: u32,
    },
    EpochRegression {
        observed: u32,
        current: u32,
    },
    ReadSetCapExceeded {
        limit: usize,
    },
    WriteSetCapExceeded {
        limit: usize,
    },
    RangeScanCapExceeded {
        limit: usize,
    },
    ScanResultCapExceeded {
        limit: usize,
    },
    MaxKeysExceeded {
        limit: usize,
    },
    HistoryCapExceeded {
        key: Arc<str>,
        limit: usize,
    },
    TotalHistoryCapExceeded {
        limit: usize,
    },
    InvalidRangeBounds {
        low: Arc<str>,
        high: Arc<str>,
    },
    InvalidKey {
        reason: String,
    },
    ValueTooLarge {
        len: usize,
        max: usize,
    },
    InvalidWorkerId {
        worker_id: usize,
        max_workers: usize,
    },
    /// Rejects opening a second concurrent transaction on a `worker_id` that already has a
    /// live [`ConcurrentTx`]. Each worker slot supports strictly one live transaction at a time.
    WorkerBusy {
        worker_id: usize,
    },
    ClientAbort,
}

impl ConcurrentAbortReason {
    pub fn category(&self) -> AbortCategory {
        match self {
            Self::LockedOnRead { .. } | Self::ReadSetLockedByOther { .. } => {
                AbortCategory::ReadLockConflict
            }
            Self::NotLatest { .. } | Self::ReadSetVersionChanged { .. } => {
                AbortCategory::ReadValidationConflict
            }
            Self::WriteLockConflict { .. } => AbortCategory::WriteLockConflict,
            Self::RangeNodeVersionChanged { .. } => AbortCategory::RangePhantomConflict,
            Self::TidSeqOverflow { .. } | Self::EpochRegression { .. } => {
                AbortCategory::EpochBoundary
            }
            Self::ReadSetCapExceeded { .. }
            | Self::WriteSetCapExceeded { .. }
            | Self::RangeScanCapExceeded { .. }
            | Self::ScanResultCapExceeded { .. }
            | Self::MaxKeysExceeded { .. }
            | Self::HistoryCapExceeded { .. }
            | Self::TotalHistoryCapExceeded { .. }
            | Self::InvalidRangeBounds { .. }
            | Self::InvalidKey { .. }
            | Self::ValueTooLarge { .. }
            | Self::InvalidWorkerId { .. }
            | Self::WorkerBusy { .. } => AbortCategory::ResourceLimit,
            Self::ClientAbort => AbortCategory::ClientOrTraceEnd,
        }
    }

    pub fn is_history_cap(&self) -> bool {
        matches!(
            self,
            Self::HistoryCapExceeded { .. } | Self::TotalHistoryCapExceeded { .. }
        )
    }

    pub fn is_retryable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidRangeBounds { .. }
                | Self::InvalidKey { .. }
                | Self::ValueTooLarge { .. }
                | Self::InvalidWorkerId { .. }
                | Self::WorkerBusy { .. }
                | Self::ClientAbort
        )
    }
}

impl fmt::Display for ConcurrentAbortReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ConcurrentAbortReason {}

/// Structural and operational error type for [`ConcurrentStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcurrentError {
    Store(StoreError),
    Wal(WalError),
    NotQuiescent,
    NoSafeSnapshotEpoch,
    EpochNotSafeToFlush {
        target_epoch: u32,
        safe_epoch: Option<u32>,
    },
    EpochOverflow {
        epoch: u32,
    },
}

impl fmt::Display for ConcurrentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
            Self::Wal(e) => write!(f, "{e}"),
            Self::NotQuiescent => write!(f, "concurrent store is not quiescent"),
            Self::NoSafeSnapshotEpoch => write!(f, "no safe snapshot epoch available"),
            Self::EpochNotSafeToFlush {
                target_epoch,
                safe_epoch,
            } => write!(
                f,
                "target epoch {target_epoch} exceeds safe flush watermark {safe_epoch:?}"
            ),
            Self::EpochOverflow { epoch } => write!(f, "epoch overflow beyond {epoch}"),
        }
    }
}

impl std::error::Error for ConcurrentError {}

/// Always-compiled, inert-by-default commit-phase barriers for deterministic interleaving tests.
#[derive(Clone, Default)]
pub struct PhaseBarrierHooks {
    pub before_phase1: Option<Arc<Barrier>>,
    pub after_phase2: Option<Arc<Barrier>>,
    pub before_phase3: Option<Arc<Barrier>>,
}

struct ConcurrentRangeLeaf {
    id: RangeLeafId,
    low: Option<Arc<str>>,
    high: Option<Arc<str>>,
    keys: Vec<Arc<str>>,
    version: AtomicU64,
}

impl ConcurrentRangeLeaf {
    fn overlaps_range(&self, low: &str, high: &str) -> bool {
        let low_lt_qhigh = match &self.low {
            None => true,
            Some(lo) => lo.as_ref() < high,
        };
        let qlow_lt_high = match &self.high {
            None => true,
            Some(hi) => low < hi.as_ref(),
        };
        low_lt_qhigh && qlow_lt_high
    }
}

struct ConcurrentInsertOutcome {
    pre_split_leaf_id: RangeLeafId,
    pre_split_new_ver: u64,
    split_right: Option<(RangeLeafId, u64)>,
}

struct ConcurrentRangeIndex {
    leaves: Vec<ConcurrentRangeLeaf>,
    id_to_pos: BTreeMap<RangeLeafId, usize>,
    next_leaf_id: u64,
}

impl ConcurrentRangeIndex {
    fn new() -> Self {
        let root_id = RangeLeafId(1);
        let mut id_to_pos = BTreeMap::new();
        id_to_pos.insert(root_id, 0);
        Self {
            leaves: vec![ConcurrentRangeLeaf {
                id: root_id,
                low: None,
                high: None,
                keys: Vec::new(),
                version: AtomicU64::new(1),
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

    fn leaf_for_key(&self, key: &str) -> (RangeLeafId, u64) {
        let leaf = &self.leaves[self.leaf_pos_for_key(key)];
        (leaf.id, leaf.version.load(Ordering::Acquire))
    }

    fn leaf_version(&self, id: RangeLeafId) -> Option<u64> {
        self.id_to_pos
            .get(&id)
            .map(|&idx| self.leaves[idx].version.load(Ordering::Acquire))
    }

    fn leaf_overlaps_range(&self, id: RangeLeafId, low: &str, high: &str) -> bool {
        if low >= high {
            return false;
        }
        self.id_to_pos
            .get(&id)
            .is_some_and(|&idx| self.leaves[idx].overlaps_range(low, high))
    }

    fn overlapping_leaves(&self, low: &str, high: &str) -> Vec<(RangeLeafId, u64)> {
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
                out.push((leaf.id, leaf.version.load(Ordering::Acquire)));
            }
        }
        out
    }

    fn insert_key(&mut self, key: Arc<str>) -> ConcurrentInsertOutcome {
        let idx = self.leaf_pos_for_key(&key);
        let pre_split_leaf_id = self.leaves[idx].id;

        if self.leaves[idx]
            .keys
            .binary_search_by(|k| k.as_ref().cmp(key.as_ref()))
            .is_ok()
        {
            let ver = self.leaves[idx].version.load(Ordering::Acquire);
            return ConcurrentInsertOutcome {
                pre_split_leaf_id,
                pre_split_new_ver: ver,
                split_right: None,
            };
        }

        let mut split_right_pos: Option<(usize, RangeLeafId)> = None;
        let dest_idx = if self.leaves[idx].keys.len() >= MAX_LEAF_KEYS {
            let median = MAX_LEAF_KEYS / 2;
            let right_keys = self.leaves[idx].keys.split_off(median);
            let split_key = Arc::clone(&right_keys[0]);
            let old_high = self.leaves[idx].high.clone();
            self.leaves[idx].high = Some(Arc::clone(&split_key));
            self.leaves[idx].version.fetch_add(1, Ordering::Release);

            let right_id = RangeLeafId(self.next_leaf_id);
            self.next_leaf_id = self
                .next_leaf_id
                .checked_add(1)
                .expect("range leaf id overflow");
            let right_leaf = ConcurrentRangeLeaf {
                id: right_id,
                low: Some(Arc::clone(&split_key)),
                high: old_high,
                keys: right_keys,
                version: AtomicU64::new(1),
            };
            let right_pos = idx + 1;
            self.leaves.insert(right_pos, right_leaf);
            self.rebuild_id_index();

            split_right_pos = Some((right_pos, right_id));
            if key.as_ref() < split_key.as_ref() {
                idx
            } else {
                right_pos
            }
        } else {
            idx
        };

        let dest = &mut self.leaves[dest_idx];
        if let Err(pos) = dest.keys.binary_search_by(|k| k.as_ref().cmp(key.as_ref())) {
            dest.keys.insert(pos, key);
            dest.version.fetch_add(1, Ordering::Release);
        }

        let pre_split_new_ver = self.leaves[idx].version.load(Ordering::Acquire);
        let split_right = split_right_pos
            .map(|(rpos, rid)| (rid, self.leaves[rpos].version.load(Ordering::Acquire)));

        ConcurrentInsertOutcome {
            pre_split_leaf_id,
            pre_split_new_ver,
            split_right,
        }
    }

    fn remove_placeholder_key(&mut self, key: &str) {
        let idx = self.leaf_pos_for_key(key);
        let leaf = &mut self.leaves[idx];
        if let Ok(pos) = leaf.keys.binary_search_by(|k| k.as_ref().cmp(key)) {
            leaf.keys.remove(pos);
            leaf.version.fetch_add(1, Ordering::Release);
        }
    }

    fn bump_leaf_for_key(&self, key: &str) {
        let idx = self.leaf_pos_for_key(key);
        self.leaves[idx].version.fetch_add(1, Ordering::Release);
    }

    fn all_keys(&self) -> Vec<String> {
        let mut out = Vec::new();
        for leaf in &self.leaves {
            for k in &leaf.keys {
                out.push(k.to_string());
            }
        }
        out
    }

    fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Quiescent empty-leaf compaction preserving contiguous partitioning of `(-inf, +inf)`.
    fn prune_empty_leaves(&mut self) -> usize {
        let mut pruned = 0usize;
        let mut i = 0usize;
        while self.leaves.len() > 1 && i < self.leaves.len() {
            if self.leaves[i].keys.is_empty() {
                if i > 0 {
                    let removed = self.leaves.remove(i);
                    let prev = &mut self.leaves[i - 1];
                    prev.high = removed.high;
                    prev.version.fetch_add(1, Ordering::Release);
                } else {
                    let _removed = self.leaves.remove(0);
                    let next = &mut self.leaves[0];
                    next.low = None;
                    next.version.fetch_add(1, Ordering::Release);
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

#[derive(Clone, Debug)]
struct ArchivedSlotVersion {
    tid: TidWord,
    value: Option<Arc<str>>,
    writer_tx: TxId,
    version_idx: usize,
}

#[derive(Clone, Debug)]
struct ConcurrentVersionEntry {
    writer_tx: TxId,
    tid: TidWord,
    value: Option<Arc<str>>,
}

struct SlotPayload {
    /// Stored atomically alongside `head_value` and `history` so snapshot reads are
    /// abort-free and never observe a torn `(tid, value)` pair.
    head_tid: TidWord,
    head_value: Option<Arc<str>>,
    head_writer_tx: TxId,
    head_version_idx: usize,
    history: Vec<ArchivedSlotVersion>,
    version_order: Vec<ConcurrentVersionEntry>,
}

struct ConcurrentSlot {
    tid: AtomicU64,
    lock_owner: AtomicU64,
    is_placeholder: AtomicBool,
    is_detached: AtomicBool,
    payload: RwLock<SlotPayload>,
}

#[derive(Clone)]
struct ConcurrentReadObs {
    key: Arc<str>,
    observed_tid: TidWord,
    value: Option<Arc<str>>,
    source_tx: TxId,
    version_idx: usize,
}

#[derive(Clone)]
struct ConcurrentRangeReadObs {
    low: Arc<str>,
    high: Arc<str>,
    external_present: Vec<(Arc<str>, Arc<str>)>,
    observed_keys: BTreeSet<Arc<str>>,
    self_written_at_scan: BTreeSet<Arc<str>>,
}

#[derive(Clone)]
struct ConcurrentWriteObs {
    key: Arc<str>,
    value: Option<Arc<str>>,
}

#[derive(Clone)]
struct ConcurrentCommittedTx {
    id: TxId,
    label: Arc<str>,
    worker_id: Option<u32>,
    snapshot_epoch: Option<u32>,
    commit_tid: Option<TidWord>,
    delete_only: bool,
    reads: Vec<ConcurrentReadObs>,
    range_reads: Vec<ConcurrentRangeReadObs>,
    writes: Vec<ConcurrentWriteObs>,
    real_time: Option<RealTimeInterval>,
}

#[derive(Default)]
struct WorkerCommitBuf {
    pending_wal: BTreeMap<u32, Vec<WalRecord>>,
    committed_history: Vec<ConcurrentCommittedTx>,
}

/// Multi-threaded 100% safe-Rust Silo OCC key-value store (`Send + Sync`).
///
/// # Worker Exclusivity Contract
/// Each `worker_id` in `0..limits.max_workers` owns a dedicated active-epoch watermark slot,
/// monotonic `worker_last_tid`, and commit buffer. Consequently, each `worker_id` may hold
/// **at most one live [`ConcurrentTx`] at a time** (typically one `worker_id` per OS thread).
/// Attempting to begin a second transaction on an already-active `worker_id` fails closed
/// with [`ConcurrentAbortReason::WorkerBusy`] without disturbing the active transaction.
pub struct ConcurrentStore {
    records: RwLock<BTreeMap<Arc<str>, Arc<ConcurrentSlot>>>,
    range_index: RwLock<ConcurrentRangeIndex>,
    initial_state: BTreeMap<Arc<str>, Arc<str>>,
    global_epoch: AtomicU32,
    durable_epoch: AtomicU32,
    gc_floor_epoch: AtomicU32,
    max_seed_epoch: u32,
    limits: StoreLimits,
    mode: ProtocolMode,
    history_recording: bool,
    worker_active_epoch: Vec<AtomicU64>,
    worker_last_tid: Vec<AtomicU64>,
    worker_bufs: Vec<Mutex<WorkerCommitBuf>>,
    active_snapshots: Mutex<BTreeMap<u32, usize>>,
    snapshot_history: Mutex<Vec<ConcurrentCommittedTx>>,
    wal: Option<Mutex<WalWriter>>,
    next_tx_id: AtomicU32,
    rt_clock: AtomicU64,
    total_history_entries: AtomicUsize,
    telemetry: AtomicTelemetry,
}

impl ConcurrentStore {
    pub fn new(
        initial_epoch: u32,
        initial_records: &[ConcurrentSeedRecord],
        limits: StoreLimits,
        mode: ProtocolMode,
        history_recording: bool,
    ) -> Result<Self, StoreError> {
        let limits = limits.validated().map_err(StoreError::Limit)?;
        if initial_epoch == 0 {
            return Err(StoreError::InvalidInitialEpoch { initial_epoch: 0 });
        }
        if initial_records.len() > limits.max_keys {
            return Err(StoreError::Limit(LimitError::TooManyInitialRecords {
                count: initial_records.len(),
                max: limits.max_keys,
            }));
        }

        let mut records = BTreeMap::new();
        let mut range_index = ConcurrentRangeIndex::new();
        let mut initial_state = BTreeMap::new();
        let mut max_seed_epoch = 0u32;

        for sr in initial_records {
            if sr.key.is_empty() || sr.key.len() > limits.max_key_bytes {
                return Err(StoreError::Limit(LimitError::InvalidKey {
                    reason: format!(
                        "seed key length {} not in 1..={}",
                        sr.key.len(),
                        limits.max_key_bytes
                    ),
                }));
            }
            if records.contains_key(&sr.key) {
                return Err(StoreError::DuplicateSeedKey {
                    key: sr.key.to_string(),
                });
            }
            if sr.tid.is_locked() {
                return Err(StoreError::InvalidSeedTid {
                    key: sr.key.to_string(),
                    reason: "LOCK_BIT must be 0".to_string(),
                });
            }
            if !sr.tid.is_latest() {
                return Err(StoreError::InvalidSeedTid {
                    key: sr.key.to_string(),
                    reason: "LATEST_BIT must be 1".to_string(),
                });
            }
            if sr.tid.epoch() > initial_epoch {
                return Err(StoreError::InvalidSeedTid {
                    key: sr.key.to_string(),
                    reason: format!(
                        "seed epoch {} exceeds initial_epoch {}",
                        sr.tid.epoch(),
                        initial_epoch
                    ),
                });
            }
            if sr.tid.version() <= TidVersion::ZERO {
                return Err(StoreError::InvalidSeedTid {
                    key: sr.key.to_string(),
                    reason: "seed version must be > (0, 0)".to_string(),
                });
            }
            if sr.tid.is_absent() {
                if sr.value.is_some() {
                    return Err(StoreError::InvalidSeedAbsentValue {
                        key: sr.key.to_string(),
                    });
                }
            } else {
                let Some(ref v) = sr.value else {
                    return Err(StoreError::InvalidSeedAbsentValue {
                        key: sr.key.to_string(),
                    });
                };
                if v.len() > limits.max_value_bytes {
                    return Err(StoreError::Limit(LimitError::ValueTooLarge {
                        len: v.len(),
                        max: limits.max_value_bytes,
                    }));
                }
                initial_state.insert(Arc::clone(&sr.key), Arc::clone(v));
            }
            if sr.tid.epoch() > max_seed_epoch {
                max_seed_epoch = sr.tid.epoch();
            }

            let version_order = if history_recording {
                vec![ConcurrentVersionEntry {
                    writer_tx: TxId::GENESIS,
                    tid: sr.tid,
                    value: sr.value.clone(),
                }]
            } else {
                Vec::new()
            };

            let slot = Arc::new(ConcurrentSlot {
                tid: AtomicU64::new(sr.tid.raw()),
                lock_owner: AtomicU64::new(0),
                is_placeholder: AtomicBool::new(false),
                is_detached: AtomicBool::new(false),
                payload: RwLock::new(SlotPayload {
                    head_tid: sr.tid,
                    head_value: sr.value.clone(),
                    head_writer_tx: TxId::GENESIS,
                    head_version_idx: 0,
                    history: Vec::new(),
                    version_order,
                }),
            });
            records.insert(Arc::clone(&sr.key), slot);
            range_index.insert_key(Arc::clone(&sr.key));
        }

        let mut worker_active_epoch = Vec::with_capacity(limits.max_workers);
        let mut worker_last_tid = Vec::with_capacity(limits.max_workers);
        let mut worker_bufs = Vec::with_capacity(limits.max_workers);
        for _ in 0..limits.max_workers {
            worker_active_epoch.push(AtomicU64::new(0));
            worker_last_tid.push(AtomicU64::new(0));
            worker_bufs.push(Mutex::new(WorkerCommitBuf::default()));
        }

        Ok(Self {
            records: RwLock::new(records),
            range_index: RwLock::new(range_index),
            initial_state,
            global_epoch: AtomicU32::new(initial_epoch),
            durable_epoch: AtomicU32::new(0),
            gc_floor_epoch: AtomicU32::new(0),
            max_seed_epoch,
            limits,
            mode,
            history_recording,
            worker_active_epoch,
            worker_last_tid,
            worker_bufs,
            active_snapshots: Mutex::new(BTreeMap::new()),
            snapshot_history: Mutex::new(Vec::new()),
            wal: None,
            next_tx_id: AtomicU32::new(1),
            rt_clock: AtomicU64::new(0),
            total_history_entries: AtomicUsize::new(0),
            telemetry: AtomicTelemetry::new(),
        })
    }

    /// Attaches a durable redo [`WalWriter`] to this store.
    ///
    /// Fails closed if `wal` is poisoned or if `wal.durable_epoch() >= self.global_epoch()`,
    /// ensuring newly committed epochs always advance strictly past the WAL durable floor.
    pub fn with_wal(mut self, wal: WalWriter) -> Result<Self, ConcurrentError> {
        if wal.is_poisoned() {
            return Err(ConcurrentError::Wal(WalError::WriterPoisoned));
        }
        let global = self.global_epoch.load(Ordering::SeqCst);
        let dur = wal.durable_epoch();
        if dur >= global {
            return Err(ConcurrentError::Wal(WalError::NonMonotonicEpoch {
                requested: global,
                durable_epoch: dur,
            }));
        }
        self.durable_epoch.store(dur, Ordering::Release);
        self.wal = Some(Mutex::new(wal));
        Ok(self)
    }

    pub fn global_epoch(&self) -> u32 {
        self.global_epoch.load(Ordering::SeqCst)
    }

    pub fn durable_epoch(&self) -> u32 {
        self.durable_epoch.load(Ordering::Acquire)
    }

    pub fn gc_floor_epoch(&self) -> u32 {
        self.gc_floor_epoch.load(Ordering::SeqCst)
    }

    pub fn limits(&self) -> StoreLimits {
        self.limits
    }

    pub fn mode(&self) -> ProtocolMode {
        self.mode
    }

    pub fn telemetry(&self) -> &AtomicTelemetry {
        &self.telemetry
    }

    pub fn telemetry_snapshot(&self) -> AtomicTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn total_history_entries(&self) -> usize {
        self.total_history_entries.load(Ordering::Acquire)
    }

    pub fn range_leaf_count(&self) -> usize {
        self.range_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leaf_count()
    }

    pub fn range_index_keys(&self) -> Vec<String> {
        self.range_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .all_keys()
    }

    pub fn held_lock_count(&self) -> usize {
        let dir = self.records.read().unwrap_or_else(|e| e.into_inner());
        dir.values()
            .filter(|slot| {
                TidWord::from_raw(slot.tid.load(Ordering::Acquire)).is_locked()
                    || slot.lock_owner.load(Ordering::Acquire) != 0
            })
            .count()
    }

    pub fn placeholder_count(&self) -> usize {
        let dir = self.records.read().unwrap_or_else(|e| e.into_inner());
        dir.values()
            .filter(|slot| slot.is_placeholder.load(Ordering::Acquire))
            .count()
    }

    pub fn final_state(&self) -> BTreeMap<String, String> {
        let slots: Vec<(Arc<str>, Arc<ConcurrentSlot>)> = {
            let dir = self.records.read().unwrap_or_else(|e| e.into_inner());
            dir.iter()
                .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                .collect()
        };
        let mut out = BTreeMap::new();
        for (k, slot) in slots {
            if slot.is_placeholder.load(Ordering::Acquire) {
                continue;
            }
            let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
            if let Some(ref v) = p.head_value {
                out.insert(k.to_string(), v.to_string());
            }
        }
        out
    }

    pub fn final_head_tids(&self) -> BTreeMap<String, TidWord> {
        let slots: Vec<(Arc<str>, Arc<ConcurrentSlot>)> = {
            let dir = self.records.read().unwrap_or_else(|e| e.into_inner());
            dir.iter()
                .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                .collect()
        };
        let mut out = BTreeMap::new();
        for (k, slot) in slots {
            if slot.is_placeholder.load(Ordering::Acquire) {
                continue;
            }
            let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
            out.insert(k.to_string(), p.head_tid);
        }
        out
    }

    fn next_rt_seq(&self) -> u64 {
        self.rt_clock.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn alloc_tx_id(&self) -> TxId {
        let id = self.next_tx_id.fetch_add(1, Ordering::Relaxed);
        TxId(id)
    }

    /// Advances `global_epoch` by 1 with `SeqCst` ordering, rejecting `u32::MAX` overflow.
    pub fn advance_epoch(&self) -> Result<u32, ConcurrentError> {
        let mut cur = self.global_epoch.load(Ordering::SeqCst);
        loop {
            let Some(next) = cur.checked_add(1) else {
                return Err(ConcurrentError::EpochOverflow { epoch: cur });
            };
            match self.global_epoch.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Computes the highest epoch guaranteed to have zero active or straggling workers.
    pub fn safe_snapshot_epoch(&self) -> Option<u32> {
        let g = self.global_epoch.load(Ordering::SeqCst);
        let mut min_active = g;
        for w in &self.worker_active_epoch {
            let ep = w.load(Ordering::SeqCst) as u32;
            if ep != 0 && ep < min_active {
                min_active = ep;
            }
        }
        let candidate = g.min(min_active).checked_sub(1)?;
        let floor = self
            .max_seed_epoch
            .max(self.gc_floor_epoch.load(Ordering::SeqCst));
        if candidate >= floor {
            Some(candidate)
        } else {
            None
        }
    }

    /// Begins a multi-threaded OCC transaction on `worker_id` using exclusive Dekker-safe
    /// epoch registration.
    ///
    /// Enforces strictly **one live transaction per `worker_id`**: if another [`ConcurrentTx`]
    /// is currently active on `worker_id`, fails closed with [`ConcurrentAbortReason::WorkerBusy`]
    /// without clearing or modifying the active transaction's epoch watermark.
    pub fn begin_tx(&self, worker_id: usize) -> Result<ConcurrentTx<'_>, ConcurrentAbortReason> {
        if worker_id >= self.limits.max_workers {
            return Err(ConcurrentAbortReason::InvalidWorkerId {
                worker_id,
                max_workers: self.limits.max_workers,
            });
        }
        // Step 1: Exclusively claim worker_id by transitioning 0 -> e1 (>= 1) via SeqCst CAS.
        let mut e1 = self.global_epoch.load(Ordering::SeqCst);
        if self.worker_active_epoch[worker_id]
            .compare_exchange(0, u64::from(e1), Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(ConcurrentAbortReason::WorkerBusy { worker_id });
        }
        // Step 2: Dekker-safe stabilization on our exclusively owned worker epoch slot,
        // mirrored by SeqCst loads in safe_snapshot_epoch and flush_durable_epoch.
        loop {
            let e2 = self.global_epoch.load(Ordering::SeqCst);
            if e1 == e2 {
                break;
            }
            e1 = e2;
            self.worker_active_epoch[worker_id].store(u64::from(e1), Ordering::SeqCst);
        }

        let tx_id = self.alloc_tx_id();
        let invoke_seq = self.next_rt_seq();

        Ok(ConcurrentTx {
            store: self,
            tx_id,
            worker_id,
            invoke_seq,
            read_set: BTreeMap::new(),
            external_reads: Vec::new(),
            node_set: BTreeMap::new(),
            range_reads: Vec::new(),
            write_set: BTreeMap::new(),
            held_locks: Vec::new(),
            locked_write_tids: Vec::new(),
            terminated: false,
        })
    }

    /// Executes closure `f` inside a transaction on `worker_id`, automatically retrying on
    /// transient contention aborts according to `policy`.
    ///
    /// Requires exclusive use of `worker_id` (one live transaction per worker); returns
    /// [`ConcurrentAbortReason::WorkerBusy`] immediately without retrying if `worker_id`
    /// already has an active transaction.
    pub fn execute_with_retry<F, R>(
        &self,
        worker_id: usize,
        policy: BackoffPolicy,
        mut f: F,
    ) -> Result<R, ConcurrentAbortReason>
    where
        F: FnMut(&mut ConcurrentTx<'_>) -> Result<R, ConcurrentAbortReason>,
    {
        let mut attempt = 0u32;
        loop {
            let mut tx = self.begin_tx(worker_id)?;
            match f(&mut tx) {
                Ok(val) => match tx.commit() {
                    Ok(_) => return Ok(val),
                    Err(abort) => {
                        let cat = abort.category();
                        if !abort.is_retryable() {
                            return Err(abort);
                        }
                        let rate = self.telemetry.abort_rate_permille();
                        let Some(delay_us) =
                            policy.next_delay_us(attempt, worker_id as u32, rate, cat)
                        else {
                            return Err(abort);
                        };
                        self.telemetry.record_retry();
                        if delay_us > 0 {
                            thread::sleep(Duration::from_micros(delay_us));
                        } else {
                            thread::yield_now();
                        }
                        attempt = attempt.saturating_add(1);
                    }
                },
                Err(abort) => {
                    tx.abort_with_reason(&abort);
                    let cat = abort.category();
                    if !abort.is_retryable() {
                        return Err(abort);
                    }
                    let rate = self.telemetry.abort_rate_permille();
                    let Some(delay_us) = policy.next_delay_us(attempt, worker_id as u32, rate, cat)
                    else {
                        return Err(abort);
                    };
                    self.telemetry.record_retry();
                    if delay_us > 0 {
                        thread::sleep(Duration::from_micros(delay_us));
                    } else {
                        thread::yield_now();
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Begins an abort-free read-only snapshot pinned at `safe_snapshot_epoch()`.
    pub fn begin_safe_snapshot(&self) -> Result<ConcurrentSnapshotTx<'_>, ConcurrentError> {
        let mut guard = self
            .active_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(snap_ep) = self.safe_snapshot_epoch() else {
            return Err(ConcurrentError::NoSafeSnapshotEpoch);
        };
        if snap_ep < self.gc_floor_epoch.load(Ordering::SeqCst) {
            return Err(ConcurrentError::NoSafeSnapshotEpoch);
        }
        *guard.entry(snap_ep).or_insert(0) += 1;
        drop(guard);

        let tx_id = self.alloc_tx_id();
        let invoke_seq = self.next_rt_seq();

        Ok(ConcurrentSnapshotTx {
            store: self,
            tx_id,
            snapshot_epoch: snap_ep,
            invoke_seq,
            read_set: BTreeMap::new(),
            external_reads: Vec::new(),
            range_reads: Vec::new(),
            terminated: false,
        })
    }

    /// Ownership-enforced quiescent MVCC history reclamation and empty-leaf compaction.
    ///
    /// Taking `&mut self` statically guarantees that zero worker threads, OCC transactions,
    /// or snapshot transactions hold a reference to this store, eliminating any runtime
    /// idle-worker TOCTOU window. Physical tombstone slots remain intact for exact version attribution.
    pub fn gc_quiescent_history(&mut self) -> Result<GcStats, ConcurrentError> {
        for w in &self.worker_active_epoch {
            if w.load(Ordering::SeqCst) != 0 {
                return Err(ConcurrentError::NotQuiescent);
            }
        }
        {
            let snaps = self
                .active_snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !snaps.is_empty() {
                return Err(ConcurrentError::NotQuiescent);
            }
        }

        let Some(cutoff) = self.safe_snapshot_epoch() else {
            return Ok(GcStats {
                reclaimed_history_entries: 0,
                new_gc_floor_epoch: self.gc_floor_epoch(),
            });
        };

        let mut reclaimed_total = 0usize;
        let dir = self.records.get_mut().unwrap_or_else(|e| e.into_inner());
        for slot in dir.values() {
            if slot.is_placeholder.load(Ordering::Acquire) {
                continue;
            }
            let mut p = slot.payload.write().unwrap_or_else(|e| e.into_inner());
            if p.history.is_empty() {
                continue;
            }
            let drop_count = if p.head_tid.epoch() <= cutoff {
                p.history.len()
            } else {
                p.history
                    .iter()
                    .rposition(|v| v.tid.epoch() <= cutoff)
                    .unwrap_or(0)
            };
            if drop_count > 0 {
                p.history.drain(..drop_count);
                reclaimed_total += drop_count;
            }
        }
        self.total_history_entries
            .fetch_sub(reclaimed_total, Ordering::AcqRel);

        let cur_floor = self.gc_floor_epoch.load(Ordering::SeqCst);
        let new_floor = cur_floor.max(cutoff);
        self.gc_floor_epoch.store(new_floor, Ordering::SeqCst);

        // Quiescent empty-leaf pruning prevents unbounded leaf growth under aborted inserts.
        let ridx = self
            .range_index
            .get_mut()
            .unwrap_or_else(|e| e.into_inner());
        ridx.prune_empty_leaves();

        Ok(GcStats {
            reclaimed_history_entries: reclaimed_total,
            new_gc_floor_epoch: new_floor,
        })
    }

    /// Flushes all sealed epochs up to `target_epoch` (verified `<= safe_snapshot_epoch`)
    /// by draining per-worker WAL buffers and invoking [`WalWriter::flush_epoch`].
    pub fn flush_durable_epoch(&self, target_epoch: u32) -> Result<WalFlushStats, ConcurrentError> {
        let safe = self.safe_snapshot_epoch();
        if safe.is_none_or(|s| target_epoch > s) {
            return Err(ConcurrentError::EpochNotSafeToFlush {
                target_epoch,
                safe_epoch: safe,
            });
        }
        let Some(ref wal_mutex) = self.wal else {
            return Err(ConcurrentError::Wal(WalError::NoWalAttached));
        };

        // Global lock order: wal_writer -> worker_bufs[0..W].
        let mut wal = wal_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let cur_durable = wal.durable_epoch();
        if target_epoch <= cur_durable {
            return Err(ConcurrentError::Wal(WalError::NonMonotonicEpoch {
                requested: target_epoch,
                durable_epoch: cur_durable,
            }));
        }

        // Fail closed if any worker buffer contains an unpersisted epoch at or below cur_durable.
        for buf_mutex in &self.worker_bufs {
            let buf = buf_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&earliest) = buf.pending_wal.keys().next() {
                if earliest <= cur_durable {
                    return Err(ConcurrentError::Wal(WalError::NonMonotonicEpoch {
                        requested: earliest,
                        durable_epoch: cur_durable,
                    }));
                }
            }
        }

        let mut total_records = 0usize;
        let mut total_batches = 0usize;
        let mut total_bytes = 0u64;
        let mut last_file_bytes = wal.file_bytes();

        for ep in (cur_durable + 1)..=target_epoch {
            let mut ep_records: Vec<WalRecord> = Vec::new();
            for buf_mutex in &self.worker_bufs {
                let mut buf = buf_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(recs) = buf.pending_wal.remove(&ep) {
                    ep_records.extend(recs);
                }
            }
            ep_records.sort_by_key(|r| r.commit_tid.version());
            let mut iter = ep_records.into_iter();
            while let Some(rec) = iter.next() {
                if let Err(err) = wal.append_commit(rec.clone()) {
                    let wid = rec.worker_id as usize;
                    if let Some(bm) = self.worker_bufs.get(wid) {
                        let mut b = bm.lock().unwrap_or_else(|e| e.into_inner());
                        b.pending_wal.entry(ep).or_default().push(rec);
                    }
                    for rem in iter {
                        let rw = rem.worker_id as usize;
                        if let Some(bm) = self.worker_bufs.get(rw) {
                            let mut b = bm.lock().unwrap_or_else(|e| e.into_inner());
                            b.pending_wal.entry(ep).or_default().push(rem);
                        }
                    }
                    self.durable_epoch
                        .store(wal.durable_epoch(), Ordering::Release);
                    return Err(ConcurrentError::Wal(err));
                }
            }
            match wal.flush_epoch(ep) {
                Ok(st) => {
                    self.durable_epoch.store(ep, Ordering::Release);
                    total_records += st.record_count;
                    total_batches += st.batch_count;
                    total_bytes += st.bytes_written;
                    last_file_bytes = st.total_file_bytes;
                }
                Err(err) => {
                    self.durable_epoch
                        .store(wal.durable_epoch(), Ordering::Release);
                    return Err(ConcurrentError::Wal(err));
                }
            }
        }

        Ok(WalFlushStats {
            epoch: target_epoch,
            record_count: total_records,
            batch_count: total_batches,
            bytes_written: total_bytes,
            total_file_bytes: last_file_bytes,
        })
    }

    /// Exports an [`ExecutionHistory`] (converting `Arc<str>` -> `Rc<str>`) on the verifying
    /// thread for [`crate::verify_history`] and [`crate::verify_strict_serializability`].
    pub fn export_history(&self) -> ExecutionHistory {
        let mut all_committed: Vec<ConcurrentCommittedTx> = Vec::new();
        for buf_mutex in &self.worker_bufs {
            let buf = buf_mutex.lock().unwrap_or_else(|e| e.into_inner());
            all_committed.extend(buf.committed_history.iter().cloned());
        }
        {
            let snaps = self
                .snapshot_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            all_committed.extend(snaps.iter().cloned());
        }
        // Order by TxId (which preserves strict chronological order within each sequential worker).
        all_committed.sort_by_key(|c| c.id);

        let initial_state: BTreeMap<Rc<str>, Rc<str>> = self
            .initial_state
            .iter()
            .map(|(k, v)| (Rc::from(k.as_ref()), Rc::from(v.as_ref())))
            .collect();

        let slots: Vec<(Arc<str>, Arc<ConcurrentSlot>)> = {
            let dir = self.records.read().unwrap_or_else(|e| e.into_inner());
            dir.iter()
                .map(|(k, v)| (Arc::clone(k), Arc::clone(v)))
                .collect()
        };

        let mut final_state: BTreeMap<Rc<str>, Rc<str>> = BTreeMap::new();
        let mut version_order: BTreeMap<Rc<str>, Vec<CommittedVersion>> = BTreeMap::new();

        for (k, slot) in slots {
            if slot.is_placeholder.load(Ordering::Acquire) {
                continue;
            }
            let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
            let k_rc: Rc<str> = Rc::from(k.as_ref());
            if let Some(ref v) = p.head_value {
                final_state.insert(Rc::clone(&k_rc), Rc::from(v.as_ref()));
            }
            if !p.version_order.is_empty() {
                let vs: Vec<CommittedVersion> = p
                    .version_order
                    .iter()
                    .map(|cv| CommittedVersion {
                        writer_tx: cv.writer_tx,
                        tid: cv.tid,
                        value: cv.value.as_ref().map(|s| Rc::from(s.as_ref())),
                    })
                    .collect();
                version_order.insert(k_rc, vs);
            }
        }

        // Ensure every negative-read key has its genesis absent version entry in version_order.
        let mut committed_txs = Vec::with_capacity(all_committed.len());
        for c in all_committed {
            let mut reads = Vec::with_capacity(c.reads.len());
            for r in c.reads {
                let k_rc: Rc<str> = Rc::from(r.key.as_ref());
                version_order.entry(Rc::clone(&k_rc)).or_insert_with(|| {
                    vec![CommittedVersion {
                        writer_tx: TxId::GENESIS,
                        tid: TidWord::ABSENT_UNSEEN,
                        value: None,
                    }]
                });
                reads.push(ReadObservation {
                    key: k_rc,
                    observed_tid: r.observed_tid,
                    value: r.value.as_ref().map(|s| Rc::from(s.as_ref())),
                    source_tx: r.source_tx,
                    version_idx: r.version_idx,
                });
            }
            let range_reads: Vec<RangeReadObservation> = c
                .range_reads
                .into_iter()
                .map(|rr| RangeReadObservation {
                    low: Rc::from(rr.low.as_ref()),
                    high: Rc::from(rr.high.as_ref()),
                    external_present: rr
                        .external_present
                        .into_iter()
                        .map(|(k, v)| (Rc::from(k.as_ref()), Rc::from(v.as_ref())))
                        .collect(),
                    observed_keys: rr
                        .observed_keys
                        .into_iter()
                        .map(|k| Rc::from(k.as_ref()))
                        .collect(),
                    self_written_at_scan: rr
                        .self_written_at_scan
                        .into_iter()
                        .map(|k| Rc::from(k.as_ref()))
                        .collect(),
                })
                .collect();
            let writes: Vec<WriteRecord> = c
                .writes
                .into_iter()
                .map(|w| WriteRecord {
                    key: Rc::from(w.key.as_ref()),
                    value: w.value.as_ref().map(|s| Rc::from(s.as_ref())),
                })
                .collect();
            committed_txs.push(CommittedTxRecord {
                id: c.id,
                label: Rc::from(c.label.as_ref()),
                worker_id: c.worker_id,
                snapshot_epoch: c.snapshot_epoch,
                commit_tid: c.commit_tid,
                delete_only: c.delete_only,
                reads,
                range_reads,
                writes,
                real_time: c.real_time,
            });
        }

        ExecutionHistory {
            initial_state,
            final_state,
            committed_txs,
            aborted_txs: Vec::new(),
            version_order,
            wait_for_snapshots: Vec::new(),
        }
    }
}

struct ConcurrentReadEntry {
    tid: TidWord,
    slot: Option<Arc<ConcurrentSlot>>,
}

/// Active multi-threaded OCC transaction bound to a worker slot.
///
/// Automatically rolls back all held locks and placeholders and clears the worker's
/// active epoch on `Drop` without panicking.
pub struct ConcurrentTx<'a> {
    store: &'a ConcurrentStore,
    tx_id: TxId,
    worker_id: usize,
    invoke_seq: u64,
    read_set: BTreeMap<Arc<str>, ConcurrentReadEntry>,
    external_reads: Vec<ConcurrentReadObs>,
    node_set: BTreeMap<RangeLeafId, u64>,
    range_reads: Vec<ConcurrentRangeReadObs>,
    write_set: BTreeMap<Arc<str>, Option<Arc<str>>>,
    held_locks: Vec<(Arc<str>, Arc<ConcurrentSlot>)>,
    locked_write_tids: Vec<TidVersion>,
    terminated: bool,
}

impl ConcurrentTx<'_> {
    fn check_key(&self, key: &str) -> Result<(), ConcurrentAbortReason> {
        if key.is_empty() || key.len() > self.store.limits.max_key_bytes {
            return Err(ConcurrentAbortReason::InvalidKey {
                reason: format!(
                    "key length {} not in 1..={}",
                    key.len(),
                    self.store.limits.max_key_bytes
                ),
            });
        }
        Ok(())
    }

    fn release_locks_and_placeholders(&mut self) {
        let held = std::mem::take(&mut self.held_locks);
        let my_owner = self.tx_id.0 as u64;
        for (key, slot) in held {
            if slot.is_placeholder.load(Ordering::Acquire)
                && slot.lock_owner.load(Ordering::Acquire) == my_owner
            {
                // Permanently mark rolled-back placeholder detached and non-latest while
                // keeping LOCK_BIT set forever so no concurrent holder of a stale Arc can
                // ever acquire or commit against this unlinked slot.
                slot.is_detached.store(true, Ordering::Release);
                slot.tid.store(
                    TidWord::ABSENT_LOCKED_PLACEHOLDER.clear_latest().raw(),
                    Ordering::Release,
                );
                // Remove placeholder from records and range_index in strict global lock order.
                let mut dir = self
                    .store
                    .records
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                let mut ridx = self
                    .store
                    .range_index
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = dir.get(&key) {
                    if Arc::ptr_eq(existing, &slot) {
                        dir.remove(&key);
                        ridx.remove_placeholder_key(&key);
                    }
                }
                drop(ridx);
                drop(dir);
                slot.lock_owner.store(0, Ordering::Release);
            } else if slot.lock_owner.load(Ordering::Acquire) == my_owner {
                let cur = TidWord::from_raw(slot.tid.load(Ordering::Acquire));
                slot.lock_owner.store(0, Ordering::Release);
                slot.tid.store(cur.without_lock().raw(), Ordering::Release);
            }
        }
        self.locked_write_tids.clear();
    }

    fn fail_abort(&mut self, reason: ConcurrentAbortReason) -> ConcurrentAbortReason {
        if !self.terminated {
            self.release_locks_and_placeholders();
            self.terminated = true;
            self.store
                .telemetry
                .record_abort(reason.category(), reason.is_history_cap());
            self.store.worker_active_epoch[self.worker_id].store(0, Ordering::SeqCst);
        }
        reason
    }

    /// Explicitly aborts the transaction, recording `reason` in runtime telemetry.
    pub fn abort_with_reason(&mut self, reason: &ConcurrentAbortReason) {
        if !self.terminated {
            self.release_locks_and_placeholders();
            self.terminated = true;
            self.store
                .telemetry
                .record_abort(reason.category(), reason.is_history_cap());
            self.store.worker_active_epoch[self.worker_id].store(0, Ordering::SeqCst);
        }
    }

    pub fn abort(mut self) {
        let _ = self.fail_abort(ConcurrentAbortReason::ClientAbort);
    }

    /// Optimistic stabilized read of a single slot (`t1 -> payload.read -> t2`).
    fn read_slot_stabilized(
        &self,
        key: &Arc<str>,
        slot: &Arc<ConcurrentSlot>,
    ) -> Result<StabilizedRead, ConcurrentAbortReason> {
        let my_owner = self.tx_id.0 as u64;
        let t1 = TidWord::from_raw(slot.tid.load(Ordering::Acquire));
        if t1.is_locked() && slot.lock_owner.load(Ordering::Acquire) != my_owner {
            return Err(ConcurrentAbortReason::LockedOnRead {
                key: Arc::clone(key),
            });
        }
        if !t1.is_latest() {
            return Err(ConcurrentAbortReason::NotLatest {
                key: Arc::clone(key),
            });
        }
        if slot.is_placeholder.load(Ordering::Acquire) || slot.is_detached.load(Ordering::Acquire) {
            return Err(ConcurrentAbortReason::LockedOnRead {
                key: Arc::clone(key),
            });
        }
        let (value, source_tx, version_idx) = {
            let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
            (p.head_value.clone(), p.head_writer_tx, p.head_version_idx)
        };
        let t2 = TidWord::from_raw(slot.tid.load(Ordering::Acquire));
        if t1 != t2 {
            return Err(ConcurrentAbortReason::ReadSetVersionChanged {
                key: Arc::clone(key),
                expected: t1.without_lock(),
                actual: t2.without_lock(),
            });
        }
        Ok((t1, value, source_tx, version_idx))
    }

    pub fn read(&mut self, key: &str) -> Result<Option<Arc<str>>, ConcurrentAbortReason> {
        self.check_key(key)?;
        if let Some(buffered) = self.write_set.get(key) {
            return Ok(buffered.clone());
        }

        let (key_arc, slot_opt) = {
            let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
            match dir.get_key_value(key) {
                Some((k, s)) => (Arc::clone(k), Some(Arc::clone(s))),
                None => (Arc::from(key), None),
            }
        };

        let (obs_tid, value, source_tx, version_idx) = match &slot_opt {
            Some(slot) => self.read_slot_stabilized(&key_arc, slot)?,
            None => (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0),
        };

        if let Some(prev) = self.read_set.get(&key_arc) {
            if prev.tid.without_lock() != obs_tid.without_lock() {
                return Err(ConcurrentAbortReason::ReadSetVersionChanged {
                    key: key_arc,
                    expected: prev.tid.without_lock(),
                    actual: obs_tid.without_lock(),
                });
            }
            return Ok(value);
        }

        if self.read_set.len() >= self.store.limits.max_read_set {
            return Err(ConcurrentAbortReason::ReadSetCapExceeded {
                limit: self.store.limits.max_read_set,
            });
        }

        self.read_set.insert(
            Arc::clone(&key_arc),
            ConcurrentReadEntry {
                tid: obs_tid,
                slot: slot_opt,
            },
        );
        if self.store.history_recording {
            self.external_reads.push(ConcurrentReadObs {
                key: key_arc,
                observed_tid: obs_tid.without_lock(),
                value: value.clone(),
                source_tx,
                version_idx,
            });
        }
        Ok(value)
    }

    pub fn scan(
        &mut self,
        low: &str,
        high: &str,
    ) -> Result<Vec<ConcurrentScanRow>, ConcurrentAbortReason> {
        if low.is_empty()
            || low.len() > self.store.limits.max_key_bytes
            || high.is_empty()
            || high.len() > self.store.limits.max_key_bytes
            || low >= high
        {
            return Err(ConcurrentAbortReason::InvalidRangeBounds {
                low: Arc::from(low),
                high: Arc::from(high),
            });
        }
        if self.range_reads.len() >= self.store.limits.max_range_scans_per_tx {
            return Err(ConcurrentAbortReason::RangeScanCapExceeded {
                limit: self.store.limits.max_range_scans_per_tx,
            });
        }

        // Strict global lock order: records.read() -> range_index.read(), drop both before payload!
        let (leaves, matching_slots) = {
            let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
            let leaves = {
                let ridx = self
                    .store
                    .range_index
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                ridx.overlapping_leaves(low, high)
            };
            let slots: Vec<(Arc<str>, Arc<ConcurrentSlot>)> = dir
                .range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
                .map(|(k, s)| (Arc::clone(k), Arc::clone(s)))
                .collect();
            (leaves, slots)
        };

        for (leaf_id, ver) in leaves {
            if let Some(&expected) = self.node_set.get(&leaf_id) {
                if expected != ver {
                    return Err(ConcurrentAbortReason::RangeNodeVersionChanged {
                        node_id: leaf_id,
                        expected,
                        actual: ver,
                    });
                }
            } else {
                self.node_set.insert(leaf_id, ver);
            }
        }

        let mut external_present: Vec<(Arc<str>, Arc<str>)> = Vec::new();
        let mut observed_keys: BTreeSet<Arc<str>> = BTreeSet::new();

        for (key_arc, slot) in matching_slots {
            if self.write_set.contains_key(&key_arc) {
                continue;
            }
            let (obs_tid, value, source_tx, version_idx) =
                self.read_slot_stabilized(&key_arc, &slot)?;

            if let Some(prev) = self.read_set.get(&key_arc) {
                if prev.tid.without_lock() != obs_tid.without_lock() {
                    return Err(ConcurrentAbortReason::ReadSetVersionChanged {
                        key: key_arc,
                        expected: prev.tid.without_lock(),
                        actual: obs_tid.without_lock(),
                    });
                }
            } else {
                if self.read_set.len() >= self.store.limits.max_read_set {
                    return Err(ConcurrentAbortReason::ReadSetCapExceeded {
                        limit: self.store.limits.max_read_set,
                    });
                }
                self.read_set.insert(
                    Arc::clone(&key_arc),
                    ConcurrentReadEntry {
                        tid: obs_tid,
                        slot: Some(Arc::clone(&slot)),
                    },
                );
                if self.store.history_recording {
                    self.external_reads.push(ConcurrentReadObs {
                        key: Arc::clone(&key_arc),
                        observed_tid: obs_tid.without_lock(),
                        value: value.clone(),
                        source_tx,
                        version_idx,
                    });
                }
            }

            observed_keys.insert(Arc::clone(&key_arc));
            if let Some(v) = value {
                external_present.push((key_arc, v));
            }
        }

        // Full RYOW merge including buffered inserts without a store slot yet.
        let mut merged: BTreeMap<Arc<str>, Arc<str>> = external_present.iter().cloned().collect();
        let mut self_written_at_scan: BTreeSet<Arc<str>> = BTreeSet::new();
        for (k, v_opt) in self
            .write_set
            .range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
        {
            self_written_at_scan.insert(Arc::clone(k));
            match v_opt {
                Some(v) => {
                    merged.insert(Arc::clone(k), Arc::clone(v));
                }
                None => {
                    merged.remove(k);
                }
            }
        }
        let visible: Vec<(Arc<str>, Arc<str>)> = merged.into_iter().collect();
        if visible.len() > self.store.limits.max_scan_results {
            return Err(ConcurrentAbortReason::ScanResultCapExceeded {
                limit: self.store.limits.max_scan_results,
            });
        }

        self.range_reads.push(ConcurrentRangeReadObs {
            low: Arc::from(low),
            high: Arc::from(high),
            external_present,
            observed_keys,
            self_written_at_scan,
        });
        Ok(visible)
    }

    pub fn write(&mut self, key: &str, value: &str) -> Result<(), ConcurrentAbortReason> {
        self.check_key(key)?;
        if value.len() > self.store.limits.max_value_bytes {
            return Err(ConcurrentAbortReason::ValueTooLarge {
                len: value.len(),
                max: self.store.limits.max_value_bytes,
            });
        }
        let is_new = !self.write_set.contains_key(key);
        if is_new && self.write_set.len() >= self.store.limits.max_write_set {
            return Err(ConcurrentAbortReason::WriteSetCapExceeded {
                limit: self.store.limits.max_write_set,
            });
        }
        self.write_set
            .insert(Arc::from(key), Some(Arc::from(value)));
        Ok(())
    }

    pub fn delete(&mut self, key: &str) -> Result<(), ConcurrentAbortReason> {
        self.check_key(key)?;
        let is_new = !self.write_set.contains_key(key);
        if is_new && self.write_set.len() >= self.store.limits.max_write_set {
            return Err(ConcurrentAbortReason::WriteSetCapExceeded {
                limit: self.store.limits.max_write_set,
            });
        }
        self.write_set.insert(Arc::from(key), None);
        Ok(())
    }

    fn do_phase1_lock_all(&mut self) -> Result<(), ConcurrentAbortReason> {
        let keys: Vec<Arc<str>> = self.write_set.keys().cloned().collect();
        let my_owner = self.tx_id.0 as u64;

        for key in keys {
            // Fast lookup under records.read() first.
            let existing_opt = {
                let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
                dir.get(&key).cloned()
            };

            if let Some(slot) = existing_opt {
                self.try_lock_existing_slot(key, slot, my_owner)?;
                continue;
            }

            // New key path: acquire records.write() -> range_index.write() (global lock order!).
            let retry_existing = {
                let mut dir = self
                    .store
                    .records
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = dir.get(&key).cloned() {
                    Some(slot)
                } else {
                    if dir.len() >= self.store.limits.max_keys {
                        return Err(ConcurrentAbortReason::MaxKeysExceeded {
                            limit: self.store.limits.max_keys,
                        });
                    }
                    let mut ridx = self
                        .store
                        .range_index
                        .write()
                        .unwrap_or_else(|e| e.into_inner());

                    // Self-scan pre-check before mutating range_index.
                    let (pre_leaf_id, pre_leaf_ver) = ridx.leaf_for_key(&key);
                    if let Some(&expected) = self.node_set.get(&pre_leaf_id) {
                        if expected != pre_leaf_ver {
                            return Err(ConcurrentAbortReason::RangeNodeVersionChanged {
                                node_id: pre_leaf_id,
                                expected,
                                actual: pre_leaf_ver,
                            });
                        }
                    }

                    let version_order = if self.store.history_recording {
                        vec![ConcurrentVersionEntry {
                            writer_tx: TxId::GENESIS,
                            tid: TidWord::ABSENT_UNSEEN,
                            value: None,
                        }]
                    } else {
                        Vec::new()
                    };
                    let placeholder = Arc::new(ConcurrentSlot {
                        tid: AtomicU64::new(TidWord::ABSENT_LOCKED_PLACEHOLDER.raw()),
                        lock_owner: AtomicU64::new(my_owner),
                        is_placeholder: AtomicBool::new(true),
                        is_detached: AtomicBool::new(false),
                        payload: RwLock::new(SlotPayload {
                            head_tid: TidWord::ABSENT_UNSEEN,
                            head_value: None,
                            head_writer_tx: TxId::GENESIS,
                            head_version_idx: 0,
                            history: Vec::new(),
                            version_order,
                        }),
                    });

                    // Publish placeholder into directory BEFORE bumping leaf versions (Release).
                    dir.insert(Arc::clone(&key), Arc::clone(&placeholder));
                    let outcome = ridx.insert_key(Arc::clone(&key));

                    // Own-insert node_set adjustment (exact Silo rule).
                    if self.node_set.contains_key(&outcome.pre_split_leaf_id) {
                        self.node_set
                            .insert(outcome.pre_split_leaf_id, outcome.pre_split_new_ver);
                        if let Some((right_id, right_ver)) = outcome.split_right {
                            let overlaps_scan = self
                                .range_reads
                                .iter()
                                .any(|rr| ridx.leaf_overlaps_range(right_id, &rr.low, &rr.high));
                            if overlaps_scan {
                                self.node_set.insert(right_id, right_ver);
                            }
                        }
                    }

                    self.held_locks.push((Arc::clone(&key), placeholder));
                    self.locked_write_tids.push(TidVersion::ZERO);
                    None
                }
            };

            if let Some(slot) = retry_existing {
                self.try_lock_existing_slot(key, slot, my_owner)?;
            }
        }

        Ok(())
    }

    fn try_lock_existing_slot(
        &mut self,
        key: Arc<str>,
        slot: Arc<ConcurrentSlot>,
        my_owner: u64,
    ) -> Result<(), ConcurrentAbortReason> {
        let cur_raw = slot.tid.load(Ordering::Acquire);
        let cur = TidWord::from_raw(cur_raw);
        if cur.is_locked()
            || !cur.is_latest()
            || slot.is_detached.load(Ordering::Acquire)
            || slot.is_placeholder.load(Ordering::Acquire)
        {
            return Err(ConcurrentAbortReason::WriteLockConflict { key });
        }
        if slot
            .tid
            .compare_exchange(
                cur_raw,
                cur_raw | LOCK_BIT,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(ConcurrentAbortReason::WriteLockConflict { key });
        }
        slot.lock_owner.store(my_owner, Ordering::Release);

        // Defense-in-depth post-CAS check: verify slot is neither detached nor a placeholder
        // and still matches the live directory entry for `key`.
        let still_live = !slot.is_detached.load(Ordering::Acquire)
            && !slot.is_placeholder.load(Ordering::Acquire)
            && {
                let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
                dir.get(&key).is_some_and(|live| Arc::ptr_eq(live, &slot))
            };
        if !still_live {
            slot.lock_owner.store(0, Ordering::Release);
            let restore_raw = if slot.is_detached.load(Ordering::Acquire) {
                cur_raw | LOCK_BIT
            } else {
                cur_raw
            };
            slot.tid.store(restore_raw, Ordering::Release);
            return Err(ConcurrentAbortReason::WriteLockConflict { key });
        }

        self.held_locks.push((key, slot));
        self.locked_write_tids.push(cur.version());
        Ok(())
    }

    fn do_phase2_validate(&self) -> Result<(), ConcurrentAbortReason> {
        let my_owner = self.tx_id.0 as u64;

        // 1. Validate existing-key and scanned-tombstone reads, and negative reads.
        for (key, entry) in &self.read_set {
            if entry.tid == TidWord::ABSENT_UNSEEN {
                let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
                if let Some(slot) = dir.get(key) {
                    let own_placeholder = slot.is_placeholder.load(Ordering::Acquire)
                        && slot.lock_owner.load(Ordering::Acquire) == my_owner;
                    if !own_placeholder {
                        let cur = TidWord::from_raw(slot.tid.load(Ordering::Acquire));
                        if cur.is_locked() && slot.lock_owner.load(Ordering::Acquire) != my_owner {
                            return Err(ConcurrentAbortReason::ReadSetLockedByOther {
                                key: Arc::clone(key),
                            });
                        }
                        return Err(ConcurrentAbortReason::ReadSetVersionChanged {
                            key: Arc::clone(key),
                            expected: TidWord::ABSENT_UNSEEN,
                            actual: cur.without_lock(),
                        });
                    }
                }
            } else if let Some(ref slot) = entry.slot {
                let cur = TidWord::from_raw(slot.tid.load(Ordering::Acquire));
                if !cur.is_latest() {
                    return Err(ConcurrentAbortReason::NotLatest {
                        key: Arc::clone(key),
                    });
                }
                let locked_by_self =
                    cur.is_locked() && slot.lock_owner.load(Ordering::Acquire) == my_owner;
                if cur.is_locked() && !locked_by_self {
                    return Err(ConcurrentAbortReason::ReadSetLockedByOther {
                        key: Arc::clone(key),
                    });
                }
                let skip_self_check =
                    locked_by_self && self.store.mode == ProtocolMode::DefectSkipSelfLockedTidCheck;
                if !skip_self_check && cur.without_lock() != entry.tid.without_lock() {
                    return Err(ConcurrentAbortReason::ReadSetVersionChanged {
                        key: Arc::clone(key),
                        expected: entry.tid.without_lock(),
                        actual: cur.without_lock(),
                    });
                }
            }
        }

        // 2. Validate range-scan leaf node versions.
        if self.store.mode != ProtocolMode::DefectSkipRangeNodeValidation
            && !self.node_set.is_empty()
        {
            let ridx = self
                .store
                .range_index
                .read()
                .unwrap_or_else(|e| e.into_inner());
            for (&leaf_id, &expected) in &self.node_set {
                let actual = ridx.leaf_version(leaf_id).unwrap_or(0);
                if actual != expected {
                    return Err(ConcurrentAbortReason::RangeNodeVersionChanged {
                        node_id: leaf_id,
                        expected,
                        actual,
                    });
                }
            }
        }

        Ok(())
    }

    /// Commits the transaction using the full Silo 3-phase protocol.
    pub fn commit(self) -> Result<Option<TidWord>, ConcurrentAbortReason> {
        self.commit_with_hooks(&PhaseBarrierHooks::default())
    }

    /// Commits the transaction with optional phase-synchronization hooks for deterministic tests.
    pub fn commit_with_hooks(
        mut self,
        hooks: &PhaseBarrierHooks,
    ) -> Result<Option<TidWord>, ConcurrentAbortReason> {
        let validated_epoch = if self.store.mode == ProtocolMode::DefectValidateBeforeLock {
            if let Err(e) = self.do_phase2_validate() {
                return Err(self.fail_abort(e));
            }
            if let Some(ref b) = hooks.after_phase2 {
                b.wait();
            }
            if let Some(ref b) = hooks.before_phase1 {
                b.wait();
            }
            if let Err(e) = self.do_phase1_lock_all() {
                return Err(self.fail_abort(e));
            }
            fence(Ordering::SeqCst);
            self.store.global_epoch.load(Ordering::SeqCst)
        } else {
            if let Some(ref b) = hooks.before_phase1 {
                b.wait();
            }
            if let Err(e) = self.do_phase1_lock_all() {
                return Err(self.fail_abort(e));
            }
            // Serialization point fence before capturing validated_epoch and running Phase 2.
            fence(Ordering::SeqCst);
            let val_ep = self.store.global_epoch.load(Ordering::SeqCst);
            if let Err(e) = self.do_phase2_validate() {
                return Err(self.fail_abort(e));
            }
            if let Some(ref b) = hooks.after_phase2 {
                b.wait();
            }
            val_ep
        };

        if let Some(ref b) = hooks.before_phase3 {
            b.wait();
        }

        // Phase 3: Read-only OCC fast path.
        if self.write_set.is_empty() {
            let complete_seq = self.store.next_rt_seq();
            if self.store.history_recording {
                let mut buf = self.store.worker_bufs[self.worker_id]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                buf.committed_history.push(ConcurrentCommittedTx {
                    id: self.tx_id,
                    label: Arc::from(format!("T{}", self.tx_id.0)),
                    worker_id: Some(self.worker_id as u32),
                    snapshot_epoch: None,
                    commit_tid: None,
                    delete_only: false,
                    reads: std::mem::take(&mut self.external_reads),
                    range_reads: std::mem::take(&mut self.range_reads),
                    writes: Vec::new(),
                    real_time: Some(RealTimeInterval {
                        invoke_seq: self.invoke_seq,
                        complete_seq,
                    }),
                });
            }
            self.store.telemetry.record_commit_read_only();
            self.terminated = true;
            self.store.worker_active_epoch[self.worker_id].store(0, Ordering::SeqCst);
            return Ok(None);
        }

        // Phase 3 Step 1: Derive commit TID strictly from validated_epoch (NEVER live global_epoch!).
        let read_max = if self.store.mode == ProtocolMode::DefectIgnoreReadSetInCommitTid {
            None
        } else {
            self.read_set.values().map(|e| e.tid.version()).max()
        };
        let write_max = self.locked_write_tids.iter().copied().max();
        let last_raw = self.store.worker_last_tid[self.worker_id].load(Ordering::Acquire);
        let worker_last = if last_raw == 0 {
            None
        } else {
            Some(TidWord::from_raw(last_raw).version())
        };

        let commit_ver = match TidVersion::checked_next_in_epoch(
            read_max,
            write_max,
            worker_last,
            validated_epoch,
        ) {
            Ok(v) => v,
            Err(StoreError::TidSeqOverflow { epoch }) => {
                return Err(self.fail_abort(ConcurrentAbortReason::TidSeqOverflow { epoch }));
            }
            Err(StoreError::EpochRegression { observed, current }) => {
                return Err(
                    self.fail_abort(ConcurrentAbortReason::EpochRegression { observed, current })
                );
            }
            Err(_) => {
                return Err(self.fail_abort(ConcurrentAbortReason::TidSeqOverflow {
                    epoch: validated_epoch,
                }));
            }
        };

        // Phase 3 Step 2: Atomic cross-epoch history capacity pre-check BEFORE mutating any slot.
        let mut needed_archives = 0usize;
        for (k, slot) in &self.held_locks {
            let was_placeholder = slot.is_placeholder.load(Ordering::Relaxed);
            if was_placeholder {
                continue;
            }
            let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
            if p.head_tid.epoch() < commit_ver.epoch() {
                if p.history.len() >= self.store.limits.max_history_per_key {
                    let key_clone = Arc::clone(k);
                    drop(p);
                    return Err(self.fail_abort(ConcurrentAbortReason::HistoryCapExceeded {
                        key: key_clone,
                        limit: self.store.limits.max_history_per_key,
                    }));
                }
                needed_archives += 1;
            }
        }
        if needed_archives > 0 {
            let max_total = self.store.limits.max_total_history_entries;
            let mut cur = self.store.total_history_entries.load(Ordering::Acquire);
            loop {
                if cur.saturating_add(needed_archives) > max_total {
                    return Err(
                        self.fail_abort(ConcurrentAbortReason::TotalHistoryCapExceeded {
                            limit: max_total,
                        }),
                    );
                }
                match self.store.total_history_entries.compare_exchange_weak(
                    cur,
                    cur + needed_archives,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }

        // Phase 3 Step 3: Publish writes, archive non-placeholder prior heads, bump leaves
        // strictly AFTER dropping slot.payload.write(), and unlock via Release store.
        let held = std::mem::take(&mut self.held_locks);
        let mut wal_writes: Vec<WalWriteEntry> = Vec::new();
        let mut hist_writes: Vec<ConcurrentWriteObs> = Vec::new();
        let mut all_deletes = true;

        for (k, slot) in held {
            let val_opt = self.write_set.get(&k).cloned().flatten();
            if val_opt.is_some() {
                all_deletes = false;
            }
            let new_word = TidWord::try_new(commit_ver, val_opt.is_none(), true, false)
                .expect("commit_ver seq <= SEQ_MAX");

            let was_placeholder = slot.is_placeholder.load(Ordering::Relaxed);
            let needs_leaf_bump = {
                let mut p = slot.payload.write().unwrap_or_else(|e| e.into_inner());
                let was_absent = p.head_tid.is_absent();
                // Never archive an uncommitted placeholder head into history!
                if !was_placeholder && p.head_tid.epoch() < commit_ver.epoch() {
                    let archived = ArchivedSlotVersion {
                        tid: p.head_tid.without_lock().clear_latest(),
                        value: p.head_value.clone(),
                        writer_tx: p.head_writer_tx,
                        version_idx: p.head_version_idx,
                    };
                    p.history.push(archived);
                }
                let new_vidx = if self.store.history_recording {
                    let idx = p.version_order.len();
                    p.version_order.push(ConcurrentVersionEntry {
                        writer_tx: self.tx_id,
                        tid: new_word,
                        value: val_opt.clone(),
                    });
                    idx
                } else {
                    p.head_version_idx.saturating_add(1)
                };
                p.head_tid = new_word;
                p.head_value = val_opt.clone();
                p.head_writer_tx = self.tx_id;
                p.head_version_idx = new_vidx;
                !was_placeholder && (was_absent != val_opt.is_none())
            }; // slot.payload guard dropped BEFORE acquiring range_index!

            if needs_leaf_bump {
                let ridx = self
                    .store
                    .range_index
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                ridx.bump_leaf_for_key(&k);
            }

            slot.is_placeholder.store(false, Ordering::Release);
            slot.lock_owner.store(0, Ordering::Release);
            slot.tid.store(new_word.raw(), Ordering::Release);

            if self.store.wal.is_some() {
                wal_writes.push(WalWriteEntry {
                    key: k.to_string(),
                    value: val_opt.as_ref().map(|s| s.to_string()),
                });
            }
            if self.store.history_recording {
                hist_writes.push(ConcurrentWriteObs {
                    key: k,
                    value: val_opt,
                });
            }
        }

        let summary_word =
            TidWord::try_new(commit_ver, all_deletes, true, false).expect("valid summary TID");
        self.store.worker_last_tid[self.worker_id].store(summary_word.raw(), Ordering::Release);

        // Phase 3 Step 4: Push per-worker WAL & history buffers BEFORE clearing worker_active_epoch!
        let complete_seq = self.store.next_rt_seq();
        if self.store.wal.is_some() || self.store.history_recording {
            let mut buf = self.store.worker_bufs[self.worker_id]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.store.wal.is_some() {
                buf.pending_wal
                    .entry(validated_epoch)
                    .or_default()
                    .push(WalRecord {
                        commit_tid: summary_word,
                        worker_id: self.worker_id as u32,
                        writes: wal_writes,
                    });
            }
            if self.store.history_recording {
                buf.committed_history.push(ConcurrentCommittedTx {
                    id: self.tx_id,
                    label: Arc::from(format!("T{}", self.tx_id.0)),
                    worker_id: Some(self.worker_id as u32),
                    snapshot_epoch: None,
                    commit_tid: Some(summary_word),
                    delete_only: all_deletes,
                    reads: std::mem::take(&mut self.external_reads),
                    range_reads: std::mem::take(&mut self.range_reads),
                    writes: hist_writes,
                    real_time: Some(RealTimeInterval {
                        invoke_seq: self.invoke_seq,
                        complete_seq,
                    }),
                });
            }
        }

        self.store.telemetry.record_commit_write();
        self.terminated = true;
        self.locked_write_tids.clear();
        self.store.worker_active_epoch[self.worker_id].store(0, Ordering::SeqCst);

        Ok(Some(summary_word))
    }
}

impl Drop for ConcurrentTx<'_> {
    fn drop(&mut self) {
        if !self.terminated {
            self.release_locks_and_placeholders();
            self.terminated = true;
            self.store
                .telemetry
                .record_abort(AbortCategory::ClientOrTraceEnd, false);
            self.store.worker_active_epoch[self.worker_id].store(0, Ordering::SeqCst);
        }
    }
}

/// Abort-free read-only MVCC snapshot transaction pinned at a safe sealed epoch.
pub struct ConcurrentSnapshotTx<'a> {
    store: &'a ConcurrentStore,
    tx_id: TxId,
    snapshot_epoch: u32,
    invoke_seq: u64,
    read_set: BTreeMap<Arc<str>, TidWord>,
    external_reads: Vec<ConcurrentReadObs>,
    range_reads: Vec<ConcurrentRangeReadObs>,
    terminated: bool,
}

impl ConcurrentSnapshotTx<'_> {
    pub fn snapshot_epoch(&self) -> u32 {
        self.snapshot_epoch
    }

    fn resolve_slot_at_snapshot(
        slot: &ConcurrentSlot,
        snap_ep: u32,
        defect_head: bool,
    ) -> Option<(TidWord, Option<Arc<str>>, TxId, usize)> {
        let p = slot.payload.read().unwrap_or_else(|e| e.into_inner());
        // Skip uncommitted placeholders (head_tid == ABSENT_UNSEEN).
        if p.head_tid == TidWord::ABSENT_UNSEEN {
            return None;
        }
        if defect_head || p.head_tid.epoch() <= snap_ep {
            Some((
                p.head_tid.without_lock(),
                p.head_value.clone(),
                p.head_writer_tx,
                p.head_version_idx,
            ))
        } else if let Some(h) = p.history.iter().rev().find(|v| v.tid.epoch() <= snap_ep) {
            Some((
                h.tid.without_lock(),
                h.value.clone(),
                h.writer_tx,
                h.version_idx,
            ))
        } else {
            Some((TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0))
        }
    }

    pub fn read(&mut self, key: &str) -> Option<Arc<str>> {
        let (key_arc, slot_opt) = {
            let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
            match dir.get_key_value(key) {
                Some((k, s)) => (Arc::clone(k), Some(Arc::clone(s))),
                None => (Arc::from(key), None),
            }
        };

        let defect_head = self.store.mode == ProtocolMode::DefectSnapshotReadsHead;
        let (obs_tid, value, source_tx, version_idx) =
            match slot_opt {
                Some(ref slot) => {
                    Self::resolve_slot_at_snapshot(slot, self.snapshot_epoch, defect_head)
                        .unwrap_or((TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0))
                }
                None => (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0),
            };

        if !self.read_set.contains_key(&key_arc) {
            self.read_set.insert(Arc::clone(&key_arc), obs_tid);
            if self.store.history_recording {
                self.external_reads.push(ConcurrentReadObs {
                    key: key_arc,
                    observed_tid: obs_tid,
                    value: value.clone(),
                    source_tx,
                    version_idx,
                });
            }
        }
        value
    }

    pub fn scan(&mut self, low: &str, high: &str) -> Vec<(Arc<str>, Arc<str>)> {
        if low.is_empty() || high.is_empty() || low >= high {
            return Vec::new();
        }
        let slots: Vec<(Arc<str>, Arc<ConcurrentSlot>)> = {
            let dir = self.store.records.read().unwrap_or_else(|e| e.into_inner());
            dir.range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
                .map(|(k, s)| (Arc::clone(k), Arc::clone(s)))
                .collect()
        };

        let defect_head = self.store.mode == ProtocolMode::DefectSnapshotReadsHead;
        let mut present = Vec::new();
        let mut observed_keys = BTreeSet::new();

        for (key_arc, slot) in slots {
            let Some((obs_tid, value, source_tx, version_idx)) =
                Self::resolve_slot_at_snapshot(&slot, self.snapshot_epoch, defect_head)
            else {
                continue;
            };
            if !self.read_set.contains_key(&key_arc) {
                self.read_set.insert(Arc::clone(&key_arc), obs_tid);
                if self.store.history_recording {
                    self.external_reads.push(ConcurrentReadObs {
                        key: Arc::clone(&key_arc),
                        observed_tid: obs_tid,
                        value: value.clone(),
                        source_tx,
                        version_idx,
                    });
                }
            }
            observed_keys.insert(Arc::clone(&key_arc));
            if let Some(v) = value {
                present.push((key_arc, v));
            }
        }

        if self.store.history_recording {
            self.range_reads.push(ConcurrentRangeReadObs {
                low: Arc::from(low),
                high: Arc::from(high),
                external_present: present.clone(),
                observed_keys,
                self_written_at_scan: BTreeSet::new(),
            });
        }
        present
    }

    fn release_pin(&mut self) {
        let mut guard = self
            .store
            .active_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.snapshot_epoch) {
            if *count <= 1 {
                guard.remove(&self.snapshot_epoch);
            } else {
                *count -= 1;
            }
        }
    }

    pub fn commit(mut self) {
        if !self.terminated {
            let complete_seq = self.store.next_rt_seq();
            if self.store.history_recording {
                let mut snaps = self
                    .store
                    .snapshot_history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                snaps.push(ConcurrentCommittedTx {
                    id: self.tx_id,
                    label: Arc::from(format!("S{}", self.tx_id.0)),
                    worker_id: None,
                    snapshot_epoch: Some(self.snapshot_epoch),
                    commit_tid: None,
                    delete_only: false,
                    reads: std::mem::take(&mut self.external_reads),
                    range_reads: std::mem::take(&mut self.range_reads),
                    writes: Vec::new(),
                    real_time: Some(RealTimeInterval {
                        invoke_seq: self.invoke_seq,
                        complete_seq,
                    }),
                });
            }
            self.store.telemetry.record_commit_snapshot();
            self.release_pin();
            self.terminated = true;
        }
    }
}

impl Drop for ConcurrentSnapshotTx<'_> {
    fn drop(&mut self) {
        if !self.terminated {
            self.release_pin();
            self.terminated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase1_cannot_lock_an_unlinked_placeholder() {
        let st = ConcurrentStore::new(
            1,
            &[],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            false,
        )
        .unwrap();

        let mut tx_a = st.begin_tx(0).unwrap();
        tx_a.write("K", "a").unwrap();
        tx_a.do_phase1_lock_all().unwrap();
        let stale = st.records.read().unwrap().get("K").cloned().unwrap();
        drop(tx_a); // rollback unlinks K's placeholder and marks it permanently locked/detached

        assert!(stale.is_detached.load(Ordering::Acquire));
        let stale_tid = TidWord::from_raw(stale.tid.load(Ordering::Acquire));
        assert!(stale_tid.is_locked());
        assert!(!stale_tid.is_latest());
        assert!(!st.records.read().unwrap().contains_key("K"));

        let mut tx_b = st.begin_tx(1).unwrap();
        tx_b.write("K", "b").unwrap();
        let owner = u64::from(tx_b.tx_id.0);
        assert!(matches!(
            tx_b.try_lock_existing_slot(Arc::from("K"), stale, owner),
            Err(ConcurrentAbortReason::WriteLockConflict { ref key }) if key.as_ref() == "K"
        ));
        drop(tx_b);

        // Fresh insert on "K" via public API commits cleanly and is visible in final_state.
        let mut tx_c = st.begin_tx(1).unwrap();
        tx_c.write("K", "c").unwrap();
        tx_c.commit().unwrap();
        assert_eq!(st.final_state().get("K").map(String::as_str), Some("c"));
    }

    #[test]
    fn post_cas_live_directory_check_rejects_unlinked_slot_and_restores_lock() {
        let st = ConcurrentStore::new(
            1,
            &[],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            false,
        )
        .unwrap();

        // Construct an unlocked non-placeholder slot not present in `st.records`.
        let orphan = Arc::new(ConcurrentSlot {
            tid: AtomicU64::new(TidWord::GENESIS_PRESENT.raw()),
            lock_owner: AtomicU64::new(0),
            is_placeholder: AtomicBool::new(false),
            is_detached: AtomicBool::new(false),
            payload: RwLock::new(SlotPayload {
                head_tid: TidWord::GENESIS_PRESENT,
                head_value: Some(Arc::from("ghost")),
                head_writer_tx: TxId::GENESIS,
                head_version_idx: 0,
                history: Vec::new(),
                version_order: Vec::new(),
            }),
        });

        let mut tx = st.begin_tx(0).unwrap();
        tx.write("GHOST", "v").unwrap();
        let owner = u64::from(tx.tx_id.0);
        assert!(matches!(
            tx.try_lock_existing_slot(Arc::from("GHOST"), Arc::clone(&orphan), owner),
            Err(ConcurrentAbortReason::WriteLockConflict { ref key }) if key.as_ref() == "GHOST"
        ));
        assert!(!TidWord::from_raw(orphan.tid.load(Ordering::Acquire)).is_locked());
        assert_eq!(orphan.lock_owner.load(Ordering::Acquire), 0);
    }
}

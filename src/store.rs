use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::path::Path;
use std::rc::Rc;

use crate::epoch::{EpochTracker, GcStats};
use crate::limits::{LimitError, StoreLimits};
use crate::oracle::{
    AbortedTxRecord, CommittedTxRecord, CommittedVersion, ExecutionHistory, RangeReadObservation,
    ReadObservation, RealTimeInterval, TxId, WaitForEntry, WaitForSnapshot, WriteRecord,
};
use crate::range::{RangeIndex, RangeLeafId};
use crate::tid::{TidError, TidVersion, TidWord};
use crate::trace::{AbortedTxSummary, CommittedTxSummary};
use crate::wal::{
    CheckpointEntry, CheckpointSnapshot, CheckpointStats, RecoveredState, WalError, WalFlushStats,
    WalRecord, WalWriteEntry, WalWriter,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolMode {
    SiloStrict,
    DefectValidateBeforeLock,
    DefectUnsortedWriteLocks,
    DefectSkipSelfLockedTidCheck,
    DefectIgnoreReadSetInCommitTid,
    DefectSnapshotReadsHead,
    DefectPublishReadsCurrentEpoch,
    DefectSkipRangeNodeValidation,
    DefectUnsafeGcIgnoresActiveSnapshot,
}

impl ProtocolMode {
    pub fn from_cli_defect(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::SiloStrict),
            "validate_before_lock" => Some(Self::DefectValidateBeforeLock),
            "unsorted_write_locks" => Some(Self::DefectUnsortedWriteLocks),
            "skip_self_locked_tid_check" => Some(Self::DefectSkipSelfLockedTidCheck),
            "ignore_read_set_in_commit_tid" => Some(Self::DefectIgnoreReadSetInCommitTid),
            "snapshot_reads_head" => Some(Self::DefectSnapshotReadsHead),
            "publish_reads_current_epoch" => Some(Self::DefectPublishReadsCurrentEpoch),
            "skip_range_node_validation" => Some(Self::DefectSkipRangeNodeValidation),
            "unsafe_gc_ignores_active_snapshot" => Some(Self::DefectUnsafeGcIgnoresActiveSnapshot),
            _ => None,
        }
    }

    pub fn from_fixture_str(s: &str) -> Option<Self> {
        match s {
            "silo_strict" => Some(Self::SiloStrict),
            "defect_validate_before_lock" => Some(Self::DefectValidateBeforeLock),
            "defect_unsorted_write_locks" => Some(Self::DefectUnsortedWriteLocks),
            "defect_skip_self_locked_tid_check" => Some(Self::DefectSkipSelfLockedTidCheck),
            "defect_ignore_read_set_in_commit_tid" => Some(Self::DefectIgnoreReadSetInCommitTid),
            "defect_snapshot_reads_head" => Some(Self::DefectSnapshotReadsHead),
            "defect_publish_reads_current_epoch" => Some(Self::DefectPublishReadsCurrentEpoch),
            "defect_skip_range_node_validation" => Some(Self::DefectSkipRangeNodeValidation),
            "defect_unsafe_gc_ignores_active_snapshot" => {
                Some(Self::DefectUnsafeGcIgnoresActiveSnapshot)
            }
            _ => None,
        }
    }

    pub fn as_fixture_str(self) -> &'static str {
        match self {
            Self::SiloStrict => "silo_strict",
            Self::DefectValidateBeforeLock => "defect_validate_before_lock",
            Self::DefectUnsortedWriteLocks => "defect_unsorted_write_locks",
            Self::DefectSkipSelfLockedTidCheck => "defect_skip_self_locked_tid_check",
            Self::DefectIgnoreReadSetInCommitTid => "defect_ignore_read_set_in_commit_tid",
            Self::DefectSnapshotReadsHead => "defect_snapshot_reads_head",
            Self::DefectPublishReadsCurrentEpoch => "defect_publish_reads_current_epoch",
            Self::DefectSkipRangeNodeValidation => "defect_skip_range_node_validation",
            Self::DefectUnsafeGcIgnoresActiveSnapshot => "defect_unsafe_gc_ignores_active_snapshot",
        }
    }

    pub fn as_cli_defect_str(self) -> &'static str {
        match self {
            Self::SiloStrict => "none",
            Self::DefectValidateBeforeLock => "validate_before_lock",
            Self::DefectUnsortedWriteLocks => "unsorted_write_locks",
            Self::DefectSkipSelfLockedTidCheck => "skip_self_locked_tid_check",
            Self::DefectIgnoreReadSetInCommitTid => "ignore_read_set_in_commit_tid",
            Self::DefectSnapshotReadsHead => "snapshot_reads_head",
            Self::DefectPublishReadsCurrentEpoch => "publish_reads_current_epoch",
            Self::DefectSkipRangeNodeValidation => "skip_range_node_validation",
            Self::DefectUnsafeGcIgnoresActiveSnapshot => "unsafe_gc_ignores_active_snapshot",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedRecord {
    pub key: Rc<str>,
    pub value: Option<Rc<str>>,
    pub tid: TidWord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    InvalidInitialEpoch { initial_epoch: u32 },
    DuplicateSeedKey { key: String },
    InvalidSeedTid { key: String, reason: String },
    InvalidSeedAbsentValue { key: String },
    Limit(LimitError),
    EpochRegression { observed: u32, current: u32 },
    EpochOverflow { epoch: u32 },
    TidSeqOverflow { epoch: u32 },
    Tid(TidError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInitialEpoch { initial_epoch } => {
                write!(f, "initial_epoch must be >= 1, got {initial_epoch}")
            }
            Self::DuplicateSeedKey { key } => write!(f, "duplicate seed key: {key:?}"),
            Self::InvalidSeedTid { key, reason } => {
                write!(f, "invalid seed TID for key {key:?}: {reason}")
            }
            Self::InvalidSeedAbsentValue { key } => {
                write!(f, "seed ABSENT_BIT/value mismatch for key {key:?}")
            }
            Self::Limit(e) => write!(f, "{e}"),
            Self::EpochRegression { observed, current } => {
                write!(
                    f,
                    "epoch regression: observed {observed} > current {current}"
                )
            }
            Self::EpochOverflow { epoch } => {
                write!(f, "epoch overflow advancing beyond {epoch}")
            }
            Self::TidSeqOverflow { epoch } => {
                write!(f, "TID sequence overflow in epoch {epoch}")
            }
            Self::Tid(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbortReason {
    LockedOnRead {
        key: Rc<str>,
        holder: Rc<str>,
    },
    NotLatest {
        key: Rc<str>,
    },
    ReadSetVersionChanged {
        key: Rc<str>,
        expected: TidWord,
        actual: TidWord,
    },
    ReadSetLockedByOther {
        key: Rc<str>,
        holder: Rc<str>,
    },
    WriteLockConflict {
        key: Rc<str>,
        holder: Rc<str>,
    },
    EpochAdvancedDuringCommit {
        validated_epoch: u32,
        current_epoch: u32,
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
    MaxKeysExceeded {
        limit: usize,
    },
    HistoryCapExceeded {
        key: Rc<str>,
        limit: usize,
    },
    TotalHistoryCapExceeded {
        limit: usize,
    },
    RangeNodeVersionChanged {
        node_id: RangeLeafId,
        expected: u64,
        actual: u64,
    },
    RangeScanCapExceeded {
        limit: usize,
    },
    ScanResultCapExceeded {
        limit: usize,
    },
    WalAppendFailed {
        detail: String,
    },
    ClientAbort,
    TraceEnded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RejectReason {
    SnapshotEpochNotSealed {
        requested: u32,
        global_epoch: u32,
    },
    /// F1: Rejects `BeginSnapshot(S)` when `S < max_seed_epoch` so that
    /// `Oracle A acyclic => Oracle B verified` holds unconditionally even with seeds at `initial_epoch`.
    SnapshotBelowSeedEpoch {
        requested: u32,
        max_seed_epoch: u32,
    },
    SnapshotEpochReclaimed {
        requested: u32,
        gc_floor_epoch: u32,
    },
    NoSafeSnapshotEpoch {
        global_epoch: u32,
        min_active_worker_epoch: u32,
    },
    InvalidRangeBounds {
        low: Rc<str>,
        high: Rc<str>,
    },
    InvalidKey {
        len: usize,
        max: usize,
    },
    ValueTooLarge {
        len: usize,
        max: usize,
    },
    MaxActiveTxs {
        limit: usize,
    },
    MaxTotalTxs {
        limit: usize,
    },
    MaxEpochAdvances {
        limit: usize,
    },
    EpochOverflow {
        global_epoch: u32,
    },
    DuplicateTxId,
    UnknownTx,
    InvalidPhaseOrder,
    WriteInReadOnlySnapshot,
    TxAlreadyTerminated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxState {
    Active,
    Phase1Locking,
    Phase1Locked,
    DefectValidatedUnlocked,
    Phase2Validated,
    Committed,
    Aborted,
}

impl TxState {
    const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Aborted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    Ok,
    ReadResult(Option<Rc<str>>),
    ScanResult(Vec<(Rc<str>, Rc<str>)>),
    Committed { commit_tid: Option<TidWord> },
    Aborted(AbortReason),
    Rejected(RejectReason),
    SkippedAlreadyTerminated,
}

#[derive(Clone, Debug)]
struct RecordVersion {
    tid: TidWord,
    value: Option<Rc<str>>,
    writer_tx: TxId,
    version_idx: usize,
}

#[derive(Clone, Debug)]
struct RecordSlot {
    head: RecordVersion,
    history: Vec<RecordVersion>,
    lock_owner: Option<TxId>,
    is_placeholder: bool,
}

#[derive(Clone, Debug)]
struct ReadEntry {
    tid: TidWord,
    value: Option<Rc<str>>,
}

#[derive(Clone, Debug)]
struct TxRecord {
    id: TxId,
    label: Rc<str>,
    worker_id: Option<u32>,
    start_epoch: u32,
    invoke_seq: u64,
    snapshot_epoch: Option<u32>,
    state: TxState,
    read_set: BTreeMap<Rc<str>, ReadEntry>,
    external_reads: Vec<ReadObservation>,
    node_set: BTreeMap<RangeLeafId, u64>,
    range_reads: Vec<RangeReadObservation>,
    write_set: BTreeMap<Rc<str>, Option<Rc<str>>>,
    write_order: Vec<Rc<str>>,
    lock_queue: Vec<Rc<str>>,
    lock_cursor: usize,
    held_locks: Vec<Rc<str>>,
    locked_write_tids: Vec<TidVersion>,
    validated_epoch: Option<u32>,
}

#[cfg(feature = "mutants")]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StoreMutantFlags {
    pub allow_snapshot_below_seed_epoch: bool,
    pub non_atomic_phase3_history_check: bool,
    pub negative_read_allocates_slot: bool,
    pub skip_split_node_version_bump: bool,
    pub gc_ignores_active_snapshots: bool,
}

pub struct Store {
    records: BTreeMap<Rc<str>, RecordSlot>,
    range_index: RangeIndex,
    epoch_tracker: EpochTracker,
    initial_state: BTreeMap<Rc<str>, Rc<str>>,
    version_order: BTreeMap<Rc<str>, Vec<CommittedVersion>>,
    global_epoch: u32,
    max_seed_epoch: u32,
    epoch_advances: usize,
    limits: StoreLimits,
    mode: ProtocolMode,
    worker_last_tid: Vec<Option<TidVersion>>,
    total_history_entries: usize,
    txs: Vec<TxRecord>,
    tx_index: BTreeMap<Rc<str>, usize>,
    active_tx_count: usize,
    committed_records: Vec<CommittedTxRecord>,
    committed_summaries: Vec<CommittedTxSummary>,
    aborted_records: Vec<AbortedTxRecord>,
    aborted_summaries: Vec<AbortedTxSummary>,
    wait_for_snapshots: Vec<WaitForSnapshot>,
    rt_clock: u64,
    wal: Option<WalWriter>,
    wal_append_error: Option<WalError>,
    #[cfg(feature = "mutants")]
    mutant_flags: StoreMutantFlags,
}

impl Store {
    pub fn new(
        initial_epoch: u32,
        initial_records: &[SeedRecord],
        limits: StoreLimits,
        mode: ProtocolMode,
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
        let mut range_index = RangeIndex::new();
        let mut initial_state = BTreeMap::new();
        let mut version_order = BTreeMap::new();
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
                initial_state.insert(Rc::clone(&sr.key), Rc::clone(v));
            }

            if sr.tid.epoch() > max_seed_epoch {
                max_seed_epoch = sr.tid.epoch();
            }

            records.insert(
                Rc::clone(&sr.key),
                RecordSlot {
                    head: RecordVersion {
                        tid: sr.tid,
                        value: sr.value.clone(),
                        writer_tx: TxId::GENESIS,
                        version_idx: 0,
                    },
                    history: Vec::new(),
                    lock_owner: None,
                    is_placeholder: false,
                },
            );
            range_index.insert_key(Rc::clone(&sr.key));
            version_order.insert(
                Rc::clone(&sr.key),
                vec![CommittedVersion {
                    writer_tx: TxId::GENESIS,
                    tid: sr.tid,
                    value: sr.value.clone(),
                }],
            );
        }

        Ok(Self {
            records,
            range_index,
            epoch_tracker: EpochTracker::new(limits.max_workers),
            initial_state,
            version_order,
            global_epoch: initial_epoch,
            max_seed_epoch,
            epoch_advances: 0,
            limits,
            mode,
            worker_last_tid: vec![None; limits.max_workers],
            total_history_entries: 0,
            txs: Vec::new(),
            tx_index: BTreeMap::new(),
            active_tx_count: 0,
            committed_records: Vec::new(),
            committed_summaries: Vec::new(),
            aborted_records: Vec::new(),
            aborted_summaries: Vec::new(),
            wait_for_snapshots: Vec::new(),
            rt_clock: 0,
            wal: None,
            wal_append_error: None,
            #[cfg(feature = "mutants")]
            mutant_flags: StoreMutantFlags::default(),
        })
    }

    /// Reconstructs a `Store` from crash-recovered durable state, advancing `global_epoch`
    /// strictly past `max(recovered.durable_epoch, recovered.max_observed_epoch)` and
    /// rebuilding [`RangeIndex`] key membership.
    pub fn from_recovered(
        recovered: &RecoveredState,
        limits: StoreLimits,
        mode: ProtocolMode,
    ) -> Result<Self, StoreError> {
        let base_ep = recovered.durable_epoch.max(recovered.max_observed_epoch);
        let restart_epoch = base_ep
            .checked_add(1)
            .ok_or(StoreError::EpochOverflow { epoch: base_ep })?;

        let mut seeds = Vec::with_capacity(recovered.final_head_tids.len());
        for (key, &tid) in &recovered.final_head_tids {
            let value = if tid.is_absent() {
                None
            } else {
                recovered.final_state.get(key).map(|v| Rc::from(v.as_str()))
            };
            seeds.push(SeedRecord {
                key: Rc::from(key.as_str()),
                value,
                tid,
            });
        }
        Self::new(restart_epoch, &seeds, limits, mode)
    }

    /// Attaches a durable redo [`WalWriter`] to this store.
    ///
    /// Fails closed if `wal` is poisoned or if `wal.durable_epoch() >= self.global_epoch`,
    /// guaranteeing newly committed epochs always advance strictly past the WAL durable floor.
    pub fn attach_wal(&mut self, wal: WalWriter) -> Result<(), WalError> {
        if wal.is_poisoned() {
            return Err(WalError::WriterPoisoned);
        }
        if wal.durable_epoch() >= self.global_epoch {
            return Err(WalError::NonMonotonicEpoch {
                requested: self.global_epoch,
                durable_epoch: wal.durable_epoch(),
            });
        }
        self.wal = Some(wal);
        self.wal_append_error = None;
        Ok(())
    }

    pub fn detach_wal(&mut self) -> Option<WalWriter> {
        self.wal.take()
    }

    pub fn durable_epoch(&self) -> u32 {
        self.wal.as_ref().map_or(0, WalWriter::durable_epoch)
    }

    /// Flushes all sealed epochs strictly above `durable_epoch` up to `safe_snapshot_epoch`
    /// through the attached [`WalWriter`] using ordered two-barrier group commit.
    pub fn flush_durable_epoch(&mut self) -> Result<WalFlushStats, WalError> {
        if let Some(ref err) = self.wal_append_error {
            return Err(err.clone());
        }
        let target = self.safe_snapshot_epoch();
        let Some(wal) = self.wal.as_mut() else {
            return Err(WalError::NoWalAttached);
        };
        let cur_durable = wal.durable_epoch();
        let Some(target_epoch) = target else {
            return Err(WalError::NoSealedEpochToFlush {
                global_epoch: self.global_epoch,
                durable_epoch: cur_durable,
            });
        };
        if target_epoch <= cur_durable {
            return Err(WalError::NoSealedEpochToFlush {
                global_epoch: self.global_epoch,
                durable_epoch: cur_durable,
            });
        }

        let mut total_records = 0usize;
        let mut total_batches = 0usize;
        let mut total_bytes = 0u64;
        let mut last_file_bytes = wal.file_bytes();
        for ep in (cur_durable + 1)..=target_epoch {
            let stats = wal.flush_epoch(ep)?;
            total_records += stats.record_count;
            total_batches += stats.batch_count;
            total_bytes += stats.bytes_written;
            last_file_bytes = stats.total_file_bytes;
        }
        Ok(WalFlushStats {
            epoch: target_epoch,
            record_count: total_records,
            batch_count: total_batches,
            bytes_written: total_bytes,
            total_file_bytes: last_file_bytes,
        })
    }

    /// Captures an epoch-consistent MVCC checkpoint snapshot pinned strictly at `epoch`.
    pub fn capture_checkpoint_snapshot(
        &mut self,
        epoch: u32,
    ) -> Result<CheckpointSnapshot, WalError> {
        let min_allowed = self.max_seed_epoch.max(self.epoch_tracker.gc_floor_epoch());
        if epoch >= self.global_epoch || epoch < min_allowed {
            return Err(WalError::InvalidCheckpointEpoch {
                requested: epoch,
                global_epoch: self.global_epoch,
                min_allowed,
            });
        }

        let mut entries = Vec::new();
        for (key, slot) in &self.records {
            if slot.is_placeholder {
                continue;
            }
            let resolved = if slot.head.tid.epoch() <= epoch {
                Some((slot.head.tid.without_lock(), slot.head.value.clone()))
            } else {
                slot.history
                    .iter()
                    .rev()
                    .find(|v| v.tid.epoch() <= epoch)
                    .map(|v| {
                        let latest_tid =
                            TidWord::try_new(v.tid.version(), v.tid.is_absent(), true, false)
                                .expect("valid archived TID");
                        (latest_tid, v.value.clone())
                    })
            };
            if let Some((tid, val_opt)) = resolved {
                entries.push(CheckpointEntry {
                    key: key.to_string(),
                    tid,
                    value: val_opt.map(|v| v.to_string()),
                });
            }
        }

        Ok(CheckpointSnapshot {
            checkpoint_epoch: epoch,
            entries,
        })
    }

    /// Captures an epoch-consistent MVCC snapshot at `checkpoint_epoch` and atomically
    /// writes the checkpoint + resets the attached WAL (only when `checkpoint_epoch == durable_epoch`).
    pub fn checkpoint_and_reset_wal(
        &mut self,
        ckpt_path: impl AsRef<Path>,
        checkpoint_epoch: u32,
    ) -> Result<CheckpointStats, WalError> {
        let snapshot = self.capture_checkpoint_snapshot(checkpoint_epoch)?;
        let Some(wal) = self.wal.as_mut() else {
            return Err(WalError::NoWalAttached);
        };
        wal.checkpoint_and_reset(ckpt_path, &snapshot)
    }

    #[cfg(feature = "mutants")]
    pub(crate) fn set_mutant_flags(&mut self, flags: StoreMutantFlags) {
        self.mutant_flags = flags;
    }

    pub fn global_epoch(&self) -> u32 {
        self.global_epoch
    }

    pub fn max_seed_epoch(&self) -> u32 {
        self.max_seed_epoch
    }

    pub fn gc_floor_epoch(&self) -> u32 {
        self.epoch_tracker.gc_floor_epoch()
    }

    pub fn min_active_worker_epoch(&self) -> u32 {
        self.epoch_tracker
            .min_active_worker_epoch(self.global_epoch)
    }

    pub fn safe_snapshot_epoch(&self) -> Option<u32> {
        self.epoch_tracker
            .safe_snapshot_epoch(self.global_epoch, self.max_seed_epoch)
    }

    pub fn mode(&self) -> ProtocolMode {
        self.mode
    }

    pub fn limits(&self) -> StoreLimits {
        self.limits
    }

    pub fn store_slot_count(&self) -> usize {
        self.records.len()
    }

    pub fn held_lock_count(&self) -> usize {
        self.records
            .values()
            .filter(|s| s.head.tid.is_locked() || s.lock_owner.is_some())
            .count()
    }

    pub fn placeholder_count(&self) -> usize {
        self.records.values().filter(|s| s.is_placeholder).count()
    }

    pub fn total_history_entries(&self) -> usize {
        self.total_history_entries
    }

    pub fn range_index_keys(&self) -> Vec<Rc<str>> {
        self.range_index.all_keys()
    }

    pub fn range_leaf_count(&self) -> usize {
        self.range_index.leaf_count()
    }

    pub fn prune_empty_range_leaves(&mut self) -> usize {
        if self.active_tx_count > 0 {
            return 0;
        }
        self.range_index.prune_empty_leaves()
    }

    pub fn final_state(&self) -> BTreeMap<Rc<str>, Rc<str>> {
        let mut out = BTreeMap::new();
        for (k, slot) in &self.records {
            if !slot.is_placeholder {
                if let Some(ref v) = slot.head.value {
                    out.insert(Rc::clone(k), Rc::clone(v));
                }
            }
        }
        out
    }

    pub fn final_head_tids(&self) -> BTreeMap<Rc<str>, TidWord> {
        self.records
            .iter()
            .filter(|(_, s)| !s.is_placeholder)
            .map(|(k, s)| (Rc::clone(k), s.head.tid))
            .collect()
    }

    pub fn archived_history_tids(&self) -> BTreeMap<Rc<str>, Vec<TidWord>> {
        let mut out = BTreeMap::new();
        for (k, slot) in &self.records {
            if !slot.history.is_empty() {
                out.insert(Rc::clone(k), slot.history.iter().map(|h| h.tid).collect());
            }
        }
        out
    }

    pub fn tx_state(&self, label: &str) -> Option<TxState> {
        self.tx_index.get(label).map(|&idx| self.txs[idx].state)
    }

    pub(crate) fn committed_summaries(&self) -> &[CommittedTxSummary] {
        &self.committed_summaries
    }

    pub(crate) fn aborted_summaries(&self) -> &[AbortedTxSummary] {
        &self.aborted_summaries
    }

    fn tx_label_by_id(&self, id: TxId) -> Rc<str> {
        if id == TxId::GENESIS {
            Rc::from("T0")
        } else {
            Rc::clone(&self.txs[(id.0 - 1) as usize].label)
        }
    }

    fn ensure_genesis_absent_version(&mut self, key: &Rc<str>) {
        self.version_order.entry(Rc::clone(key)).or_insert_with(|| {
            vec![CommittedVersion {
                writer_tx: TxId::GENESIS,
                tid: TidWord::ABSENT_UNSEEN,
                value: None,
            }]
        });
    }

    /// Single shared rollback helper executed on EVERY abort path so zero locks and
    /// zero insert placeholders can ever leak.
    fn release_tx_locks_and_placeholders(&mut self, tx_idx: usize) {
        let tx_id = self.txs[tx_idx].id;
        let held = std::mem::take(&mut self.txs[tx_idx].held_locks);
        for key in held {
            let remove_placeholder = self
                .records
                .get(&key)
                .is_some_and(|s| s.is_placeholder && s.lock_owner == Some(tx_id));
            if remove_placeholder {
                self.records.remove(&key);
                self.range_index.remove_placeholder_key(&key);
            } else if let Some(slot) = self.records.get_mut(&key) {
                if slot.lock_owner == Some(tx_id) {
                    slot.head.tid = slot.head.tid.without_lock();
                    slot.lock_owner = None;
                }
            }
        }
        self.txs[tx_idx].lock_queue.clear();
        self.txs[tx_idx].lock_cursor = 0;
        self.txs[tx_idx].locked_write_tids.clear();
    }

    fn unregister_tx_from_epoch_tracker(&mut self, tx_idx: usize) {
        if let Some(snap_ep) = self.txs[tx_idx].snapshot_epoch {
            self.epoch_tracker.unregister_snapshot(snap_ep);
        } else if let Some(worker_id) = self.txs[tx_idx].worker_id {
            let start_ep = self.txs[tx_idx].start_epoch;
            self.epoch_tracker.unregister_occ(worker_id, start_ep);
        }
    }

    fn abort_tx(&mut self, tx_idx: usize, reason: AbortReason) -> StepOutcome {
        self.release_tx_locks_and_placeholders(tx_idx);
        if !self.txs[tx_idx].state.is_terminal() {
            self.active_tx_count -= 1;
            self.unregister_tx_from_epoch_tracker(tx_idx);
        }
        self.txs[tx_idx].state = TxState::Aborted;
        let id = self.txs[tx_idx].id;
        let label = Rc::clone(&self.txs[tx_idx].label);
        self.aborted_records.push(AbortedTxRecord {
            id,
            label: Rc::clone(&label),
        });
        self.aborted_summaries.push(AbortedTxSummary {
            tx: label,
            reason: reason.clone(),
        });
        StepOutcome::Aborted(reason)
    }

    fn capture_wait_for_snapshot(&mut self) {
        let mut participants = Vec::new();
        for tx in &self.txs {
            if tx.state == TxState::Phase1Locking {
                let remaining = if tx.lock_cursor < tx.lock_queue.len() {
                    tx.lock_queue[tx.lock_cursor..].to_vec()
                } else {
                    Vec::new()
                };
                participants.push(WaitForEntry {
                    id: tx.id,
                    label: Rc::clone(&tx.label),
                    held: tx.held_locks.clone(),
                    remaining,
                });
            }
        }
        if participants.len() >= 2 {
            self.wait_for_snapshots
                .push(WaitForSnapshot { participants });
        }
    }

    fn next_rt_seq(&mut self) -> u64 {
        self.rt_clock = self.rt_clock.saturating_add(1);
        self.rt_clock
    }

    pub fn begin(&mut self, tx_label: &str, worker_id: u32) -> StepOutcome {
        if self.tx_index.contains_key(tx_label) {
            return StepOutcome::Rejected(RejectReason::DuplicateTxId);
        }
        if self.active_tx_count >= self.limits.max_active_txs {
            return StepOutcome::Rejected(RejectReason::MaxActiveTxs {
                limit: self.limits.max_active_txs,
            });
        }
        if self.txs.len() >= self.limits.max_total_txs {
            return StepOutcome::Rejected(RejectReason::MaxTotalTxs {
                limit: self.limits.max_total_txs,
            });
        }
        let idx = self.txs.len();
        let id = TxId((idx + 1) as u32);
        let label: Rc<str> = Rc::from(tx_label);
        let start_epoch = self.global_epoch;
        let invoke_seq = self.next_rt_seq();
        self.txs.push(TxRecord {
            id,
            label: Rc::clone(&label),
            worker_id: Some(worker_id),
            start_epoch,
            invoke_seq,
            snapshot_epoch: None,
            state: TxState::Active,
            read_set: BTreeMap::new(),
            external_reads: Vec::new(),
            node_set: BTreeMap::new(),
            range_reads: Vec::new(),
            write_set: BTreeMap::new(),
            write_order: Vec::new(),
            lock_queue: Vec::new(),
            lock_cursor: 0,
            held_locks: Vec::new(),
            locked_write_tids: Vec::new(),
            validated_epoch: None,
        });
        self.tx_index.insert(label, idx);
        self.active_tx_count += 1;
        self.epoch_tracker.register_occ(worker_id, start_epoch);
        StepOutcome::Ok
    }

    /// Starts a read-only snapshot pinned at [`Store::safe_snapshot_epoch`].
    ///
    /// Applies active-worker epoch watermarking (`min_active_worker_epoch - 1`), mirroring
    /// multi-threaded snapshot safety semantics: a long-lived active OCC transaction can pin
    /// `begin_safe_snapshot` even where an explicit `begin_snapshot(global_epoch - 1)` succeeds.
    pub fn begin_safe_snapshot(&mut self, tx_label: &str) -> StepOutcome {
        if self.tx_index.contains_key(tx_label) {
            return StepOutcome::Rejected(RejectReason::DuplicateTxId);
        }
        let Some(snap_ep) = self.safe_snapshot_epoch() else {
            return StepOutcome::Rejected(RejectReason::NoSafeSnapshotEpoch {
                global_epoch: self.global_epoch,
                min_active_worker_epoch: self.min_active_worker_epoch(),
            });
        };
        self.begin_snapshot(tx_label, snap_ep)
    }

    pub fn begin_snapshot(&mut self, tx_label: &str, snapshot_epoch: u32) -> StepOutcome {
        if self.tx_index.contains_key(tx_label) {
            return StepOutcome::Rejected(RejectReason::DuplicateTxId);
        }
        if snapshot_epoch >= self.global_epoch {
            return StepOutcome::Rejected(RejectReason::SnapshotEpochNotSealed {
                requested: snapshot_epoch,
                global_epoch: self.global_epoch,
            });
        }
        #[cfg(feature = "mutants")]
        let skip_f1 = self.mutant_flags.allow_snapshot_below_seed_epoch;
        #[cfg(not(feature = "mutants"))]
        let skip_f1 = false;

        // F1: reject snapshots below max_seed_epoch so Oracle A acyclic => Oracle B verified unconditionally.
        if !skip_f1 && snapshot_epoch < self.max_seed_epoch {
            return StepOutcome::Rejected(RejectReason::SnapshotBelowSeedEpoch {
                requested: snapshot_epoch,
                max_seed_epoch: self.max_seed_epoch,
            });
        }
        let gc_floor = self.epoch_tracker.gc_floor_epoch();
        if gc_floor > 0 && snapshot_epoch < gc_floor {
            return StepOutcome::Rejected(RejectReason::SnapshotEpochReclaimed {
                requested: snapshot_epoch,
                gc_floor_epoch: gc_floor,
            });
        }
        if self.active_tx_count >= self.limits.max_active_txs {
            return StepOutcome::Rejected(RejectReason::MaxActiveTxs {
                limit: self.limits.max_active_txs,
            });
        }
        if self.txs.len() >= self.limits.max_total_txs {
            return StepOutcome::Rejected(RejectReason::MaxTotalTxs {
                limit: self.limits.max_total_txs,
            });
        }
        let idx = self.txs.len();
        let id = TxId((idx + 1) as u32);
        let label: Rc<str> = Rc::from(tx_label);
        let invoke_seq = self.next_rt_seq();
        self.txs.push(TxRecord {
            id,
            label: Rc::clone(&label),
            worker_id: None,
            start_epoch: self.global_epoch,
            invoke_seq,
            snapshot_epoch: Some(snapshot_epoch),
            state: TxState::Active,
            read_set: BTreeMap::new(),
            external_reads: Vec::new(),
            node_set: BTreeMap::new(),
            range_reads: Vec::new(),
            write_set: BTreeMap::new(),
            write_order: Vec::new(),
            lock_queue: Vec::new(),
            lock_cursor: 0,
            held_locks: Vec::new(),
            locked_write_tids: Vec::new(),
            validated_epoch: None,
        });
        self.tx_index.insert(label, idx);
        self.active_tx_count += 1;
        self.epoch_tracker.register_snapshot(snapshot_epoch);
        StepOutcome::Ok
    }

    /// Reclaims archived MVCC history entries strictly older than the newest version at or below
    /// the safe reclamation cutoff, keeping all record slots (including tombstones) and
    /// `version_order` completely intact for exact version attribution.
    pub fn gc_epochs(&mut self) -> GcStats {
        #[cfg(feature = "mutants")]
        let mutant_ignore_snaps = self.mutant_flags.gc_ignores_active_snapshots;
        #[cfg(not(feature = "mutants"))]
        let mutant_ignore_snaps = false;

        let ignore_active_snapshots =
            self.mode == ProtocolMode::DefectUnsafeGcIgnoresActiveSnapshot || mutant_ignore_snaps;

        let Some(cutoff) = self.epoch_tracker.reclaim_cutoff(
            self.global_epoch,
            self.max_seed_epoch,
            ignore_active_snapshots,
        ) else {
            return GcStats {
                reclaimed_history_entries: 0,
                new_gc_floor_epoch: self.epoch_tracker.gc_floor_epoch(),
            };
        };

        let mut reclaimed_total = 0usize;
        for slot in self.records.values_mut() {
            if slot.is_placeholder || slot.history.is_empty() {
                continue;
            }
            let drop_count = if slot.head.tid.epoch() <= cutoff {
                slot.history.len()
            } else {
                slot.history
                    .iter()
                    .rposition(|v| v.tid.epoch() <= cutoff)
                    .unwrap_or(0)
            };
            if drop_count > 0 {
                slot.history.drain(..drop_count);
                reclaimed_total += drop_count;
            }
        }
        self.total_history_entries = self.total_history_entries.saturating_sub(reclaimed_total);
        let new_floor = self.epoch_tracker.advance_gc_floor(cutoff);
        if self.active_tx_count == 0 {
            self.range_index.prune_empty_leaves();
        }

        GcStats {
            reclaimed_history_entries: reclaimed_total,
            new_gc_floor_epoch: new_floor,
        }
    }

    pub fn read(&mut self, tx_label: &str, key: &str) -> StepOutcome {
        let Some(&tx_idx) = self.tx_index.get(tx_label) else {
            return StepOutcome::Rejected(RejectReason::UnknownTx);
        };
        if self.txs[tx_idx].state.is_terminal() {
            return StepOutcome::Rejected(RejectReason::TxAlreadyTerminated);
        }
        if self.txs[tx_idx].state != TxState::Active {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }
        if key.is_empty() || key.len() > self.limits.max_key_bytes {
            return StepOutcome::Rejected(RejectReason::InvalidKey {
                len: key.len(),
                max: self.limits.max_key_bytes,
            });
        }
        if let Some(snap_ep) = self.txs[tx_idx].snapshot_epoch {
            return self.snapshot_read(tx_idx, key, snap_ep);
        }

        // RYOW: local write-set takes precedence without touching read_set.
        if let Some(buffered) = self.txs[tx_idx].write_set.get(key) {
            return StepOutcome::ReadResult(buffered.clone());
        }

        let tx_id = self.txs[tx_idx].id;
        let key_rc: Rc<str> = match self.records.get_key_value(key) {
            Some((k, _)) => Rc::clone(k),
            None => Rc::from(key),
        };

        let (current_word, value, source_tx, version_idx) = match self.records.get(&key_rc) {
            Some(slot) => {
                if slot.head.tid.is_locked() && slot.lock_owner != Some(tx_id) {
                    let holder_id = slot.lock_owner.unwrap_or(TxId::GENESIS);
                    let holder = self.tx_label_by_id(holder_id);
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::LockedOnRead {
                            key: key_rc,
                            holder,
                        },
                    );
                }
                if !slot.head.tid.is_latest() {
                    return self.abort_tx(tx_idx, AbortReason::NotLatest { key: key_rc });
                }
                (
                    slot.head.tid,
                    slot.head.value.clone(),
                    slot.head.writer_tx,
                    slot.head.version_idx,
                )
            }
            None => {
                #[cfg(feature = "mutants")]
                if self.mutant_flags.negative_read_allocates_slot {
                    self.records.insert(
                        Rc::clone(&key_rc),
                        RecordSlot {
                            head: RecordVersion {
                                tid: TidWord::ABSENT_UNSEEN,
                                value: None,
                                writer_tx: TxId::GENESIS,
                                version_idx: 0,
                            },
                            history: Vec::new(),
                            lock_owner: None,
                            is_placeholder: false,
                        },
                    );
                }
                (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0)
            }
        };

        // Repeat read strict opacity check
        if let Some(prev) = self.txs[tx_idx].read_set.get(&key_rc) {
            if prev.tid != current_word {
                let expected = prev.tid.without_lock();
                return self.abort_tx(
                    tx_idx,
                    AbortReason::ReadSetVersionChanged {
                        key: key_rc,
                        expected,
                        actual: current_word.without_lock(),
                    },
                );
            }
            return StepOutcome::ReadResult(value);
        }

        if self.txs[tx_idx].read_set.len() >= self.limits.max_read_set {
            return self.abort_tx(
                tx_idx,
                AbortReason::ReadSetCapExceeded {
                    limit: self.limits.max_read_set,
                },
            );
        }

        self.ensure_genesis_absent_version(&key_rc);
        self.txs[tx_idx].read_set.insert(
            Rc::clone(&key_rc),
            ReadEntry {
                tid: current_word,
                value: value.clone(),
            },
        );
        self.txs[tx_idx].external_reads.push(ReadObservation {
            key: key_rc,
            observed_tid: current_word.without_lock(),
            value: value.clone(),
            source_tx,
            version_idx,
        });
        StepOutcome::ReadResult(value)
    }

    fn snapshot_read(&mut self, tx_idx: usize, key: &str, snap_ep: u32) -> StepOutcome {
        let key_rc: Rc<str> = match self.records.get_key_value(key) {
            Some((k, _)) => Rc::clone(k),
            None => Rc::from(key),
        };

        let (obs_tid, value, source_tx, version_idx) = match self.records.get(&key_rc) {
            Some(slot) if !slot.is_placeholder => {
                if self.mode == ProtocolMode::DefectSnapshotReadsHead
                    || slot.head.tid.epoch() <= snap_ep
                {
                    (
                        slot.head.tid.without_lock(),
                        slot.head.value.clone(),
                        slot.head.writer_tx,
                        slot.head.version_idx,
                    )
                } else if let Some(h) = slot.history.iter().rev().find(|v| v.tid.epoch() <= snap_ep)
                {
                    (
                        h.tid.without_lock(),
                        h.value.clone(),
                        h.writer_tx,
                        h.version_idx,
                    )
                } else {
                    (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0)
                }
            }
            _ => (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0),
        };

        if let Some(prev) = self.txs[tx_idx].read_set.get(&key_rc) {
            if prev.tid != obs_tid {
                // Under D5, record changed repeat observation so oracles observe the anomaly.
                self.txs[tx_idx].read_set.insert(
                    Rc::clone(&key_rc),
                    ReadEntry {
                        tid: obs_tid,
                        value: value.clone(),
                    },
                );
                self.txs[tx_idx].external_reads.push(ReadObservation {
                    key: key_rc,
                    observed_tid: obs_tid,
                    value: value.clone(),
                    source_tx,
                    version_idx,
                });
            }
            return StepOutcome::ReadResult(value);
        }

        if self.txs[tx_idx].read_set.len() >= self.limits.max_read_set {
            return self.abort_tx(
                tx_idx,
                AbortReason::ReadSetCapExceeded {
                    limit: self.limits.max_read_set,
                },
            );
        }

        self.ensure_genesis_absent_version(&key_rc);
        self.txs[tx_idx].read_set.insert(
            Rc::clone(&key_rc),
            ReadEntry {
                tid: obs_tid,
                value: value.clone(),
            },
        );
        self.txs[tx_idx].external_reads.push(ReadObservation {
            key: key_rc,
            observed_tid: obs_tid,
            value: value.clone(),
            source_tx,
            version_idx,
        });
        StepOutcome::ReadResult(value)
    }

    /// Executes a half-open `[low, high)` range scan with repeat-scan stability,
    /// full read-your-own-writes merging, and Phase-2 node-version phantom protection.
    pub fn scan(&mut self, tx_label: &str, low: &str, high: &str) -> StepOutcome {
        let Some(&tx_idx) = self.tx_index.get(tx_label) else {
            return StepOutcome::Rejected(RejectReason::UnknownTx);
        };
        if self.txs[tx_idx].state.is_terminal() {
            return StepOutcome::Rejected(RejectReason::TxAlreadyTerminated);
        }
        if self.txs[tx_idx].state != TxState::Active {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }
        if low.is_empty()
            || low.len() > self.limits.max_key_bytes
            || high.is_empty()
            || high.len() > self.limits.max_key_bytes
            || low >= high
        {
            return StepOutcome::Rejected(RejectReason::InvalidRangeBounds {
                low: Rc::from(low),
                high: Rc::from(high),
            });
        }
        if self.txs[tx_idx].range_reads.len() >= self.limits.max_range_scans_per_tx {
            return self.abort_tx(
                tx_idx,
                AbortReason::RangeScanCapExceeded {
                    limit: self.limits.max_range_scans_per_tx,
                },
            );
        }
        if let Some(snap_ep) = self.txs[tx_idx].snapshot_epoch {
            return self.snapshot_scan(tx_idx, low, high, snap_ep);
        }

        // Record overlapping leaf versions and enforce repeat-scan stability.
        let leaves = self.range_index.overlapping_leaves(low, high);
        for (leaf_id, ver) in leaves {
            if let Some(&expected) = self.txs[tx_idx].node_set.get(&leaf_id) {
                if expected != ver {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::RangeNodeVersionChanged {
                            node_id: leaf_id,
                            expected,
                            actual: ver,
                        },
                    );
                }
            } else {
                self.txs[tx_idx].node_set.insert(leaf_id, ver);
            }
        }

        let tx_id = self.txs[tx_idx].id;
        let matching_keys: Vec<Rc<str>> = self
            .records
            .range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
            .map(|(k, _)| Rc::clone(k))
            .collect();

        let mut external_present: Vec<(Rc<str>, Rc<str>)> = Vec::new();
        let mut observed_keys: BTreeSet<Rc<str>> = BTreeSet::new();

        for key_rc in matching_keys {
            if self.txs[tx_idx].write_set.contains_key(&key_rc) {
                continue;
            }
            let (current_word, value, source_tx, version_idx) = {
                let slot = self.records.get(&key_rc).expect("key from records.range");
                if slot.head.tid.is_locked() && slot.lock_owner != Some(tx_id) {
                    let holder_id = slot.lock_owner.unwrap_or(TxId::GENESIS);
                    let holder = self.tx_label_by_id(holder_id);
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::LockedOnRead {
                            key: key_rc,
                            holder,
                        },
                    );
                }
                if !slot.head.tid.is_latest() {
                    return self.abort_tx(tx_idx, AbortReason::NotLatest { key: key_rc });
                }
                (
                    slot.head.tid,
                    slot.head.value.clone(),
                    slot.head.writer_tx,
                    slot.head.version_idx,
                )
            };

            if let Some(prev) = self.txs[tx_idx].read_set.get(&key_rc) {
                if prev.tid != current_word {
                    let expected = prev.tid.without_lock();
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::ReadSetVersionChanged {
                            key: key_rc,
                            expected,
                            actual: current_word.without_lock(),
                        },
                    );
                }
            } else {
                if self.txs[tx_idx].read_set.len() >= self.limits.max_read_set {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::ReadSetCapExceeded {
                            limit: self.limits.max_read_set,
                        },
                    );
                }
                self.ensure_genesis_absent_version(&key_rc);
                self.txs[tx_idx].read_set.insert(
                    Rc::clone(&key_rc),
                    ReadEntry {
                        tid: current_word,
                        value: value.clone(),
                    },
                );
                self.txs[tx_idx].external_reads.push(ReadObservation {
                    key: Rc::clone(&key_rc),
                    observed_tid: current_word.without_lock(),
                    value: value.clone(),
                    source_tx,
                    version_idx,
                });
            }

            observed_keys.insert(Rc::clone(&key_rc));
            if let Some(v) = value {
                external_present.push((key_rc, v));
            }
        }

        // Full RYOW merge including buffered inserts that do not yet have a store slot.
        let mut merged: BTreeMap<Rc<str>, Rc<str>> = external_present.iter().cloned().collect();
        let mut self_written_at_scan: BTreeSet<Rc<str>> = BTreeSet::new();
        for (k, v_opt) in self.txs[tx_idx]
            .write_set
            .range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
        {
            self_written_at_scan.insert(Rc::clone(k));
            match v_opt {
                Some(v) => {
                    merged.insert(Rc::clone(k), Rc::clone(v));
                }
                None => {
                    merged.remove(k);
                }
            }
        }
        let visible_results: Vec<(Rc<str>, Rc<str>)> = merged.into_iter().collect();
        if visible_results.len() > self.limits.max_scan_results {
            return self.abort_tx(
                tx_idx,
                AbortReason::ScanResultCapExceeded {
                    limit: self.limits.max_scan_results,
                },
            );
        }

        self.txs[tx_idx].range_reads.push(RangeReadObservation {
            low: Rc::from(low),
            high: Rc::from(high),
            external_present,
            observed_keys,
            self_written_at_scan,
        });
        StepOutcome::ScanResult(visible_results)
    }

    fn snapshot_scan(&mut self, tx_idx: usize, low: &str, high: &str, snap_ep: u32) -> StepOutcome {
        let matching_keys: Vec<Rc<str>> = self
            .records
            .range::<str, _>((Bound::Included(low), Bound::Excluded(high)))
            .filter(|(_, slot)| !slot.is_placeholder)
            .map(|(k, _)| Rc::clone(k))
            .collect();

        let mut external_present: Vec<(Rc<str>, Rc<str>)> = Vec::new();
        let mut observed_keys: BTreeSet<Rc<str>> = BTreeSet::new();

        for key_rc in matching_keys {
            let (obs_tid, value, source_tx, version_idx) = {
                let slot = self.records.get(&key_rc).expect("key from records.range");
                if self.mode == ProtocolMode::DefectSnapshotReadsHead
                    || slot.head.tid.epoch() <= snap_ep
                {
                    (
                        slot.head.tid.without_lock(),
                        slot.head.value.clone(),
                        slot.head.writer_tx,
                        slot.head.version_idx,
                    )
                } else if let Some(h) = slot.history.iter().rev().find(|v| v.tid.epoch() <= snap_ep)
                {
                    (
                        h.tid.without_lock(),
                        h.value.clone(),
                        h.writer_tx,
                        h.version_idx,
                    )
                } else {
                    (TidWord::ABSENT_UNSEEN, None, TxId::GENESIS, 0)
                }
            };

            if let Some(prev) = self.txs[tx_idx].read_set.get(&key_rc) {
                if prev.tid != obs_tid {
                    self.txs[tx_idx].read_set.insert(
                        Rc::clone(&key_rc),
                        ReadEntry {
                            tid: obs_tid,
                            value: value.clone(),
                        },
                    );
                    self.txs[tx_idx].external_reads.push(ReadObservation {
                        key: Rc::clone(&key_rc),
                        observed_tid: obs_tid,
                        value: value.clone(),
                        source_tx,
                        version_idx,
                    });
                }
            } else {
                if self.txs[tx_idx].read_set.len() >= self.limits.max_read_set {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::ReadSetCapExceeded {
                            limit: self.limits.max_read_set,
                        },
                    );
                }
                self.ensure_genesis_absent_version(&key_rc);
                self.txs[tx_idx].read_set.insert(
                    Rc::clone(&key_rc),
                    ReadEntry {
                        tid: obs_tid,
                        value: value.clone(),
                    },
                );
                self.txs[tx_idx].external_reads.push(ReadObservation {
                    key: Rc::clone(&key_rc),
                    observed_tid: obs_tid,
                    value: value.clone(),
                    source_tx,
                    version_idx,
                });
            }

            observed_keys.insert(Rc::clone(&key_rc));
            if let Some(v) = value {
                external_present.push((key_rc, v));
            }
        }

        if external_present.len() > self.limits.max_scan_results {
            return self.abort_tx(
                tx_idx,
                AbortReason::ScanResultCapExceeded {
                    limit: self.limits.max_scan_results,
                },
            );
        }

        self.txs[tx_idx].range_reads.push(RangeReadObservation {
            low: Rc::from(low),
            high: Rc::from(high),
            external_present: external_present.clone(),
            observed_keys,
            self_written_at_scan: BTreeSet::new(),
        });
        StepOutcome::ScanResult(external_present)
    }

    fn buffer_write_op(&mut self, tx_label: &str, key: &str, value: Option<&str>) -> StepOutcome {
        let Some(&tx_idx) = self.tx_index.get(tx_label) else {
            return StepOutcome::Rejected(RejectReason::UnknownTx);
        };
        if self.txs[tx_idx].state.is_terminal() {
            return StepOutcome::Rejected(RejectReason::TxAlreadyTerminated);
        }
        if self.txs[tx_idx].snapshot_epoch.is_some() {
            return StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot);
        }
        if self.txs[tx_idx].state != TxState::Active {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }
        if key.is_empty() || key.len() > self.limits.max_key_bytes {
            return StepOutcome::Rejected(RejectReason::InvalidKey {
                len: key.len(),
                max: self.limits.max_key_bytes,
            });
        }
        if let Some(v) = value {
            if v.len() > self.limits.max_value_bytes {
                return StepOutcome::Rejected(RejectReason::ValueTooLarge {
                    len: v.len(),
                    max: self.limits.max_value_bytes,
                });
            }
        }

        let is_new_key = !self.txs[tx_idx].write_set.contains_key(key);
        if is_new_key && self.txs[tx_idx].write_set.len() >= self.limits.max_write_set {
            return self.abort_tx(
                tx_idx,
                AbortReason::WriteSetCapExceeded {
                    limit: self.limits.max_write_set,
                },
            );
        }

        let key_rc: Rc<str> = match self.records.get_key_value(key) {
            Some((k, _)) => Rc::clone(k),
            None => Rc::from(key),
        };
        if is_new_key {
            self.txs[tx_idx].write_order.push(Rc::clone(&key_rc));
        }
        self.txs[tx_idx]
            .write_set
            .insert(key_rc, value.map(Rc::from));
        StepOutcome::Ok
    }

    pub fn write(&mut self, tx_label: &str, key: &str, value: &str) -> StepOutcome {
        self.buffer_write_op(tx_label, key, Some(value))
    }

    pub fn delete(&mut self, tx_label: &str, key: &str) -> StepOutcome {
        self.buffer_write_op(tx_label, key, None)
    }

    fn lookup_for_phase(&self, tx_label: &str, if_active: bool) -> Result<usize, StepOutcome> {
        let Some(&tx_idx) = self.tx_index.get(tx_label) else {
            return Err(StepOutcome::Rejected(RejectReason::UnknownTx));
        };
        if self.txs[tx_idx].state.is_terminal() {
            return if if_active {
                Err(StepOutcome::SkippedAlreadyTerminated)
            } else {
                Err(StepOutcome::Rejected(RejectReason::TxAlreadyTerminated))
            };
        }
        Ok(tx_idx)
    }

    fn init_lock_queue_if_needed(&mut self, tx_idx: usize) {
        if self.txs[tx_idx].lock_queue.is_empty() && !self.txs[tx_idx].write_set.is_empty() {
            let queue: Vec<Rc<str>> = if self.mode == ProtocolMode::DefectUnsortedWriteLocks {
                self.txs[tx_idx].write_order.clone()
            } else {
                // Canonical ascending UTF-8 key order from BTreeMap (deadlock-free)
                self.txs[tx_idx].write_set.keys().cloned().collect()
            };
            self.txs[tx_idx].lock_queue = queue;
            self.txs[tx_idx].lock_cursor = 0;
        }
    }

    fn lock_steps(&mut self, tx_idx: usize, single_step: bool) -> StepOutcome {
        if self.txs[tx_idx].snapshot_epoch.is_some() {
            return StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot);
        }
        let from_d1_validated = self.txs[tx_idx].state == TxState::DefectValidatedUnlocked;
        if !matches!(
            self.txs[tx_idx].state,
            TxState::Active | TxState::Phase1Locking | TxState::DefectValidatedUnlocked
        ) {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }

        self.init_lock_queue_if_needed(tx_idx);
        let queue_len = self.txs[tx_idx].lock_queue.len();
        if queue_len == 0 {
            self.txs[tx_idx].state = if from_d1_validated {
                TxState::Phase2Validated
            } else {
                TxState::Phase1Locked
            };
            return StepOutcome::Ok;
        }

        let tx_id = self.txs[tx_idx].id;
        self.txs[tx_idx].state = TxState::Phase1Locking;

        while self.txs[tx_idx].lock_cursor < queue_len {
            let cursor = self.txs[tx_idx].lock_cursor;
            let key = Rc::clone(&self.txs[tx_idx].lock_queue[cursor]);

            if let Some(slot) = self.records.get(&key) {
                if slot.head.tid.is_locked() {
                    let holder_id = slot.lock_owner.unwrap_or(TxId::GENESIS);
                    let holder = self.tx_label_by_id(holder_id);
                    // Record potential wait-for snapshot before releasing locks
                    self.capture_wait_for_snapshot();
                    return self.abort_tx(tx_idx, AbortReason::WriteLockConflict { key, holder });
                }
                let slot_mut = self.records.get_mut(&key).unwrap();
                let pre_ver = slot_mut.head.tid.version();
                slot_mut.head.tid = slot_mut.head.tid.with_lock();
                slot_mut.lock_owner = Some(tx_id);
                self.txs[tx_idx].held_locks.push(key);
                self.txs[tx_idx].locked_write_tids.push(pre_ver);
            } else {
                if self.records.len() >= self.limits.max_keys {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::MaxKeysExceeded {
                            limit: self.limits.max_keys,
                        },
                    );
                }
                // Pre-check self-scanned leaf version BEFORE mutating RangeIndex so a
                // concurrent phantom on the same leaf is never masked by own-insert adjustment.
                let (pre_leaf_id, pre_leaf_ver) = self.range_index.leaf_for_key(&key);
                if let Some(&expected) = self.txs[tx_idx].node_set.get(&pre_leaf_id) {
                    if expected != pre_leaf_ver {
                        return self.abort_tx(
                            tx_idx,
                            AbortReason::RangeNodeVersionChanged {
                                node_id: pre_leaf_id,
                                expected,
                                actual: pre_leaf_ver,
                            },
                        );
                    }
                }
                self.records.insert(
                    Rc::clone(&key),
                    RecordSlot {
                        head: RecordVersion {
                            tid: TidWord::ABSENT_LOCKED_PLACEHOLDER,
                            value: None,
                            writer_tx: tx_id,
                            version_idx: 0,
                        },
                        history: Vec::new(),
                        lock_owner: Some(tx_id),
                        is_placeholder: true,
                    },
                );
                #[cfg(feature = "mutants")]
                let skip_split_bump = self.mutant_flags.skip_split_node_version_bump;
                #[cfg(not(feature = "mutants"))]
                let skip_split_bump = false;

                let outcome = self
                    .range_index
                    .insert_key_internal(Rc::clone(&key), skip_split_bump);
                if self.txs[tx_idx]
                    .node_set
                    .contains_key(&outcome.pre_split_leaf_id)
                {
                    if let Some(updated_ver) =
                        self.range_index.leaf_version(outcome.pre_split_leaf_id)
                    {
                        self.txs[tx_idx]
                            .node_set
                            .insert(outcome.pre_split_leaf_id, updated_ver);
                    }
                    if let Some((right_id, _, right_ver)) = outcome.split {
                        let overlaps_scan = self.txs[tx_idx].range_reads.iter().any(|rr| {
                            self.range_index
                                .leaf_overlaps_range(right_id, &rr.low, &rr.high)
                        });
                        if overlaps_scan {
                            self.txs[tx_idx].node_set.insert(right_id, right_ver);
                        }
                    }
                }
                self.txs[tx_idx].held_locks.push(key);
                self.txs[tx_idx].locked_write_tids.push(TidVersion::ZERO);
            }

            self.txs[tx_idx].lock_cursor += 1;
            if single_step {
                break;
            }
        }

        if self.txs[tx_idx].lock_cursor == queue_len {
            self.txs[tx_idx].state = if self.txs[tx_idx].validated_epoch.is_some() {
                TxState::Phase2Validated
            } else {
                TxState::Phase1Locked
            };
        }
        StepOutcome::Ok
    }

    pub fn phase1_lock_next(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        self.lock_steps(tx_idx, true)
    }

    pub fn phase1_lock_all(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        self.lock_steps(tx_idx, false)
    }

    fn do_phase2_validate(&mut self, tx_idx: usize) -> StepOutcome {
        if self.txs[tx_idx].snapshot_epoch.is_some() {
            return StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot);
        }
        let allowed_active = self.mode == ProtocolMode::DefectValidateBeforeLock
            && self.txs[tx_idx].state == TxState::Active;
        if self.txs[tx_idx].state != TxState::Phase1Locked && !allowed_active {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }

        let tx_id = self.txs[tx_idx].id;
        // Iterate read_set in canonical ascending key order
        let read_entries: Vec<(Rc<str>, TidWord)> = self.txs[tx_idx]
            .read_set
            .iter()
            .map(|(k, e)| (Rc::clone(k), e.tid))
            .collect();

        for (key, obs_tid) in read_entries {
            if obs_tid == TidWord::ABSENT_UNSEEN {
                if let Some(slot) = self.records.get(&key) {
                    let own_placeholder = slot.is_placeholder
                        && slot.lock_owner == Some(tx_id)
                        && slot.head.tid.without_lock() == TidWord::ABSENT_UNSEEN;
                    if !own_placeholder {
                        if slot.head.tid.is_locked() && slot.lock_owner != Some(tx_id) {
                            let holder =
                                self.tx_label_by_id(slot.lock_owner.unwrap_or(TxId::GENESIS));
                            return self.abort_tx(
                                tx_idx,
                                AbortReason::ReadSetLockedByOther { key, holder },
                            );
                        }
                        let actual = slot.head.tid.without_lock();
                        return self.abort_tx(
                            tx_idx,
                            AbortReason::ReadSetVersionChanged {
                                key,
                                expected: obs_tid.without_lock(),
                                actual,
                            },
                        );
                    }
                }
            } else {
                let Some(slot) = self.records.get(&key) else {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::ReadSetVersionChanged {
                            key,
                            expected: obs_tid.without_lock(),
                            actual: TidWord::ABSENT_UNSEEN,
                        },
                    );
                };
                if !slot.head.tid.is_latest() {
                    return self.abort_tx(tx_idx, AbortReason::NotLatest { key });
                }
                if slot.head.tid.is_locked() && slot.lock_owner != Some(tx_id) {
                    let holder = self.tx_label_by_id(slot.lock_owner.unwrap_or(TxId::GENESIS));
                    return self
                        .abort_tx(tx_idx, AbortReason::ReadSetLockedByOther { key, holder });
                }
                let self_locked = slot.head.tid.is_locked() && slot.lock_owner == Some(tx_id);
                let skip_tid_check =
                    self_locked && self.mode == ProtocolMode::DefectSkipSelfLockedTidCheck;
                if !skip_tid_check && slot.head.tid.without_lock() != obs_tid.without_lock() {
                    let actual = slot.head.tid.without_lock();
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::ReadSetVersionChanged {
                            key,
                            expected: obs_tid.without_lock(),
                            actual,
                        },
                    );
                }
            }
        }

        if self.mode != ProtocolMode::DefectSkipRangeNodeValidation {
            let node_entries: Vec<(RangeLeafId, u64)> = self.txs[tx_idx]
                .node_set
                .iter()
                .map(|(&id, &ver)| (id, ver))
                .collect();
            for (node_id, expected) in node_entries {
                let actual = self.range_index.leaf_version(node_id).unwrap_or(0);
                if actual != expected {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::RangeNodeVersionChanged {
                            node_id,
                            expected,
                            actual,
                        },
                    );
                }
            }
        }

        self.txs[tx_idx].validated_epoch = Some(self.global_epoch);
        self.txs[tx_idx].state = if allowed_active {
            TxState::DefectValidatedUnlocked
        } else {
            TxState::Phase2Validated
        };
        StepOutcome::Ok
    }

    pub fn phase2_validate(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        self.do_phase2_validate(tx_idx)
    }

    /// Phase 3 atomic publish.
    ///
    /// Enforces epoch continuity (`global_epoch == validated_epoch`) before computing `commit_tid`
    /// or mutating any record:
    /// - Omitting this guard and publishing at `global_epoch` (`D6`) breaks `rw`-antidependency
    ///   epoch monotonicity and yields the 3-cycle `T1 --rw(X)--> T2 --wr(X)--> T_snap --rw(Y)--> T1`.
    /// - Design rationale against late-publish into `validated_epoch`: because
    ///   `BeginSnapshot(global_epoch - 1)` may start immediately after `AdvanceEpoch` with no grace
    ///   period, allowing a transaction `T1` validated in `validated_epoch` to publish `Y` into that
    ///   already-sealed epoch after a concurrent `T_snap` at `validated_epoch` has already read the
    ///   pre-`T1` value of `Y` would admit the non-serializable cycle
    ///   `T1 --snap--> T_snap --rw(Y)--> T1`.
    fn do_phase3_publish(&mut self, tx_idx: usize) -> StepOutcome {
        if self.txs[tx_idx].snapshot_epoch.is_some() {
            return StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot);
        }
        if self.txs[tx_idx].state != TxState::Phase2Validated {
            return StepOutcome::Rejected(RejectReason::InvalidPhaseOrder);
        }

        // Step 1: Phase 3 epoch-continuity guard
        if self.mode != ProtocolMode::DefectPublishReadsCurrentEpoch {
            let validated_epoch = self.txs[tx_idx].validated_epoch.unwrap_or(0);
            if self.global_epoch != validated_epoch {
                return self.abort_tx(
                    tx_idx,
                    AbortReason::EpochAdvancedDuringCommit {
                        validated_epoch,
                        current_epoch: self.global_epoch,
                    },
                );
            }
        }

        // Step 2: Read-only OCC transaction
        if self.txs[tx_idx].write_set.is_empty() {
            let complete_seq = self.next_rt_seq();
            self.txs[tx_idx].state = TxState::Committed;
            self.active_tx_count -= 1;
            self.unregister_tx_from_epoch_tracker(tx_idx);
            let tx = &self.txs[tx_idx];
            let reads_map: BTreeMap<Rc<str>, Option<Rc<str>>> = tx
                .read_set
                .iter()
                .map(|(k, e)| (Rc::clone(k), e.value.clone()))
                .collect();
            self.committed_records.push(CommittedTxRecord {
                id: tx.id,
                label: Rc::clone(&tx.label),
                worker_id: tx.worker_id,
                snapshot_epoch: None,
                commit_tid: None,
                delete_only: false,
                reads: tx.external_reads.clone(),
                range_reads: tx.range_reads.clone(),
                writes: Vec::new(),
                real_time: Some(RealTimeInterval {
                    invoke_seq: tx.invoke_seq,
                    complete_seq,
                }),
            });
            self.committed_summaries
                .push(CommittedTxSummary::ReadOnlyOcc {
                    tx: Rc::clone(&tx.label),
                    reads: reads_map,
                });
            return StepOutcome::Committed { commit_tid: None };
        }

        // Step 3: Derive checked commit_tid
        let read_max = if self.mode == ProtocolMode::DefectIgnoreReadSetInCommitTid {
            None
        } else {
            self.txs[tx_idx]
                .read_set
                .values()
                .map(|e| e.tid.version())
                .max()
        };
        let write_max = self.txs[tx_idx].locked_write_tids.iter().copied().max();
        let worker_id = self.txs[tx_idx].worker_id.unwrap_or(0);
        let worker_last = self
            .worker_last_tid
            .get(worker_id as usize)
            .copied()
            .flatten();

        let commit_ver = match TidVersion::checked_next_in_epoch(
            read_max,
            write_max,
            worker_last,
            self.global_epoch,
        ) {
            Ok(v) => v,
            Err(StoreError::TidSeqOverflow { epoch }) => {
                return self.abort_tx(tx_idx, AbortReason::TidSeqOverflow { epoch });
            }
            Err(StoreError::EpochRegression { observed, current }) => {
                return self.abort_tx(tx_idx, AbortReason::EpochRegression { observed, current });
            }
            Err(_) => {
                return self.abort_tx(
                    tx_idx,
                    AbortReason::TidSeqOverflow {
                        epoch: self.global_epoch,
                    },
                );
            }
        };

        // Step 4: Atomic cross-epoch history capacity pre-check
        #[cfg(feature = "mutants")]
        let skip_precheck = self.mutant_flags.non_atomic_phase3_history_check;
        #[cfg(not(feature = "mutants"))]
        let skip_precheck = false;

        let write_ops: Vec<(Rc<str>, Option<Rc<str>>)> = self.txs[tx_idx]
            .write_set
            .iter()
            .map(|(k, v)| (Rc::clone(k), v.clone()))
            .collect();

        if !skip_precheck {
            let mut needed_archives = 0usize;
            for (k, _) in &write_ops {
                if let Some(slot) = self.records.get(k) {
                    if !slot.is_placeholder && slot.head.tid.epoch() < commit_ver.epoch() {
                        if slot.history.len() >= self.limits.max_history_per_key {
                            return self.abort_tx(
                                tx_idx,
                                AbortReason::HistoryCapExceeded {
                                    key: Rc::clone(k),
                                    limit: self.limits.max_history_per_key,
                                },
                            );
                        }
                        needed_archives += 1;
                    }
                }
            }
            if self.total_history_entries + needed_archives > self.limits.max_total_history_entries
            {
                return self.abort_tx(
                    tx_idx,
                    AbortReason::TotalHistoryCapExceeded {
                        limit: self.limits.max_total_history_entries,
                    },
                );
            }
        }

        let delete_only = write_ops.iter().all(|(_, v)| v.is_none());
        let summary_word =
            TidWord::try_new(commit_ver, delete_only, true, false).expect("valid summary TID");

        // Step 4.5: Fail-closed WAL append BEFORE publishing any in-memory mutation when
        // atomic pre-check is active, so WAL errors abort cleanly and never diverge live
        // state from durable recovery.
        if !skip_precheck {
            if let Some(wal) = self.wal.as_mut() {
                let wal_rec = WalRecord {
                    commit_tid: summary_word,
                    worker_id,
                    writes: write_ops
                        .iter()
                        .map(|(k, v)| WalWriteEntry {
                            key: k.to_string(),
                            value: v.as_ref().map(|s| s.to_string()),
                        })
                        .collect(),
                };
                if let Err(err) = wal.append_commit(wal_rec) {
                    return self.abort_tx(
                        tx_idx,
                        AbortReason::WalAppendFailed {
                            detail: err.to_string(),
                        },
                    );
                }
            }
        }

        // Step 5: Publish writes, archive cross-epoch heads, and unlock
        let tx_id = self.txs[tx_idx].id;
        for (k, val_opt) in &write_ops {
            self.ensure_genesis_absent_version(k);
            #[cfg(feature = "mutants")]
            if skip_precheck {
                if let Some(slot) = self.records.get(k) {
                    if !slot.is_placeholder && slot.head.tid.epoch() < commit_ver.epoch() {
                        if slot.history.len() >= self.limits.max_history_per_key {
                            return self.abort_tx(
                                tx_idx,
                                AbortReason::HistoryCapExceeded {
                                    key: Rc::clone(k),
                                    limit: self.limits.max_history_per_key,
                                },
                            );
                        }
                        if self.total_history_entries + 1 > self.limits.max_total_history_entries {
                            return self.abort_tx(
                                tx_idx,
                                AbortReason::TotalHistoryCapExceeded {
                                    limit: self.limits.max_total_history_entries,
                                },
                            );
                        }
                    }
                }
            }

            let new_word = TidWord::try_new(commit_ver, val_opt.is_none(), true, false)
                .expect("commit_ver seq <= SEQ_MAX");
            let versions = self.version_order.get_mut(k).unwrap();
            let new_vidx = versions.len();
            versions.push(CommittedVersion {
                writer_tx: tx_id,
                tid: new_word,
                value: val_opt.clone(),
            });

            let slot = self
                .records
                .get_mut(k)
                .expect("locked slot must exist in Phase 3");
            let was_placeholder = slot.is_placeholder;
            let was_absent = slot.head.tid.is_absent();
            if !was_placeholder && slot.head.tid.epoch() < commit_ver.epoch() {
                let archived = RecordVersion {
                    tid: slot.head.tid.without_lock().clear_latest(),
                    value: slot.head.value.clone(),
                    writer_tx: slot.head.writer_tx,
                    version_idx: slot.head.version_idx,
                };
                slot.history.push(archived);
                self.total_history_entries += 1;
            }
            slot.head = RecordVersion {
                tid: new_word,
                value: val_opt.clone(),
                writer_tx: tx_id,
                version_idx: new_vidx,
            };
            slot.is_placeholder = false;
            slot.lock_owner = None;
            if !was_placeholder && (was_absent != val_opt.is_none()) {
                self.range_index.bump_leaf_for_key(k);
            }
        }

        // Step 6: Update worker_last_tid, clear held_locks, mark Committed
        if let Some(slot) = self.worker_last_tid.get_mut(worker_id as usize) {
            *slot = Some(commit_ver);
        }
        self.txs[tx_idx].held_locks.clear();
        self.txs[tx_idx].lock_queue.clear();
        self.txs[tx_idx].lock_cursor = 0;
        self.txs[tx_idx].locked_write_tids.clear();
        self.txs[tx_idx].state = TxState::Committed;
        self.active_tx_count -= 1;
        self.unregister_tx_from_epoch_tracker(tx_idx);

        #[cfg(feature = "mutants")]
        if skip_precheck {
            if let Some(wal) = self.wal.as_mut() {
                let wal_rec = WalRecord {
                    commit_tid: summary_word,
                    worker_id,
                    writes: write_ops
                        .iter()
                        .map(|(k, v)| WalWriteEntry {
                            key: k.to_string(),
                            value: v.as_ref().map(|s| s.to_string()),
                        })
                        .collect(),
                };
                if let Err(err) = wal.append_commit(wal_rec) {
                    self.wal_append_error = Some(err);
                }
            }
        }
        let complete_seq = self.next_rt_seq();
        let tx = &self.txs[tx_idx];
        self.committed_records.push(CommittedTxRecord {
            id: tx.id,
            label: Rc::clone(&tx.label),
            worker_id: tx.worker_id,
            snapshot_epoch: None,
            commit_tid: Some(summary_word),
            delete_only,
            reads: tx.external_reads.clone(),
            range_reads: tx.range_reads.clone(),
            writes: write_ops
                .into_iter()
                .map(|(key, value)| WriteRecord { key, value })
                .collect(),
            real_time: Some(RealTimeInterval {
                invoke_seq: tx.invoke_seq,
                complete_seq,
            }),
        });
        self.committed_summaries.push(CommittedTxSummary::WriteOcc {
            tx: Rc::clone(&tx.label),
            commit_tid: summary_word,
            delete_only,
        });

        StepOutcome::Committed {
            commit_tid: Some(summary_word),
        }
    }

    pub fn phase3_publish(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        self.do_phase3_publish(tx_idx)
    }

    pub fn commit_next_phase(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        if self.txs[tx_idx].snapshot_epoch.is_some() {
            return StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot);
        }
        match self.txs[tx_idx].state {
            TxState::Active => {
                if self.mode == ProtocolMode::DefectValidateBeforeLock {
                    self.do_phase2_validate(tx_idx)
                } else {
                    self.lock_steps(tx_idx, false)
                }
            }
            TxState::Phase1Locking | TxState::DefectValidatedUnlocked => {
                self.lock_steps(tx_idx, false)
            }
            TxState::Phase1Locked => self.do_phase2_validate(tx_idx),
            TxState::Phase2Validated => self.do_phase3_publish(tx_idx),
            TxState::Committed | TxState::Aborted => unreachable!(),
        }
    }

    pub fn commit(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        if let Some(snap_ep) = self.txs[tx_idx].snapshot_epoch {
            let complete_seq = self.next_rt_seq();
            self.txs[tx_idx].state = TxState::Committed;
            self.active_tx_count -= 1;
            self.unregister_tx_from_epoch_tracker(tx_idx);
            let tx = &self.txs[tx_idx];
            let reads_map: BTreeMap<Rc<str>, Option<Rc<str>>> = tx
                .read_set
                .iter()
                .map(|(k, e)| (Rc::clone(k), e.value.clone()))
                .collect();
            self.committed_records.push(CommittedTxRecord {
                id: tx.id,
                label: Rc::clone(&tx.label),
                worker_id: None,
                snapshot_epoch: Some(snap_ep),
                commit_tid: None,
                delete_only: false,
                reads: tx.external_reads.clone(),
                range_reads: tx.range_reads.clone(),
                writes: Vec::new(),
                real_time: Some(RealTimeInterval {
                    invoke_seq: tx.invoke_seq,
                    complete_seq,
                }),
            });
            self.committed_summaries.push(CommittedTxSummary::Snapshot {
                tx: Rc::clone(&tx.label),
                snapshot_epoch: snap_ep,
                reads: reads_map,
            });
            return StepOutcome::Committed { commit_tid: None };
        }

        loop {
            let outcome = match self.txs[tx_idx].state {
                TxState::Active => {
                    if self.mode == ProtocolMode::DefectValidateBeforeLock {
                        self.do_phase2_validate(tx_idx)
                    } else {
                        self.lock_steps(tx_idx, false)
                    }
                }
                TxState::Phase1Locking | TxState::DefectValidatedUnlocked => {
                    self.lock_steps(tx_idx, false)
                }
                TxState::Phase1Locked => self.do_phase2_validate(tx_idx),
                TxState::Phase2Validated => return self.do_phase3_publish(tx_idx),
                TxState::Committed | TxState::Aborted => unreachable!(),
            };
            match outcome {
                StepOutcome::Ok => continue,
                other => return other,
            }
        }
    }

    pub fn abort(&mut self, tx_label: &str, if_active: bool) -> StepOutcome {
        let tx_idx = match self.lookup_for_phase(tx_label, if_active) {
            Ok(i) => i,
            Err(o) => return o,
        };
        self.abort_tx(tx_idx, AbortReason::ClientAbort)
    }

    pub fn advance_epoch(&mut self) -> StepOutcome {
        if self.epoch_advances >= self.limits.max_epoch_advances {
            return StepOutcome::Rejected(RejectReason::MaxEpochAdvances {
                limit: self.limits.max_epoch_advances,
            });
        }
        let Some(next) = self.global_epoch.checked_add(1) else {
            return StepOutcome::Rejected(RejectReason::EpochOverflow {
                global_epoch: self.global_epoch,
            });
        };
        self.global_epoch = next;
        self.epoch_advances += 1;
        StepOutcome::Ok
    }

    pub fn finish_trace(&mut self) -> ExecutionHistory {
        for tx_idx in 0..self.txs.len() {
            if !self.txs[tx_idx].state.is_terminal() {
                self.abort_tx(tx_idx, AbortReason::TraceEnded);
            }
        }
        debug_assert_eq!(self.held_lock_count(), 0);
        debug_assert_eq!(self.placeholder_count(), 0);
        debug_assert_eq!(self.epoch_tracker.active_occ_count(), 0);
        debug_assert_eq!(self.epoch_tracker.active_snapshot_count(), 0);

        ExecutionHistory {
            initial_state: self.initial_state.clone(),
            final_state: self.final_state(),
            committed_txs: self.committed_records.clone(),
            aborted_txs: self.aborted_records.clone(),
            version_order: self.version_order.clone(),
            wait_for_snapshots: self.wait_for_snapshots.clone(),
        }
    }
}

//! Contention-aware backoff schedules, clock-free deterministic trace telemetry,
//! and thread-safe wall-clock benchmark latency summaries.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::store::AbortReason;
use crate::trace::{AbortedTxSummary, CommittedTxSummary};

/// Seven-bucket abort classification ordered alphabetically by [`AbortCategory::as_str`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AbortCategory {
    ClientOrTraceEnd,
    EpochBoundary,
    RangePhantomConflict,
    ReadLockConflict,
    ReadValidationConflict,
    ResourceLimit,
    WriteLockConflict,
}

impl AbortCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientOrTraceEnd => "client_or_trace_end",
            Self::EpochBoundary => "epoch_boundary",
            Self::RangePhantomConflict => "range_phantom_conflict",
            Self::ReadLockConflict => "read_lock_conflict",
            Self::ReadValidationConflict => "read_validation_conflict",
            Self::ResourceLimit => "resource_limit",
            Self::WriteLockConflict => "write_lock_conflict",
        }
    }

    pub fn from_abort_reason(reason: &AbortReason) -> Self {
        match reason {
            AbortReason::LockedOnRead { .. } | AbortReason::ReadSetLockedByOther { .. } => {
                Self::ReadLockConflict
            }
            AbortReason::NotLatest { .. } | AbortReason::ReadSetVersionChanged { .. } => {
                Self::ReadValidationConflict
            }
            AbortReason::WriteLockConflict { .. } => Self::WriteLockConflict,
            AbortReason::RangeNodeVersionChanged { .. } => Self::RangePhantomConflict,
            AbortReason::EpochAdvancedDuringCommit { .. }
            | AbortReason::TidSeqOverflow { .. }
            | AbortReason::EpochRegression { .. } => Self::EpochBoundary,
            AbortReason::ReadSetCapExceeded { .. }
            | AbortReason::WriteSetCapExceeded { .. }
            | AbortReason::MaxKeysExceeded { .. }
            | AbortReason::HistoryCapExceeded { .. }
            | AbortReason::TotalHistoryCapExceeded { .. }
            | AbortReason::RangeScanCapExceeded { .. }
            | AbortReason::ScanResultCapExceeded { .. }
            | AbortReason::WalAppendFailed { .. } => Self::ResourceLimit,
            AbortReason::ClientAbort | AbortReason::TraceEnded => Self::ClientOrTraceEnd,
        }
    }

    pub fn contended_key(reason: &AbortReason) -> Option<&str> {
        match reason {
            AbortReason::LockedOnRead { key, .. }
            | AbortReason::NotLatest { key }
            | AbortReason::ReadSetVersionChanged { key, .. }
            | AbortReason::ReadSetLockedByOther { key, .. }
            | AbortReason::WriteLockConflict { key, .. }
            | AbortReason::HistoryCapExceeded { key, .. } => Some(key.as_ref()),
            _ => None,
        }
    }
}

/// 100% clock-free deterministic telemetry embedded in [`crate::TraceReport`] and `run-trace` JSON.
///
/// Contains zero wall-clock timestamps or microsecond durations so repeated `run-trace` runs
/// stay byte-for-byte identical.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceTelemetry {
    pub committed_write_occ: u64,
    pub committed_read_only_occ: u64,
    pub committed_snapshots: u64,
    pub aborted_total: u64,
    pub aborts_by_category: BTreeMap<AbortCategory, u64>,
    /// Top 8 contended keys sorted deterministically by `(-count, key_utf8_asc)`.
    pub top_contended_keys: Vec<(String, u64)>,
}

impl TraceTelemetry {
    pub fn from_summaries(committed: &[CommittedTxSummary], aborted: &[AbortedTxSummary]) -> Self {
        let mut committed_write_occ = 0u64;
        let mut committed_read_only_occ = 0u64;
        let mut committed_snapshots = 0u64;
        for c in committed {
            match c {
                CommittedTxSummary::WriteOcc { .. } => committed_write_occ += 1,
                CommittedTxSummary::ReadOnlyOcc { .. } => committed_read_only_occ += 1,
                CommittedTxSummary::Snapshot { .. } => committed_snapshots += 1,
            }
        }

        let mut aborts_by_category: BTreeMap<AbortCategory, u64> = BTreeMap::new();
        let mut key_counts: BTreeMap<String, u64> = BTreeMap::new();
        for a in aborted {
            let cat = AbortCategory::from_abort_reason(&a.reason);
            *aborts_by_category.entry(cat).or_insert(0) += 1;
            if let Some(k) = AbortCategory::contended_key(&a.reason) {
                *key_counts.entry(k.to_string()).or_insert(0) += 1;
            }
        }

        let mut top_contended_keys: Vec<(String, u64)> = key_counts.into_iter().collect();
        top_contended_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_contended_keys.truncate(8);

        Self {
            committed_write_occ,
            committed_read_only_occ,
            committed_snapshots,
            aborted_total: aborted.len() as u64,
            aborts_by_category,
            top_contended_keys,
        }
    }
}

/// Integer-microsecond latency quantile summary for live multi-threaded benchmarks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BenchLatencySummary {
    pub count: u64,
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

impl BenchLatencySummary {
    pub fn from_samples(samples: &mut [u64]) -> Self {
        if samples.is_empty() {
            return Self::default();
        }
        samples.sort_unstable();
        let n = samples.len();
        let quantile = |num: usize, den: usize| -> u64 {
            let idx = ((n - 1).saturating_mul(num)) / den;
            samples[idx.min(n - 1)]
        };
        Self {
            count: n as u64,
            min_us: samples[0],
            p50_us: quantile(50, 100),
            p95_us: quantile(95, 100),
            p99_us: quantile(99, 100),
            max_us: samples[n - 1],
        }
    }
}

/// Point-in-time snapshot of [`AtomicTelemetry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AtomicTelemetrySnapshot {
    pub committed_write_occ: u64,
    pub committed_read_only_occ: u64,
    pub committed_snapshots: u64,
    pub aborted_total: u64,
    pub retries_total: u64,
    pub history_cap_exceeded_aborts: u64,
    pub aborts_by_category: BTreeMap<AbortCategory, u64>,
}

/// Thread-safe lock-free runtime telemetry counters for multi-threaded execution and benchmarks.
#[derive(Debug, Default)]
pub struct AtomicTelemetry {
    committed_write_occ: AtomicU64,
    committed_read_only_occ: AtomicU64,
    committed_snapshots: AtomicU64,
    aborted_total: AtomicU64,
    retries_total: AtomicU64,
    history_cap_exceeded_aborts: AtomicU64,
    aborts_client_or_trace_end: AtomicU64,
    aborts_epoch_boundary: AtomicU64,
    aborts_range_phantom: AtomicU64,
    aborts_read_lock: AtomicU64,
    aborts_read_validation: AtomicU64,
    aborts_resource_limit: AtomicU64,
    aborts_write_lock: AtomicU64,
}

impl AtomicTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_commit_write(&self) {
        self.committed_write_occ.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_commit_read_only(&self) {
        self.committed_read_only_occ.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_commit_snapshot(&self) {
        self.committed_snapshots.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_retry(&self) {
        self.retries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_abort(&self, category: AbortCategory, is_history_cap: bool) {
        self.aborted_total.fetch_add(1, Ordering::Relaxed);
        if is_history_cap {
            self.history_cap_exceeded_aborts
                .fetch_add(1, Ordering::Relaxed);
        }
        let bucket = match category {
            AbortCategory::ClientOrTraceEnd => &self.aborts_client_or_trace_end,
            AbortCategory::EpochBoundary => &self.aborts_epoch_boundary,
            AbortCategory::RangePhantomConflict => &self.aborts_range_phantom,
            AbortCategory::ReadLockConflict => &self.aborts_read_lock,
            AbortCategory::ReadValidationConflict => &self.aborts_read_validation,
            AbortCategory::ResourceLimit => &self.aborts_resource_limit,
            AbortCategory::WriteLockConflict => &self.aborts_write_lock,
        };
        bucket.fetch_add(1, Ordering::Relaxed);
    }

    /// Current abort rate in permille (`0..=1000`).
    pub fn abort_rate_permille(&self) -> u32 {
        let committed = self
            .committed_write_occ
            .load(Ordering::Relaxed)
            .saturating_add(self.committed_read_only_occ.load(Ordering::Relaxed))
            .saturating_add(self.committed_snapshots.load(Ordering::Relaxed));
        let aborted = self.aborted_total.load(Ordering::Relaxed);
        let total = committed.saturating_add(aborted);
        aborted
            .saturating_mul(1_000)
            .checked_div(total)
            .unwrap_or(0)
            .min(1_000) as u32
    }

    pub fn snapshot(&self) -> AtomicTelemetrySnapshot {
        let mut aborts_by_category = BTreeMap::new();
        for (cat, counter) in [
            (
                AbortCategory::ClientOrTraceEnd,
                &self.aborts_client_or_trace_end,
            ),
            (AbortCategory::EpochBoundary, &self.aborts_epoch_boundary),
            (
                AbortCategory::RangePhantomConflict,
                &self.aborts_range_phantom,
            ),
            (AbortCategory::ReadLockConflict, &self.aborts_read_lock),
            (
                AbortCategory::ReadValidationConflict,
                &self.aborts_read_validation,
            ),
            (AbortCategory::ResourceLimit, &self.aborts_resource_limit),
            (AbortCategory::WriteLockConflict, &self.aborts_write_lock),
        ] {
            let v = counter.load(Ordering::Relaxed);
            if v > 0 {
                aborts_by_category.insert(cat, v);
            }
        }
        AtomicTelemetrySnapshot {
            committed_write_occ: self.committed_write_occ.load(Ordering::Relaxed),
            committed_read_only_occ: self.committed_read_only_occ.load(Ordering::Relaxed),
            committed_snapshots: self.committed_snapshots.load(Ordering::Relaxed),
            aborted_total: self.aborted_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            history_cap_exceeded_aborts: self.history_cap_exceeded_aborts.load(Ordering::Relaxed),
            aborts_by_category,
        }
    }
}

/// Deterministic, panic-free retry backoff policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackoffPolicy {
    None,
    Fixed {
        base_us: u64,
        max_retries: u32,
    },
    ExponentialJitter {
        base_us: u64,
        max_us: u64,
        max_retries: u32,
    },
    ContentionAdaptive {
        base_us: u64,
        max_us: u64,
        max_retries: u32,
        high_abort_permille: u32,
    },
}

fn deterministic_jitter(attempt: u32, worker_id: u32, abort_permille: u32) -> u64 {
    let mut s = ((worker_id as u64) << 32)
        ^ ((attempt as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ ((abort_permille as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    // SplitMix64 mixing guarantees non-zero state before xorshift64 even when all inputs are 0.
    s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    s = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    s = (s ^ (s >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    s ^= s >> 31;
    if s == 0 {
        s = 0x9E37_79B9_7F4A_7C15;
    }
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    s
}

impl BackoffPolicy {
    /// Computes the next retry delay in microseconds, or `None` when retries are exhausted.
    pub fn next_delay_us(
        self,
        attempt: u32,
        worker_id: u32,
        abort_permille: u32,
        category: AbortCategory,
    ) -> Option<u64> {
        match self {
            Self::None => None,
            Self::Fixed {
                base_us,
                max_retries,
            } => {
                if attempt >= max_retries {
                    None
                } else {
                    Some(base_us)
                }
            }
            Self::ExponentialJitter {
                base_us,
                max_us,
                max_retries,
            } => {
                if attempt >= max_retries {
                    return None;
                }
                let cap = max_us.max(base_us);
                let factor = 1u64 << attempt.min(30);
                let window = base_us.saturating_mul(factor).min(cap);
                if window == 0 {
                    Some(0)
                } else {
                    let j = deterministic_jitter(attempt, worker_id, abort_permille);
                    Some(j % window.saturating_add(1))
                }
            }
            Self::ContentionAdaptive {
                base_us,
                max_us,
                max_retries,
                high_abort_permille,
            } => {
                if attempt >= max_retries {
                    return None;
                }
                if category == AbortCategory::EpochBoundary {
                    return Some(0);
                }
                let cap = max_us.max(base_us);
                let factor = 1u64 << attempt.min(30);
                let contention_abort = matches!(
                    category,
                    AbortCategory::ReadLockConflict
                        | AbortCategory::ReadValidationConflict
                        | AbortCategory::WriteLockConflict
                        | AbortCategory::RangePhantomConflict
                );
                let scale = if contention_abort && high_abort_permille > 0 {
                    if abort_permille >= high_abort_permille.saturating_mul(2) {
                        4u64
                    } else if abort_permille >= high_abort_permille {
                        2u64
                    } else {
                        1u64
                    }
                } else {
                    1u64
                };
                let window = base_us
                    .saturating_mul(factor)
                    .saturating_mul(scale)
                    .min(cap);
                if window == 0 {
                    Some(0)
                } else {
                    let low = window / 2;
                    let span = window.saturating_sub(low).saturating_add(1);
                    let j = deterministic_jitter(attempt, worker_id, abort_permille);
                    Some(low.saturating_add(j % span))
                }
            }
        }
    }
}

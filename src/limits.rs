use std::fmt;

pub const HARD_MAX_KEYS: usize = 1_024;
pub const HARD_MAX_KEY_BYTES: usize = 128;
pub const HARD_MAX_VALUE_BYTES: usize = 512;
pub const HARD_MAX_ACTIVE_TXS: usize = 32;
pub const HARD_MAX_TOTAL_TXS: usize = 1_024;
pub const HARD_MAX_WORKERS: usize = 16;
pub const HARD_MAX_READ_SET: usize = 128;
pub const HARD_MAX_WRITE_SET: usize = 128;
pub const HARD_MAX_SCAN_RESULTS: usize = 128;
pub const HARD_MAX_RANGE_SCANS_PER_TX: usize = 128;
pub const HARD_MAX_TRACE_STEPS: usize = 8_192;
pub const HARD_MAX_EPOCH_ADVANCES: usize = 64;
pub const HARD_MAX_HISTORY_PER_KEY: usize = 64;
pub const HARD_MAX_TOTAL_HISTORY_ENTRIES: usize = 16_384;
pub const HARD_MAX_ORACLE_PERM_TXS: usize = 10;
pub const HARD_MAX_INPUT_BYTES: usize = 262_144;
pub const HARD_MAX_JSON_DEPTH: usize = 16;
pub const HARD_MAX_JSON_VALUES: usize = 65_536;
pub const HARD_MAX_WAL_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const HARD_MAX_WAL_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const HARD_MAX_WAL_RECORDS_PER_BATCH: usize = 4_096;
pub const HARD_MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;

/// Exact epoch-barrier bounds for Oracle A's O(n + epochs) Pre/Post epoch barrier chains:
/// distinct epochs <= committed transactions <= HARD_MAX_TOTAL_TXS (1_024),
/// yielding <= 2_048 virtual nodes (`EpochIn` + `EpochOut`) and <= 4_094 barrier edges
/// (`2 * n + 2 * (epochs - 1) <= 4 * n - 2`).
pub const HARD_MAX_BARRIER_EPOCHS: usize = HARD_MAX_TOTAL_TXS;
pub const HARD_MAX_BARRIER_VIRTUAL_NODES: usize = 2 * HARD_MAX_BARRIER_EPOCHS;
pub const HARD_MAX_BARRIER_EDGES: usize = 4 * HARD_MAX_TOTAL_TXS - 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitError {
    ZeroNotAllowed {
        field: &'static str,
    },
    ExceedsHardCeiling {
        field: &'static str,
        value: usize,
        hard_max: usize,
    },
    InvalidKey {
        reason: String,
    },
    ValueTooLarge {
        len: usize,
        max: usize,
    },
    InvalidWorkerId {
        worker_id: u32,
        max_workers: usize,
    },
    MaxTraceSteps {
        steps: usize,
        max: usize,
    },
    TooManyInitialRecords {
        count: usize,
        max: usize,
    },
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroNotAllowed { field } => write!(f, "limit {field} must be >= 1"),
            Self::ExceedsHardCeiling {
                field,
                value,
                hard_max,
            } => write!(f, "limit {field}={value} exceeds hard ceiling {hard_max}"),
            Self::InvalidKey { reason } => write!(f, "invalid key: {reason}"),
            Self::ValueTooLarge { len, max } => {
                write!(f, "value length {len} exceeds max_value_bytes {max}")
            }
            Self::InvalidWorkerId {
                worker_id,
                max_workers,
            } => write!(f, "worker_id {worker_id} >= max_workers {max_workers}"),
            Self::MaxTraceSteps { steps, max } => {
                write!(f, "trace steps {steps} exceeds max_trace_steps {max}")
            }
            Self::TooManyInitialRecords { count, max } => {
                write!(f, "initial_records count {count} exceeds max_keys {max}")
            }
        }
    }
}

impl std::error::Error for LimitError {}

fn check_bound(field: &'static str, value: usize, hard_max: usize) -> Result<(), LimitError> {
    if value == 0 {
        Err(LimitError::ZeroNotAllowed { field })
    } else if value > hard_max {
        Err(LimitError::ExceedsHardCeiling {
            field,
            value,
            hard_max,
        })
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreLimits {
    pub max_keys: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub max_active_txs: usize,
    pub max_total_txs: usize,
    pub max_workers: usize,
    pub max_read_set: usize,
    pub max_write_set: usize,
    pub max_scan_results: usize,
    pub max_range_scans_per_tx: usize,
    pub max_epoch_advances: usize,
    pub max_history_per_key: usize,
    pub max_total_history_entries: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_keys: 1_024,
            max_key_bytes: 64,
            max_value_bytes: 256,
            max_active_txs: 16,
            max_total_txs: 256,
            max_workers: 16,
            max_read_set: 64,
            max_write_set: 64,
            max_scan_results: 64,
            max_range_scans_per_tx: 32,
            max_epoch_advances: 64,
            max_history_per_key: 64,
            max_total_history_entries: 8_192,
        }
    }
}

impl StoreLimits {
    pub const fn hard_max() -> Self {
        Self {
            max_keys: HARD_MAX_KEYS,
            max_key_bytes: HARD_MAX_KEY_BYTES,
            max_value_bytes: HARD_MAX_VALUE_BYTES,
            max_active_txs: HARD_MAX_ACTIVE_TXS,
            max_total_txs: HARD_MAX_TOTAL_TXS,
            max_workers: HARD_MAX_WORKERS,
            max_read_set: HARD_MAX_READ_SET,
            max_write_set: HARD_MAX_WRITE_SET,
            max_scan_results: HARD_MAX_SCAN_RESULTS,
            max_range_scans_per_tx: HARD_MAX_RANGE_SCANS_PER_TX,
            max_epoch_advances: HARD_MAX_EPOCH_ADVANCES,
            max_history_per_key: HARD_MAX_HISTORY_PER_KEY,
            max_total_history_entries: HARD_MAX_TOTAL_HISTORY_ENTRIES,
        }
    }

    pub fn validated(self) -> Result<Self, LimitError> {
        check_bound("max_keys", self.max_keys, HARD_MAX_KEYS)?;
        check_bound("max_key_bytes", self.max_key_bytes, HARD_MAX_KEY_BYTES)?;
        check_bound(
            "max_value_bytes",
            self.max_value_bytes,
            HARD_MAX_VALUE_BYTES,
        )?;
        check_bound("max_active_txs", self.max_active_txs, HARD_MAX_ACTIVE_TXS)?;
        check_bound("max_total_txs", self.max_total_txs, HARD_MAX_TOTAL_TXS)?;
        check_bound("max_workers", self.max_workers, HARD_MAX_WORKERS)?;
        check_bound("max_read_set", self.max_read_set, HARD_MAX_READ_SET)?;
        check_bound("max_write_set", self.max_write_set, HARD_MAX_WRITE_SET)?;
        check_bound(
            "max_scan_results",
            self.max_scan_results,
            HARD_MAX_SCAN_RESULTS,
        )?;
        check_bound(
            "max_range_scans_per_tx",
            self.max_range_scans_per_tx,
            HARD_MAX_RANGE_SCANS_PER_TX,
        )?;
        check_bound(
            "max_epoch_advances",
            self.max_epoch_advances,
            HARD_MAX_EPOCH_ADVANCES,
        )?;
        check_bound(
            "max_history_per_key",
            self.max_history_per_key,
            HARD_MAX_HISTORY_PER_KEY,
        )?;
        check_bound(
            "max_total_history_entries",
            self.max_total_history_entries,
            HARD_MAX_TOTAL_HISTORY_ENTRIES,
        )?;
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceLimits {
    pub store: StoreLimits,
    pub max_trace_steps: usize,
    pub max_oracle_perm_txs: usize,
    pub max_input_bytes: usize,
    pub max_json_depth: usize,
    pub max_json_values: usize,
}

impl Default for TraceLimits {
    fn default() -> Self {
        Self {
            store: StoreLimits::default(),
            max_trace_steps: 2_048,
            max_oracle_perm_txs: 10,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_json_depth: HARD_MAX_JSON_DEPTH,
            max_json_values: HARD_MAX_JSON_VALUES,
        }
    }
}

impl TraceLimits {
    pub const fn hard_max() -> Self {
        Self {
            store: StoreLimits::hard_max(),
            max_trace_steps: HARD_MAX_TRACE_STEPS,
            max_oracle_perm_txs: HARD_MAX_ORACLE_PERM_TXS,
            max_input_bytes: HARD_MAX_INPUT_BYTES,
            max_json_depth: HARD_MAX_JSON_DEPTH,
            max_json_values: HARD_MAX_JSON_VALUES,
        }
    }

    pub fn validated(self) -> Result<Self, LimitError> {
        self.store.validated()?;
        check_bound(
            "max_trace_steps",
            self.max_trace_steps,
            HARD_MAX_TRACE_STEPS,
        )?;
        check_bound(
            "max_oracle_perm_txs",
            self.max_oracle_perm_txs,
            HARD_MAX_ORACLE_PERM_TXS,
        )?;
        check_bound(
            "max_input_bytes",
            self.max_input_bytes,
            HARD_MAX_INPUT_BYTES,
        )?;
        check_bound("max_json_depth", self.max_json_depth, HARD_MAX_JSON_DEPTH)?;
        check_bound(
            "max_json_values",
            self.max_json_values,
            HARD_MAX_JSON_VALUES,
        )?;
        Ok(self)
    }
}

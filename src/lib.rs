#![forbid(unsafe_code)]

pub mod bench;
pub mod codec;
pub mod concurrent;
pub mod epoch;
pub mod limits;
#[cfg(feature = "mutants")]
pub mod mutants;
pub mod oracle;
pub mod range;
pub mod store;
pub mod telemetry;
pub mod tid;
pub mod trace;
pub mod wal;

pub use bench::{
    emit_svg_plates, render_architecture_svg, render_throughput_svg, run_benchmarks,
    write_bench_report_json, BenchAbortBreakdown, BenchBackoffKind, BenchCellResult, BenchConfig,
    BenchReport, BenchWorkload, BENCH_MAX_EPOCH_ADVANCES_PER_CELL,
};
pub use codec::{
    decode_trace_spec, parse_json_bytes, read_bounded_file, report_to_json_value,
    run_trace_json_to_writer, verify_fixtures_json_to_writer, write_canonical_json,
    write_canonical_report, write_self_check_report, CodecError, JsonValue,
};
pub use concurrent::{
    ConcurrentAbortReason, ConcurrentError, ConcurrentSeedRecord, ConcurrentSnapshotTx,
    ConcurrentStore, ConcurrentTx, PhaseBarrierHooks,
};
pub use epoch::{EpochTracker, GcStats};
pub use limits::{
    LimitError, StoreLimits, TraceLimits, HARD_MAX_ACTIVE_TXS, HARD_MAX_BARRIER_EDGES,
    HARD_MAX_BARRIER_EPOCHS, HARD_MAX_BARRIER_VIRTUAL_NODES, HARD_MAX_CHECKPOINT_BYTES,
    HARD_MAX_EPOCH_ADVANCES, HARD_MAX_HISTORY_PER_KEY, HARD_MAX_INPUT_BYTES, HARD_MAX_JSON_DEPTH,
    HARD_MAX_JSON_VALUES, HARD_MAX_KEYS, HARD_MAX_KEY_BYTES, HARD_MAX_ORACLE_PERM_TXS,
    HARD_MAX_RANGE_SCANS_PER_TX, HARD_MAX_READ_SET, HARD_MAX_SCAN_RESULTS,
    HARD_MAX_TOTAL_HISTORY_ENTRIES, HARD_MAX_TOTAL_TXS, HARD_MAX_TRACE_STEPS, HARD_MAX_VALUE_BYTES,
    HARD_MAX_WAL_FILE_BYTES, HARD_MAX_WAL_FRAME_BYTES, HARD_MAX_WAL_RECORDS_PER_BATCH,
    HARD_MAX_WORKERS, HARD_MAX_WRITE_SET,
};
pub use oracle::{
    analyze_conflict_graph, verify_dsg_materialized_reference, verify_history,
    verify_strict_serializability, verify_strict_serializability_materialized_reference,
    AbortedTxRecord, BarrierStats, CommittedTxRecord, CommittedVersion, ConflictGraphStats,
    DsgVerdict, ExecutionHistory, OccStrictSerialVerdict, OracleReport, RangeReadObservation,
    ReadObservation, RealTimeInterval, SerialEquivVerdict, StrictSerialReport, TidOrderVerdict,
    TidViolation, TxId, WaitForSnapshot, WriteRecord,
};
pub use range::{InsertOutcome, RangeIndex, RangeLeafId, MAX_LEAF_KEYS};
pub use store::{
    AbortReason, ProtocolMode, RejectReason, SeedRecord, StepOutcome, Store, StoreError, TxState,
};
pub use telemetry::{
    AbortCategory, AtomicTelemetry, AtomicTelemetrySnapshot, BackoffPolicy, BenchLatencySummary,
    TraceTelemetry,
};
pub use tid::{
    TidError, TidVersion, TidWord, ABSENT_BIT, EPOCH_MASK, EPOCH_SHIFT, LATEST_BIT, LOCK_BIT,
    SEQ_MASK, SEQ_MAX, SEQ_SHIFT, STATUS_MASK, VERSION_MASK,
};
pub use trace::{
    run_self_check, run_trace, AbortedTxSummary, CommittedTxSummary, RejectedCommand,
    SelfCheckCase, SelfCheckReport, TraceCommand, TraceReport, TraceSpec,
};
pub use wal::{
    crc32_ieee, crc32_salted, decode_checkpoint, encode_checkpoint, write_checkpoint_atomic,
    write_recovered_state_json, CheckpointEntry, CheckpointSnapshot, CheckpointStats,
    RecoveredState, WalError, WalFlushStats, WalReader, WalRecord, WalWriteEntry, WalWriter,
    CHECKPOINT_MAGIC, CHECKPOINT_VERSION, FRAME_KIND_DURABLE_MARKER, FRAME_KIND_EPOCH_BATCH,
    FRAME_KIND_WAL_HEADER, WAL_FRAME_CRC_BYTES, WAL_FRAME_HEADER_BYTES, WAL_HEADER_FRAME_BYTES,
    WAL_MAGIC, WAL_MARKER_FRAME_BYTES, WAL_VERSION,
};

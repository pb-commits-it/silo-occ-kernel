use std::collections::BTreeMap;
use std::rc::Rc;

use crate::limits::{LimitError, TraceLimits};
use crate::oracle::{
    verify_history, verify_strict_serializability, CommittedTxRecord, CommittedVersion, DsgVerdict,
    ExecutionHistory, OccStrictSerialVerdict, OracleReport, ReadObservation, RealTimeInterval,
    SerialEquivVerdict, TidOrderVerdict, TxId, WriteRecord,
};
use crate::store::{
    AbortReason, ProtocolMode, RejectReason, SeedRecord, StepOutcome, Store, StoreError,
};
use crate::telemetry::TraceTelemetry;
use crate::tid::{TidVersion, TidWord, SEQ_MAX};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceCommand {
    Begin {
        tx: Rc<str>,
        worker_id: u32,
    },
    BeginSnapshot {
        tx: Rc<str>,
        snapshot_epoch: u32,
    },
    BeginSafeSnapshot {
        tx: Rc<str>,
    },
    Read {
        tx: Rc<str>,
        key: Rc<str>,
    },
    Scan {
        tx: Rc<str>,
        low: Rc<str>,
        high: Rc<str>,
    },
    Write {
        tx: Rc<str>,
        key: Rc<str>,
        value: Rc<str>,
    },
    Delete {
        tx: Rc<str>,
        key: Rc<str>,
    },
    Phase1LockNext {
        tx: Rc<str>,
        if_active: bool,
    },
    Phase1LockAll {
        tx: Rc<str>,
        if_active: bool,
    },
    Phase2Validate {
        tx: Rc<str>,
        if_active: bool,
    },
    Phase3Publish {
        tx: Rc<str>,
        if_active: bool,
    },
    CommitNextPhase {
        tx: Rc<str>,
        if_active: bool,
    },
    Commit {
        tx: Rc<str>,
        if_active: bool,
    },
    Abort {
        tx: Rc<str>,
        if_active: bool,
    },
    AdvanceEpoch,
    CollectGarbage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceSpec {
    pub id: Option<String>,
    pub description: Option<String>,
    pub protocol_mode: ProtocolMode,
    pub limits: TraceLimits,
    pub initial_epoch: u32,
    pub initial_records: Vec<SeedRecord>,
    pub commands: Vec<TraceCommand>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommittedTxSummary {
    WriteOcc {
        tx: Rc<str>,
        commit_tid: TidWord,
        delete_only: bool,
    },
    ReadOnlyOcc {
        tx: Rc<str>,
        reads: BTreeMap<Rc<str>, Option<Rc<str>>>,
    },
    Snapshot {
        tx: Rc<str>,
        snapshot_epoch: u32,
        reads: BTreeMap<Rc<str>, Option<Rc<str>>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortedTxSummary {
    pub tx: Rc<str>,
    pub reason: AbortReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedCommand {
    pub step: usize,
    pub tx: Option<Rc<str>>,
    pub reason: RejectReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceReport {
    pub cli_exit_code: u8,
    pub committed: Vec<CommittedTxSummary>,
    pub aborted: Vec<AbortedTxSummary>,
    pub rejected_commands: Vec<RejectedCommand>,
    pub final_state: BTreeMap<Rc<str>, Rc<str>>,
    pub final_head_tids: BTreeMap<Rc<str>, TidWord>,
    pub archived_history_tids: BTreeMap<Rc<str>, Vec<TidWord>>,
    pub store_slot_count: usize,
    pub placeholder_count_after: usize,
    pub held_locks_after: usize,
    pub telemetry: TraceTelemetry,
    pub oracle: OracleReport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCheckCase {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCheckReport {
    pub passed: bool,
    pub cases: Vec<SelfCheckCase>,
}

pub(crate) fn execute_commands_and_verify(
    spec: &TraceSpec,
    store: &mut Store,
    omit_epoch_out: bool,
) -> TraceReport {
    let mut rejected_commands = Vec::new();

    for (idx, cmd) in spec.commands.iter().enumerate() {
        let step = idx + 1;
        let (tx_opt, outcome) = match cmd {
            TraceCommand::Begin { tx, worker_id } => {
                (Some(Rc::clone(tx)), store.begin(tx, *worker_id))
            }
            TraceCommand::BeginSnapshot { tx, snapshot_epoch } => (
                Some(Rc::clone(tx)),
                store.begin_snapshot(tx, *snapshot_epoch),
            ),
            TraceCommand::BeginSafeSnapshot { tx } => {
                (Some(Rc::clone(tx)), store.begin_safe_snapshot(tx))
            }
            TraceCommand::Read { tx, key } => (Some(Rc::clone(tx)), store.read(tx, key)),
            TraceCommand::Scan { tx, low, high } => {
                (Some(Rc::clone(tx)), store.scan(tx, low, high))
            }
            TraceCommand::Write { tx, key, value } => {
                (Some(Rc::clone(tx)), store.write(tx, key, value))
            }
            TraceCommand::Delete { tx, key } => (Some(Rc::clone(tx)), store.delete(tx, key)),
            TraceCommand::Phase1LockNext { tx, if_active } => {
                (Some(Rc::clone(tx)), store.phase1_lock_next(tx, *if_active))
            }
            TraceCommand::Phase1LockAll { tx, if_active } => {
                (Some(Rc::clone(tx)), store.phase1_lock_all(tx, *if_active))
            }
            TraceCommand::Phase2Validate { tx, if_active } => {
                (Some(Rc::clone(tx)), store.phase2_validate(tx, *if_active))
            }
            TraceCommand::Phase3Publish { tx, if_active } => {
                (Some(Rc::clone(tx)), store.phase3_publish(tx, *if_active))
            }
            TraceCommand::CommitNextPhase { tx, if_active } => {
                (Some(Rc::clone(tx)), store.commit_next_phase(tx, *if_active))
            }
            TraceCommand::Commit { tx, if_active } => {
                (Some(Rc::clone(tx)), store.commit(tx, *if_active))
            }
            TraceCommand::Abort { tx, if_active } => {
                (Some(Rc::clone(tx)), store.abort(tx, *if_active))
            }
            TraceCommand::AdvanceEpoch => (None, store.advance_epoch()),
            TraceCommand::CollectGarbage => {
                let _ = store.gc_epochs();
                (None, StepOutcome::Ok)
            }
        };

        if let StepOutcome::Rejected(reason) = outcome {
            rejected_commands.push(RejectedCommand {
                step,
                tx: tx_opt,
                reason,
            });
        }
    }

    let history = store.finish_trace();
    let oracle = if omit_epoch_out {
        crate::oracle::verify_history_internal(&history, spec.limits.max_oracle_perm_txs, true)
    } else {
        verify_history(&history, spec.limits.max_oracle_perm_txs)
    };

    let held_locks_after = store.held_lock_count();
    let placeholder_count_after = store.placeholder_count();

    let all_passed = oracle.dsg_verdict == DsgVerdict::Acyclic
        && oracle.strict_serial_verdict == OccStrictSerialVerdict::Pass
        && !oracle.g1_violation
        && !oracle.snapshot_epoch_leak
        && oracle.serial_equiv_verdict == SerialEquivVerdict::Verified
        && oracle.tid_order_verdict == TidOrderVerdict::Pass
        && !oracle.deadlock_detected
        && held_locks_after == 0
        && placeholder_count_after == 0;

    let committed = store.committed_summaries().to_vec();
    let aborted = store.aborted_summaries().to_vec();
    let telemetry = TraceTelemetry::from_summaries(&committed, &aborted);

    TraceReport {
        cli_exit_code: if all_passed { 0 } else { 1 },
        committed,
        aborted,
        rejected_commands,
        final_state: store.final_state(),
        final_head_tids: store.final_head_tids(),
        archived_history_tids: store.archived_history_tids(),
        store_slot_count: store.store_slot_count(),
        placeholder_count_after,
        held_locks_after,
        telemetry,
        oracle,
    }
}

pub fn run_trace(spec: &TraceSpec) -> Result<TraceReport, StoreError> {
    let limits = spec.limits.validated().map_err(StoreError::Limit)?;
    if spec.commands.len() > limits.max_trace_steps {
        return Err(StoreError::Limit(LimitError::MaxTraceSteps {
            steps: spec.commands.len(),
            max: limits.max_trace_steps,
        }));
    }
    for cmd in &spec.commands {
        match cmd {
            TraceCommand::Begin { worker_id, .. } => {
                if (*worker_id as usize) >= limits.store.max_workers {
                    return Err(StoreError::Limit(LimitError::InvalidWorkerId {
                        worker_id: *worker_id,
                        max_workers: limits.store.max_workers,
                    }));
                }
            }
            TraceCommand::Read { key, .. } | TraceCommand::Delete { key, .. } => {
                if key.is_empty() || key.len() > limits.store.max_key_bytes {
                    return Err(StoreError::Limit(LimitError::InvalidKey {
                        reason: format!(
                            "key length {} not in 1..={}",
                            key.len(),
                            limits.store.max_key_bytes
                        ),
                    }));
                }
            }
            TraceCommand::Scan { low, high, .. } => {
                if low.is_empty() || low.len() > limits.store.max_key_bytes {
                    return Err(StoreError::Limit(LimitError::InvalidKey {
                        reason: format!(
                            "scan low key length {} not in 1..={}",
                            low.len(),
                            limits.store.max_key_bytes
                        ),
                    }));
                }
                if high.is_empty() || high.len() > limits.store.max_key_bytes {
                    return Err(StoreError::Limit(LimitError::InvalidKey {
                        reason: format!(
                            "scan high key length {} not in 1..={}",
                            high.len(),
                            limits.store.max_key_bytes
                        ),
                    }));
                }
            }
            TraceCommand::Write { key, value, .. } => {
                if key.is_empty() || key.len() > limits.store.max_key_bytes {
                    return Err(StoreError::Limit(LimitError::InvalidKey {
                        reason: format!(
                            "key length {} not in 1..={}",
                            key.len(),
                            limits.store.max_key_bytes
                        ),
                    }));
                }
                if value.len() > limits.store.max_value_bytes {
                    return Err(StoreError::Limit(LimitError::ValueTooLarge {
                        len: value.len(),
                        max: limits.store.max_value_bytes,
                    }));
                }
            }
            _ => {}
        }
    }

    let mut store = Store::new(
        spec.initial_epoch,
        &spec.initial_records,
        limits.store,
        spec.protocol_mode,
    )?;
    Ok(execute_commands_and_verify(spec, &mut store, false))
}

fn seed(k: &str, v: &str, tid: TidWord) -> SeedRecord {
    SeedRecord {
        key: Rc::from(k),
        value: Some(Rc::from(v)),
        tid,
    }
}

pub fn run_self_check() -> SelfCheckReport {
    let mut cases = Vec::new();

    // 1. TidWord layout & SEQ_MAX checked overflow
    let tid_ok = TidWord::ABSENT_UNSEEN.format_hex() == "0x0000000000000006"
        && TidWord::GENESIS_PRESENT.format_hex() == "0x000000000000000a"
        && TidWord::GENESIS_ARCHIVED.format_hex() == "0x0000000000000008"
        && TidVersion::checked_next_in_epoch(
            Some(TidVersion::try_new(1, SEQ_MAX).unwrap()),
            None,
            None,
            1,
        ) == Err(StoreError::TidSeqOverflow { epoch: 1 });
    cases.push(SelfCheckCase {
        name: "tid_layout_and_checked_overflow".to_string(),
        passed: tid_ok,
        detail: if tid_ok {
            "bit masks and SEQ_MAX overflow verified".to_string()
        } else {
            "TID layout or overflow check failed".to_string()
        },
    });

    // Helper for running identical trace under SiloStrict (green) vs defect (red)
    fn check_pair(
        cases: &mut Vec<SelfCheckCase>,
        name: &str,
        base: TraceSpec,
        defect: ProtocolMode,
        red_check: fn(&TraceReport) -> bool,
    ) {
        let mut red_spec = base.clone();
        red_spec.protocol_mode = defect;
        let green = run_trace(&base);
        let red = run_trace(&red_spec);
        let ok = match (green, red) {
            (Ok(g), Ok(r)) => g.cli_exit_code == 0 && r.cli_exit_code == 1 && red_check(&r),
            _ => false,
        };
        cases.push(SelfCheckCase {
            name: name.to_string(),
            passed: ok,
            detail: if ok {
                "green exit=0, red exit=1 with expected witness".to_string()
            } else {
                "discriminator pair mismatch".to_string()
            },
        });
    }

    // D1: Write skew (validate_before_lock)
    check_pair(
        &mut cases,
        "D1_write_skew_validate_before_lock",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "1", TidWord::GENESIS_PRESENT),
                seed("B", "1", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T2"),
                    key: Rc::from("B"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("B"),
                    value: Rc::from("0"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("0"),
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::CommitNextPhase {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
            ],
        },
        ProtocolMode::DefectValidateBeforeLock,
        |r| {
            r.oracle.dsg_verdict == DsgVerdict::Cycle
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T1 --rw(A)--> T2".to_string(),
                        "T2 --rw(B)--> T1".to_string(),
                    ])
        },
    );

    // D2: Unsorted write locks
    check_pair(
        &mut cases,
        "D2_unsorted_write_locks",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "10", TidWord::GENESIS_PRESENT),
                seed("B", "20", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                    value: Rc::from("11"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("B"),
                    value: Rc::from("21"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("B"),
                    value: Rc::from("22"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("12"),
                },
                TraceCommand::Phase1LockNext {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::Phase1LockNext {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
                TraceCommand::Phase1LockNext {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::Phase1LockNext {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
                TraceCommand::Phase2Validate {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
                TraceCommand::Phase3Publish {
                    tx: Rc::from("T1"),
                    if_active: true,
                },
            ],
        },
        ProtocolMode::DefectUnsortedWriteLocks,
        |r| {
            r.oracle.deadlock_detected
                && r.oracle.wait_for_cycle.as_deref()
                    == Some(&[
                        "T1 --needs(B)--> T2".to_string(),
                        "T2 --needs(A)--> T1".to_string(),
                    ])
        },
    );

    // D3: Lost update (skip_self_locked_tid_check)
    check_pair(
        &mut cases,
        "D3_lost_update_skip_self_locked_tid",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![seed("A", "10", TidWord::GENESIS_PRESENT)],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                    value: Rc::from("11"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("12"),
                },
                TraceCommand::Phase1LockAll {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Phase2Validate {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Phase3Publish {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Phase1LockAll {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::Phase2Validate {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::Phase3Publish {
                    tx: Rc::from("T2"),
                    if_active: true,
                },
            ],
        },
        ProtocolMode::DefectSkipSelfLockedTidCheck,
        |r| {
            r.oracle.dsg_verdict == DsgVerdict::Cycle
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T1 --ww(A)--> T2".to_string(),
                        "T2 --rw(A)--> T1".to_string(),
                    ])
        },
    );

    // D4: Multi-worker causal TID (ignore_read_set_in_commit_tid)
    check_pair(
        &mut cases,
        "D4_multi_worker_ignore_read_set_tid",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "0", TidWord::GENESIS_PRESENT),
                seed("B", "0", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                    value: Rc::from("1"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("2"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T3"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T3"),
                    key: Rc::from("A"),
                    value: Rc::from("3"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T3"),
                    if_active: false,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T4"),
                    worker_id: 1,
                },
                TraceCommand::Read {
                    tx: Rc::from("T4"),
                    key: Rc::from("A"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T4"),
                    key: Rc::from("B"),
                    value: Rc::from("seen_3"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T4"),
                    if_active: false,
                },
            ],
        },
        ProtocolMode::DefectIgnoreReadSetInCommitTid,
        |r| {
            r.oracle.tid_order_verdict == TidOrderVerdict::Violation
                && r.oracle
                    .tid_violation
                    .as_ref()
                    .is_some_and(|v| v.edge == "T3 --wr(A)--> T4")
        },
    );

    // D5: Cross-epoch snapshot reads head
    check_pair(
        &mut cases,
        "D5_snapshot_reads_head",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "10", TidWord::GENESIS_PRESENT),
                seed("B", "10", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T1"),
                    key: Rc::from("B"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                    value: Rc::from("100"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("B"),
                    value: Rc::from("100"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::AdvanceEpoch,
                TraceCommand::BeginSnapshot {
                    tx: Rc::from("T_snap"),
                    snapshot_epoch: 1,
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("A"),
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("200"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("B"),
                    value: Rc::from("200"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("B"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T_snap"),
                    if_active: false,
                },
            ],
        },
        ProtocolMode::DefectSnapshotReadsHead,
        |r| {
            r.oracle.dsg_verdict == DsgVerdict::Cycle
                && r.oracle.snapshot_epoch_leak
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T_snap --rw(A)--> T2".to_string(),
                        "T2 --wr(B)--> T_snap".to_string(),
                    ])
        },
    );

    // D6: Epoch advance between Phase 2 and Phase 3
    check_pair(
        &mut cases,
        "D6_publish_reads_current_epoch",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("X", "x0", TidWord::GENESIS_PRESENT),
                seed("Y", "y0", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T1"),
                    key: Rc::from("X"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("Y"),
                    value: Rc::from("y1"),
                },
                TraceCommand::Phase1LockAll {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Phase2Validate {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("X"),
                    value: Rc::from("x2"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::AdvanceEpoch,
                TraceCommand::Phase3Publish {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::BeginSnapshot {
                    tx: Rc::from("T_snap"),
                    snapshot_epoch: 1,
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("X"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("Y"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T_snap"),
                    if_active: false,
                },
            ],
        },
        ProtocolMode::DefectPublishReadsCurrentEpoch,
        |r| {
            r.oracle.dsg_verdict == DsgVerdict::Cycle
                && !r.oracle.snapshot_epoch_leak
                && r.oracle.tid_order_verdict == TidOrderVerdict::Pass
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T1 --rw(X)--> T2".to_string(),
                        "T2 --wr(X)--> T_snap".to_string(),
                        "T_snap --rw(Y)--> T1".to_string(),
                    ])
        },
    );

    // F1: Seed at initial_epoch=1 with BeginSnapshot(0) cleanly rejected
    let ep1 = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
    let f1_spec = TraceSpec {
        id: None,
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![seed("A", "ep1", ep1)],
        commands: vec![TraceCommand::BeginSnapshot {
            tx: Rc::from("T_snap"),
            snapshot_epoch: 0,
        }],
    };
    let f1_ok = match run_trace(&f1_spec) {
        Ok(r) => {
            r.cli_exit_code == 0
                && r.rejected_commands.len() == 1
                && r.rejected_commands[0].reason
                    == RejectReason::SnapshotBelowSeedEpoch {
                        requested: 0,
                        max_seed_epoch: 1,
                    }
        }
        Err(_) => false,
    };
    cases.push(SelfCheckCase {
        name: "F1_snapshot_below_seed_epoch_rejected".to_string(),
        passed: f1_ok,
        detail: if f1_ok {
            "BeginSnapshot(0) rejected against epoch-1 seed; Oracle A/B verified".to_string()
        } else {
            "F1 seed-epoch guard failed".to_string()
        },
    });

    // D7: Range-scan phantom (skip_range_node_validation)
    check_pair(
        &mut cases,
        "D7_range_phantom_skip_node_validation",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "1", TidWord::GENESIS_PRESENT),
                seed("Z", "0", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 1,
                },
                TraceCommand::Scan {
                    tx: Rc::from("T1"),
                    low: Rc::from("A"),
                    high: Rc::from("D"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("Z"),
                    value: Rc::from("1"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T2"),
                    key: Rc::from("Z"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("B"),
                    value: Rc::from("2"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::Commit {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
            ],
        },
        ProtocolMode::DefectSkipRangeNodeValidation,
        |r| {
            r.oracle.dsg_verdict == DsgVerdict::Cycle
                && r.oracle.serial_equiv_verdict == SerialEquivVerdict::NonSerializable
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T1 --rw(B)--> T2".to_string(),
                        "T2 --rw(Z)--> T1".to_string(),
                    ])
        },
    );

    // D8: Unsafe GC ignoring active snapshots
    check_pair(
        &mut cases,
        "D8_unsafe_gc_ignores_active_snapshot",
        TraceSpec {
            id: None,
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A", "a0", TidWord::GENESIS_PRESENT),
                seed("B", "b0", TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A"),
                    value: Rc::from("a1"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("B"),
                    value: Rc::from("b1"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
                TraceCommand::AdvanceEpoch,
                TraceCommand::BeginSafeSnapshot {
                    tx: Rc::from("T_snap"),
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("A"),
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("A"),
                    value: Rc::from("a2"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("B"),
                    value: Rc::from("b2"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T2"),
                    if_active: false,
                },
                TraceCommand::AdvanceEpoch,
                TraceCommand::Begin {
                    tx: Rc::from("T3"),
                    worker_id: 0,
                },
                TraceCommand::Write {
                    tx: Rc::from("T3"),
                    key: Rc::from("B"),
                    value: Rc::from("b3"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T3"),
                    if_active: false,
                },
                TraceCommand::CollectGarbage,
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("B"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T_snap"),
                    if_active: false,
                },
            ],
        },
        ProtocolMode::DefectUnsafeGcIgnoresActiveSnapshot,
        |r| {
            r.oracle.g1_violation
                && r.oracle.dsg_verdict == DsgVerdict::Cycle
                && r.oracle.serial_equiv_verdict == SerialEquivVerdict::NonSerializable
                && r.oracle.dsg_cycle.as_deref()
                    == Some(&[
                        "T1 --wr(A)--> T_snap".to_string(),
                        "T_snap --rw(B)--> T1".to_string(),
                    ])
        },
    );

    // 11. SSER: Stale read violating real-time order (serializable, not strictly serializable)
    let key_a: Rc<str> = Rc::from("A");
    let v0: Rc<str> = Rc::from("0");
    let v1: Rc<str> = Rc::from("1");
    let tid1 = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
    let mut initial_state = BTreeMap::new();
    initial_state.insert(Rc::clone(&key_a), Rc::clone(&v0));
    let mut final_state = BTreeMap::new();
    final_state.insert(Rc::clone(&key_a), Rc::clone(&v1));
    let mut version_order = BTreeMap::new();
    version_order.insert(
        Rc::clone(&key_a),
        vec![
            CommittedVersion {
                writer_tx: TxId::GENESIS,
                tid: TidWord::GENESIS_PRESENT,
                value: Some(Rc::clone(&v0)),
            },
            CommittedVersion {
                writer_tx: TxId(1),
                tid: tid1,
                value: Some(Rc::clone(&v1)),
            },
        ],
    );
    let stale_hist = ExecutionHistory {
        initial_state,
        final_state,
        committed_txs: vec![
            CommittedTxRecord {
                id: TxId(1),
                label: Rc::from("T1"),
                worker_id: Some(0),
                snapshot_epoch: None,
                commit_tid: Some(tid1),
                delete_only: false,
                reads: Vec::new(),
                range_reads: Vec::new(),
                writes: vec![WriteRecord {
                    key: Rc::clone(&key_a),
                    value: Some(Rc::clone(&v1)),
                }],
                real_time: Some(RealTimeInterval {
                    invoke_seq: 1,
                    complete_seq: 2,
                }),
            },
            CommittedTxRecord {
                id: TxId(2),
                label: Rc::from("T2"),
                worker_id: Some(1),
                snapshot_epoch: None,
                commit_tid: None,
                delete_only: false,
                reads: vec![ReadObservation {
                    key: Rc::clone(&key_a),
                    observed_tid: TidWord::GENESIS_PRESENT,
                    value: Some(Rc::clone(&v0)),
                    source_tx: TxId::GENESIS,
                    version_idx: 0,
                }],
                range_reads: Vec::new(),
                writes: Vec::new(),
                real_time: Some(RealTimeInterval {
                    invoke_seq: 3,
                    complete_seq: 4,
                }),
            },
        ],
        aborted_txs: Vec::new(),
        version_order,
        wait_for_snapshots: Vec::new(),
    };
    let stale_oracle = verify_history(&stale_hist, 10);
    let stale_sser = verify_strict_serializability(&stale_hist);
    let sser_ok = stale_oracle.dsg_verdict == DsgVerdict::Acyclic
        && stale_oracle.serial_equiv_verdict == SerialEquivVerdict::Verified
        && stale_sser.verdict == OccStrictSerialVerdict::Cycle
        && stale_sser.cycle.as_deref()
            == Some(&["T1 --rt--> T2".to_string(), "T2 --rw(A)--> T1".to_string()][..]);
    cases.push(SelfCheckCase {
        name: "SSER_stale_read_realtime_violation_detected".to_string(),
        passed: sser_ok,
        detail: if sser_ok {
            "DSG acyclic, strict-serializability caught T1 --rt--> T2 --rw(A)--> T1".to_string()
        } else {
            "SSER stale-read witness check failed".to_string()
        },
    });

    let passed = cases.iter().all(|c| c.passed);
    SelfCheckReport { passed, cases }
}

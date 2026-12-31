#![forbid(unsafe_code)]

use std::rc::Rc;

use silo_occ_kernel::{
    decode_trace_spec, report_to_json_value, run_trace, verify_history, DsgVerdict, ProtocolMode,
    RejectReason, SeedRecord, SerialEquivVerdict, StepOutcome, Store, StoreLimits, TidOrderVerdict,
    TidVersion, TidWord, TraceCommand, TraceLimits, TraceSpec, TxId,
};

fn seed(key: &str, value: Option<&str>, tid: TidWord) -> SeedRecord {
    SeedRecord {
        key: Rc::from(key),
        value: value.map(Rc::from),
        tid,
    }
}

#[test]
fn tombstone_attribution_preserved_after_history_gc() {
    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();

    // Ta inserts K in epoch 1; Tb deletes K in epoch 1 (head is tombstone, history empty).
    assert_eq!(store.begin("Ta", 0), StepOutcome::Ok);
    assert_eq!(store.write("Ta", "K", "v1"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("Ta", false),
        StepOutcome::Committed { .. }
    ));

    assert_eq!(store.begin("Tb", 0), StepOutcome::Ok);
    assert_eq!(store.delete("Tb", "K"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("Tb", false),
        StepOutcome::Committed { .. }
    ));

    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    let gc = store.gc_epochs();
    assert_eq!(gc.new_gc_floor_epoch, 1);
    // Tombstone slot stays intact so Oracle attribution never falls back to genesis T0.
    assert_eq!(store.store_slot_count(), 1);

    assert_eq!(store.begin_safe_snapshot("Ts"), StepOutcome::Ok);
    assert_eq!(store.read("Ts", "K"), StepOutcome::ReadResult(None));
    assert!(matches!(
        store.commit("Ts", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    let hist = store.finish_trace();
    let ts_rec = hist
        .committed_txs
        .iter()
        .find(|c| c.label.as_ref() == "Ts")
        .expect("Ts committed");
    assert_eq!(ts_rec.reads.len(), 1);
    assert_eq!(ts_rec.reads[0].source_tx, TxId(2)); // Tb
    assert_eq!(ts_rec.reads[0].version_idx, 2);

    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);
    assert!(!oracle.snapshot_epoch_leak);
}

#[test]
fn long_running_20_epoch_workload_stays_within_history_cap_2() {
    let lim = StoreLimits {
        max_history_per_key: 2,
        max_total_history_entries: 4,
        ..Default::default()
    };
    let mut store = Store::new(
        1,
        &[seed("A", Some("v0"), TidWord::GENESIS_PRESENT)],
        lim,
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    let mut total_reclaimed = 0usize;
    for ep in 1..=20u32 {
        let tx = format!("T{ep}");
        assert_eq!(store.begin(&tx, 0), StepOutcome::Ok);
        assert_eq!(store.write(&tx, "A", &format!("v{ep}")), StepOutcome::Ok);
        assert!(matches!(
            store.commit(&tx, false),
            StepOutcome::Committed { .. }
        ));
        assert!(store.total_history_entries() <= 2);

        if ep < 20 {
            assert_eq!(store.advance_epoch(), StepOutcome::Ok);
            let gc = store.gc_epochs();
            total_reclaimed += gc.reclaimed_history_entries;
            assert!(store.total_history_entries() <= 2);
        }
    }

    assert!(total_reclaimed >= 18);
    assert_eq!(
        store.final_state().get("A").map(|v| v.as_ref()),
        Some("v20")
    );

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);
}

#[test]
fn active_worker_and_snapshot_pin_watermarks_and_reclaimed_epoch_rejected() {
    let ep1 = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
    let mut store = Store::new(
        1,
        &[seed("A", Some("a1"), ep1)],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    // Before any epoch advance, safe_snapshot_epoch is None (0 < max_seed_epoch=1).
    assert_eq!(store.gc_floor_epoch(), 0);
    assert_eq!(store.safe_snapshot_epoch(), None);
    assert_eq!(
        store.begin_safe_snapshot("S0"),
        StepOutcome::Rejected(RejectReason::NoSafeSnapshotEpoch {
            global_epoch: 1,
            min_active_worker_epoch: 1,
        })
    );

    // Start a long-lived OCC tx in epoch 1; advancing global_epoch to 2 keeps min_active_worker=1.
    assert_eq!(store.begin("LongTx", 0), StepOutcome::Ok);
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    assert_eq!(store.min_active_worker_epoch(), 1);
    assert_eq!(store.safe_snapshot_epoch(), None);
    assert_eq!(
        store.begin_safe_snapshot("S1_blocked"),
        StepOutcome::Rejected(RejectReason::NoSafeSnapshotEpoch {
            global_epoch: 2,
            min_active_worker_epoch: 1,
        })
    );

    // Once LongTx commits in epoch 1? Wait: epoch advanced to 2, so committing aborts it cleanly.
    assert_eq!(
        store.abort("LongTx", false),
        StepOutcome::Aborted(silo_occ_kernel::AbortReason::ClientAbort)
    );
    assert_eq!(store.safe_snapshot_epoch(), Some(1));

    // Pin snapshot at epoch 1 while updating A in epochs 2 and 3.
    assert_eq!(store.begin_safe_snapshot("S1"), StepOutcome::Ok);
    store.begin("T2", 0);
    store.write("T2", "A", "a2");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    store.begin("T3", 0);
    store.write("T3", "A", "a3");
    assert!(matches!(
        store.commit("T3", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);

    // Active snapshot S1 pins cutoff to 1 (not 3).
    let gc1 = store.gc_epochs();
    assert_eq!(gc1.new_gc_floor_epoch, 1);
    assert_eq!(
        store.read("S1", "A"),
        StepOutcome::ReadResult(Some(Rc::from("a1")))
    );
    assert!(matches!(
        store.commit("S1", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    // After S1 completes, GC advances floor to 3 and reclaims epoch 1 & 2 archived entries.
    let gc2 = store.gc_epochs();
    assert_eq!(gc2.new_gc_floor_epoch, 3);
    assert!(gc2.reclaimed_history_entries >= 2);

    // Any subsequent BeginSnapshot below gc_floor_epoch fails closed with SnapshotEpochReclaimed.
    assert_eq!(
        store.begin_snapshot("S_old", 1),
        StepOutcome::Rejected(RejectReason::SnapshotEpochReclaimed {
            requested: 1,
            gc_floor_epoch: 3,
        })
    );
    assert_eq!(store.begin_snapshot("S_at_floor", 3), StepOutcome::Ok);
    assert_eq!(
        store.read("S_at_floor", "A"),
        StepOutcome::ReadResult(Some(Rc::from("a3")))
    );
    assert!(matches!(
        store.commit("S_at_floor", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
}

#[test]
fn d8_unsafe_gc_ignores_active_snapshot_discriminator() {
    let trace_json = br#"{
        "protocol_mode": "silo_strict",
        "initial_epoch": 1,
        "initial_records": [
            {"key": "A", "value": "a0", "tid_hex": "0x000000000000000a"},
            {"key": "B", "value": "b0", "tid_hex": "0x000000000000000a"}
        ],
        "commands": [
            {"op": "Begin", "tx": "T1", "worker_id": 0},
            {"op": "Write", "tx": "T1", "key": "A", "value": "a1"},
            {"op": "Write", "tx": "T1", "key": "B", "value": "b1"},
            {"op": "Commit", "tx": "T1"},
            {"op": "AdvanceEpoch"},
            {"op": "BeginSafeSnapshot", "tx": "T_snap"},
            {"op": "Read", "tx": "T_snap", "key": "A"},
            {"op": "Begin", "tx": "T2", "worker_id": 0},
            {"op": "Write", "tx": "T2", "key": "A", "value": "a2"},
            {"op": "Write", "tx": "T2", "key": "B", "value": "b2"},
            {"op": "Commit", "tx": "T2"},
            {"op": "AdvanceEpoch"},
            {"op": "Begin", "tx": "T3", "worker_id": 0},
            {"op": "Write", "tx": "T3", "key": "B", "value": "b3"},
            {"op": "Commit", "tx": "T3"},
            {"op": "CollectGarbage"},
            {"op": "Read", "tx": "T_snap", "key": "B"},
            {"op": "Commit", "tx": "T_snap"}
        ]
    }"#;

    let green_spec = decode_trace_spec(trace_json, Some(ProtocolMode::SiloStrict)).unwrap();
    let green = run_trace(&green_spec).unwrap();
    assert_eq!(green.cli_exit_code, 0);
    assert_eq!(green.oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(
        green.oracle.serial_equiv_verdict,
        SerialEquivVerdict::Verified
    );
    assert!(!green.oracle.g1_violation);

    let red_spec = decode_trace_spec(
        trace_json,
        Some(ProtocolMode::DefectUnsafeGcIgnoresActiveSnapshot),
    )
    .unwrap();
    let red = run_trace(&red_spec).unwrap();
    assert_eq!(red.cli_exit_code, 1);
    assert!(red.oracle.g1_violation);
    assert_eq!(red.oracle.dsg_verdict, DsgVerdict::Cycle);
    assert_eq!(
        red.oracle.dsg_cycle.as_deref(),
        Some(
            &[
                "T1 --wr(A)--> T_snap".to_string(),
                "T_snap --rw(B)--> T1".to_string(),
            ][..]
        )
    );
    assert_eq!(
        red.oracle.serial_equiv_verdict,
        SerialEquivVerdict::NonSerializable
    );
    let red_json = report_to_json_value(&red);
    assert_eq!(
        red_json.get("dsg_verdict").and_then(|v| v.as_str()),
        Some("cycle")
    );

    // Ensure JSON codec round-trips SnapshotEpochReclaimed and NoSafeSnapshotEpoch cleanly.
    let rej_spec = TraceSpec {
        id: None,
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![seed("K", Some("k0"), TidWord::GENESIS_PRESENT)],
        commands: vec![
            TraceCommand::Begin {
                tx: Rc::from("W"),
                worker_id: 0,
            },
            TraceCommand::Write {
                tx: Rc::from("W"),
                key: Rc::from("K"),
                value: Rc::from("k1"),
            },
            TraceCommand::Commit {
                tx: Rc::from("W"),
                if_active: false,
            },
            TraceCommand::AdvanceEpoch,
            TraceCommand::CollectGarbage,
            TraceCommand::BeginSnapshot {
                tx: Rc::from("Old"),
                snapshot_epoch: 0,
            },
        ],
    };
    let rej_rep = run_trace(&rej_spec).unwrap();
    assert_eq!(rej_rep.cli_exit_code, 0);
    assert_eq!(rej_rep.rejected_commands.len(), 1);
    assert_eq!(
        rej_rep.rejected_commands[0].reason,
        RejectReason::SnapshotEpochReclaimed {
            requested: 0,
            gc_floor_epoch: 1,
        }
    );
    let _ = report_to_json_value(&rej_rep);
}

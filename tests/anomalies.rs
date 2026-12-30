use std::collections::BTreeMap;
use std::rc::Rc;

use silo_occ_kernel::{
    decode_trace_spec, parse_json_bytes, report_to_json_value, run_trace,
    verify_dsg_materialized_reference, verify_history, AbortReason, CommittedTxSummary, DsgVerdict,
    JsonValue, ProtocolMode, RejectReason, SeedRecord, SerialEquivVerdict, StepOutcome, Store,
    StoreLimits, TidOrderVerdict, TidVersion, TidWord, TraceCommand, TraceLimits, TraceSpec,
    HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES,
};

fn seed(key: &str, value: Option<&str>, tid: TidWord) -> SeedRecord {
    SeedRecord {
        key: Rc::from(key),
        value: value.map(Rc::from),
        tid,
    }
}

fn check_subset(actual: &JsonValue, expected: &JsonValue, case_id: &str) {
    let exp_obj = expected.as_object().expect("expected object");
    for (k, exp_val) in exp_obj {
        let mapped_key = match k.as_str() {
            "expected_cycle" => "dsg_cycle",
            "expected_wait_for_cycle" => "wait_for_cycle",
            "expected_tid_violation" => "tid_violation",
            other => other,
        };
        let act_val = actual
            .get(mapped_key)
            .unwrap_or_else(|| panic!("{case_id}: missing key {mapped_key}"));
        assert_eq!(
            act_val, exp_val,
            "{case_id}: mismatch on field {mapped_key} (fixture key {k})"
        );
    }
}

#[test]
fn all_green_fixtures_match_hand_derived_expectations() {
    let raw = std::fs::read("tests/fixtures.json").expect("read tests/fixtures.json");
    let doc = parse_json_bytes(&raw, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
        .expect("parse fixtures.json");
    let fixtures = doc
        .get("fixtures")
        .and_then(|v| v.as_array())
        .expect("fixtures array");
    assert_eq!(fixtures.len(), 17);

    let mut green_count = 0usize;
    for fx in fixtures {
        if fx.get("kind").and_then(|v| v.as_str()) != Some("green") {
            continue;
        }
        green_count += 1;
        let id = fx.get("id").and_then(|v| v.as_str()).unwrap();
        let mut buf = Vec::new();
        silo_occ_kernel::write_canonical_json(fx, &mut buf).unwrap();
        let spec = decode_trace_spec(&buf, None).unwrap_or_else(|e| panic!("{id}: decode: {e}"));
        let report = run_trace(&spec).unwrap_or_else(|e| panic!("{id}: run: {e}"));
        assert_eq!(report.cli_exit_code, 0, "{id}: expected exit 0");
        assert_eq!(report.held_locks_after, 0, "{id}: leaked locks");
        assert_eq!(
            report.placeholder_count_after, 0,
            "{id}: leaked placeholders"
        );
        assert_eq!(report.oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(
            report.oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified
        );
        assert_eq!(report.oracle.tid_order_verdict, TidOrderVerdict::Pass);
        assert!(!report.oracle.deadlock_detected);
        assert!(!report.oracle.snapshot_epoch_leak);
        assert!(!report.oracle.g1_violation);

        let actual_json = report_to_json_value(&report);
        check_subset(&actual_json, fx.get("expected").unwrap(), id);
    }
    assert_eq!(green_count, 11);
}

#[test]
fn f1_regression_snapshot_below_seed_epoch_rejected_cleanly() {
    // Seed at initial_epoch=1 with BeginSnapshot(0) must be rejected in rejected_commands
    // so Oracle A acyclic => Oracle B verified holds unconditionally.
    let ep1_tid = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
    let spec = TraceSpec {
        id: Some("f1_seed_ep1_snap_ep0".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![seed("A", Some("seeded_ep1"), ep1_tid)],
        commands: vec![
            TraceCommand::BeginSnapshot {
                tx: Rc::from("T_snap0"),
                snapshot_epoch: 0,
            },
            TraceCommand::Read {
                tx: Rc::from("T_snap0"),
                key: Rc::from("A"),
            },
            TraceCommand::AdvanceEpoch,
            TraceCommand::BeginSnapshot {
                tx: Rc::from("T_snap1"),
                snapshot_epoch: 1,
            },
            TraceCommand::Read {
                tx: Rc::from("T_snap1"),
                key: Rc::from("A"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T_snap1"),
                if_active: false,
            },
        ],
    };

    let report = run_trace(&spec).expect("run F1 trace");
    assert_eq!(report.cli_exit_code, 0);
    assert_eq!(report.oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(
        report.oracle.serial_equiv_verdict,
        SerialEquivVerdict::Verified
    );
    assert_eq!(report.rejected_commands.len(), 2);
    assert_eq!(report.rejected_commands[0].step, 1);
    assert_eq!(report.rejected_commands[0].tx.as_deref(), Some("T_snap0"));
    assert_eq!(
        report.rejected_commands[0].reason,
        RejectReason::SnapshotBelowSeedEpoch {
            requested: 0,
            max_seed_epoch: 1,
        }
    );
    assert_eq!(report.rejected_commands[1].step, 2);
    assert_eq!(report.rejected_commands[1].reason, RejectReason::UnknownTx);

    // T_snap1 at epoch 1 (>= max_seed_epoch=1, < global_epoch=2) succeeds and sees "seeded_ep1"
    assert_eq!(report.committed.len(), 1);
    match &report.committed[0] {
        CommittedTxSummary::Snapshot {
            tx,
            snapshot_epoch,
            reads,
        } => {
            assert_eq!(tx.as_ref(), "T_snap1");
            assert_eq!(*snapshot_epoch, 1);
            assert_eq!(
                reads.get("A").and_then(|v| v.as_deref()),
                Some("seeded_ep1")
            );
        }
        other => panic!("expected Snapshot summary, got {other:?}"),
    }

    // Conversely, when all seeds are genesis (epoch 0), BeginSnapshot(0) IS allowed at initial_epoch=1.
    let genesis_spec = TraceSpec {
        id: Some("f1_genesis_snap_ep0_ok".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![seed("A", Some("genesis"), TidWord::GENESIS_PRESENT)],
        commands: vec![
            TraceCommand::BeginSnapshot {
                tx: Rc::from("T_snap0"),
                snapshot_epoch: 0,
            },
            TraceCommand::Read {
                tx: Rc::from("T_snap0"),
                key: Rc::from("A"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T_snap0"),
                if_active: false,
            },
        ],
    };
    let genesis_report = run_trace(&genesis_spec).expect("genesis snap0");
    assert_eq!(genesis_report.cli_exit_code, 0);
    assert!(genesis_report.rejected_commands.is_empty());
    assert_eq!(genesis_report.committed.len(), 1);
}

#[test]
fn mixed_write_and_delete_tx_summary_and_head_bits() {
    let spec = TraceSpec {
        id: Some("mixed_write_delete".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
            seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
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
            TraceCommand::Delete {
                tx: Rc::from("T1"),
                key: Rc::from("B"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
        ],
    };

    let report = run_trace(&spec).expect("mixed tx");
    assert_eq!(report.cli_exit_code, 0);
    assert_eq!(
        report.final_head_tids.get("A").unwrap().format_hex(),
        "0x000000010000000a"
    );
    assert_eq!(
        report.final_head_tids.get("B").unwrap().format_hex(),
        "0x000000010000000e"
    );
    assert_eq!(report.final_state.len(), 1);
    assert_eq!(report.final_state.get("A").map(|v| v.as_ref()), Some("a1"));

    // Mixed write+delete uses ABSENT_BIT = 0 in summary and omits "absent".
    let json = report_to_json_value(&report);
    let c0 = &json.get("committed").unwrap().as_array().unwrap()[0];
    assert_eq!(
        c0.get("commit_tid_hex").and_then(|v| v.as_str()),
        Some("0x000000010000000a")
    );
    assert!(c0.get("absent").is_none());
}

#[test]
fn insert_then_delete_tombstone_prevents_aba_on_negative_read() {
    let spec = TraceSpec {
        id: Some("aba_tombstone".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![],
        commands: vec![
            TraceCommand::Begin {
                tx: Rc::from("T1"),
                worker_id: 0,
            },
            TraceCommand::Read {
                tx: Rc::from("T1"),
                key: Rc::from("K"),
            },
            TraceCommand::Begin {
                tx: Rc::from("T2"),
                worker_id: 0,
            },
            TraceCommand::Write {
                tx: Rc::from("T2"),
                key: Rc::from("K"),
                value: Rc::from("v1"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Begin {
                tx: Rc::from("T3"),
                worker_id: 0,
            },
            TraceCommand::Delete {
                tx: Rc::from("T3"),
                key: Rc::from("K"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T3"),
                if_active: false,
            },
            TraceCommand::Write {
                tx: Rc::from("T1"),
                key: Rc::from("M"),
                value: Rc::from("saw_none"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
        ],
    };

    let report = run_trace(&spec).expect("aba trace");
    assert_eq!(report.cli_exit_code, 0);
    assert_eq!(report.committed.len(), 2);
    assert_eq!(report.aborted.len(), 1);
    assert_eq!(report.aborted[0].tx.as_ref(), "T1");
    assert!(matches!(
        report.aborted[0].reason,
        AbortReason::ReadSetVersionChanged { .. }
    ));
    assert_eq!(report.store_slot_count, 1);
    assert_eq!(report.placeholder_count_after, 0);
    assert!(report.final_state.is_empty());
    assert!(report.final_head_tids.get("K").unwrap().is_absent());
}

#[test]
fn snapshot_ignores_uncommitted_placeholder_and_reads_locked_committed_head() {
    let mut store = Store::new(
        1,
        &[seed("A", Some("a0"), TidWord::GENESIS_PRESENT)],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    // Commit T1 in epoch 1, then advance epoch to 2
    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    assert_eq!(store.write("T1", "A", "a1"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);

    // T2 starts in epoch 2, locks existing A AND creates uncommitted insert placeholder for NEW
    assert_eq!(store.begin("T2", 0), StepOutcome::Ok);
    assert_eq!(store.write("T2", "A", "a2"), StepOutcome::Ok);
    assert_eq!(store.write("T2", "NEW", "n2"), StepOutcome::Ok);
    assert_eq!(store.phase1_lock_all("T2", false), StepOutcome::Ok);
    assert_eq!(store.held_lock_count(), 2);
    assert_eq!(store.placeholder_count(), 1);

    // T_snap at epoch 1 reads A (locked committed head at epoch 1) and NEW (uncommitted placeholder)
    assert_eq!(store.begin_snapshot("T_snap", 1), StepOutcome::Ok);
    assert_eq!(
        store.read("T_snap", "A"),
        StepOutcome::ReadResult(Some(Rc::from("a1")))
    );
    assert_eq!(store.read("T_snap", "NEW"), StepOutcome::ReadResult(None));
    assert!(matches!(
        store.commit("T_snap", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    // Now finish T2
    assert_eq!(store.phase2_validate("T2", false), StepOutcome::Ok);
    assert!(matches!(
        store.phase3_publish("T2", false),
        StepOutcome::Committed { .. }
    ));

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert!(!oracle.snapshot_epoch_leak);
    assert!(!oracle.g1_violation);
}

#[test]
fn randomized_strict_traces_and_barrier_vs_materialized_dsg_equivalence() {
    // Deterministic xorshift64 PRNG (zero external crates)
    let mut rng: u64 = 0x5110_0CC1_2026_1228;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let keys = ["K0", "K1", "K2", "K3", "K4"];
    let mut total_strict_runs = 0usize;
    let mut total_cyclic_defect_runs = 0usize;

    // 1. 300 randomized SiloStrict interleaved traces (including epoch-1 seeds + snapshots + advances)
    for case_idx in 0..300u32 {
        let seed_epoch = if case_idx % 3 == 0 { 1 } else { 0 };
        let seed_tid = TidWord::try_new(
            TidVersion::try_new(seed_epoch, 1).unwrap(),
            false,
            true,
            false,
        )
        .unwrap();
        let initial_records = vec![
            seed("K0", Some("init0"), seed_tid),
            seed("K1", Some("init1"), seed_tid),
            seed("K2", Some("init2"), seed_tid),
        ];

        let mut store = Store::new(
            1,
            &initial_records,
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        )
        .unwrap();

        let num_txs = 3 + (next_u64() % 5) as usize;
        let mut active_occ: Vec<String> = Vec::new();
        let mut active_snap: Vec<String> = Vec::new();
        let mut val_counter = 0u64;

        for t in 0..num_txs {
            let label = format!("T{}", t + 1);
            if next_u64() % 3 == 0 {
                let target_ep = (next_u64() % (store.global_epoch() as u64 + 1)) as u32;
                if matches!(store.begin_snapshot(&label, target_ep), StepOutcome::Ok) {
                    active_snap.push(label);
                }
            } else {
                let worker = (next_u64() % 4) as u32;
                assert_eq!(store.begin(&label, worker), StepOutcome::Ok);
                active_occ.push(label);
            }

            // Interleave several random steps
            for _ in 0..6 {
                let action = next_u64() % 10;
                match action {
                    0 => {
                        let _ = store.advance_epoch();
                    }
                    1..=3 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let k = keys[(next_u64() as usize) % keys.len()];
                        let _ = store.read(tx, k);
                    }
                    4..=5 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let k = keys[(next_u64() as usize) % keys.len()];
                        val_counter += 1;
                        if next_u64() % 5 == 0 {
                            let _ = store.delete(tx, k);
                        } else {
                            let v = format!("v{case_idx}_{val_counter}");
                            let _ = store.write(tx, k, &v);
                        }
                    }
                    6..=7 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let _ = store.commit_next_phase(tx, true);
                    }
                    8 if !active_snap.is_empty() => {
                        let tx = &active_snap[(next_u64() as usize) % active_snap.len()];
                        let k = keys[(next_u64() as usize) % keys.len()];
                        let _ = store.read(tx, k);
                    }
                    9 if !active_snap.is_empty() => {
                        let tx = &active_snap[(next_u64() as usize) % active_snap.len()];
                        let _ = store.commit(tx, true);
                    }
                    _ => {}
                }
            }
        }

        // Attempt to finish remaining transactions
        for tx in &active_occ {
            for _ in 0..3 {
                let _ = store.commit_next_phase(tx, true);
            }
        }
        for tx in &active_snap {
            let _ = store.commit(tx, true);
        }

        let hist = store.finish_trace();
        assert_eq!(store.held_lock_count(), 0);
        assert_eq!(store.placeholder_count(), 0);

        let oracle = verify_history(&hist, 10);
        assert_eq!(
            oracle.dsg_verdict,
            DsgVerdict::Acyclic,
            "case {case_idx}: SiloStrict produced DSG cycle: {:?}",
            oracle.dsg_cycle
        );
        assert_eq!(
            oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified,
            "case {case_idx}: Oracle A acyclic but Oracle B failed!"
        );
        assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
        assert!(!oracle.deadlock_detected);
        assert!(!oracle.snapshot_epoch_leak);
        assert!(!oracle.g1_violation);

        // Differential check: barrier DSG == materialized reference DSG
        let (ref_verdict, ref_topo, ref_cycle) = verify_dsg_materialized_reference(&hist);
        assert_eq!(oracle.dsg_verdict, ref_verdict);
        assert_eq!(oracle.topo_order, ref_topo);
        assert_eq!(oracle.dsg_cycle, ref_cycle);
        total_strict_runs += 1;
    }

    // 2. Differential barrier-vs-materialized check on cyclic defect runs (D1, D5, D6)
    for defect in [
        ProtocolMode::DefectValidateBeforeLock,
        ProtocolMode::DefectSnapshotReadsHead,
        ProtocolMode::DefectPublishReadsCurrentEpoch,
    ] {
        for case_idx in 0..80u32 {
            let mut store = Store::new(
                1,
                &[
                    seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
                    seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
                ],
                StoreLimits::default(),
                defect,
            )
            .unwrap();

            assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
            assert_eq!(store.begin("T2", 1), StepOutcome::Ok);
            let _ = store.read("T1", "A");
            let _ = store.read("T2", "B");
            let _ = store.write("T1", "B", &format!("t1_{case_idx}"));
            let _ = store.write("T2", "A", &format!("t2_{case_idx}"));

            let _ = store.commit_next_phase("T1", true);
            let _ = store.commit_next_phase("T2", true);
            if case_idx % 2 == 0 {
                let _ = store.advance_epoch();
                let _ = store.begin_snapshot("T_snap", 1);
                let _ = store.read("T_snap", "A");
            }
            let _ = store.commit_next_phase("T1", true);
            let _ = store.commit_next_phase("T2", true);
            let _ = store.commit_next_phase("T1", true);
            let _ = store.commit_next_phase("T2", true);
            if case_idx % 2 == 0 {
                let _ = store.read("T_snap", "B");
                let _ = store.commit("T_snap", true);
            }

            let hist = store.finish_trace();
            let oracle = verify_history(&hist, 10);
            let (ref_verdict, ref_topo, ref_cycle) = verify_dsg_materialized_reference(&hist);
            assert_eq!(oracle.dsg_verdict, ref_verdict);
            assert_eq!(oracle.topo_order, ref_topo);
            assert_eq!(oracle.dsg_cycle, ref_cycle);
            if oracle.dsg_verdict == DsgVerdict::Cycle {
                total_cyclic_defect_runs += 1;
            }
        }
    }

    assert_eq!(total_strict_runs, 300);
    assert!(
        total_cyclic_defect_runs > 0,
        "expected cyclic histories in defect differential check"
    );

    // Sanity check empty-history Oracle A & Oracle B
    let empty_hist = silo_occ_kernel::ExecutionHistory {
        initial_state: BTreeMap::new(),
        final_state: BTreeMap::new(),
        committed_txs: Vec::new(),
        aborted_txs: Vec::new(),
        version_order: BTreeMap::new(),
        wait_for_snapshots: Vec::new(),
    };
    let rep = verify_history(&empty_hist, 10);
    assert_eq!(rep.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(rep.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(rep.valid_serial_orders, vec![Vec::<Rc<str>>::new()]);
}

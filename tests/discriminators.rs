use std::collections::BTreeMap;

use silo_occ_kernel::{
    decode_trace_spec, parse_json_bytes, report_to_json_value, run_self_check, run_trace,
    write_canonical_json, DsgVerdict, JsonValue, ProtocolMode, SerialEquivVerdict, TidOrderVerdict,
    HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES,
};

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
fn all_six_red_green_discriminators_flip_on_identical_traces() {
    let raw = std::fs::read("tests/fixtures.json").expect("read tests/fixtures.json");
    let doc = parse_json_bytes(&raw, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
        .expect("parse fixtures.json");
    let fixtures = doc
        .get("fixtures")
        .and_then(|v| v.as_array())
        .expect("fixtures array");

    let by_id: BTreeMap<&str, &JsonValue> = fixtures
        .iter()
        .map(|f| (f.get("id").and_then(|v| v.as_str()).unwrap(), f))
        .collect();

    let pairs = [
        (
            "D1",
            "F02_write_skew_strict",
            "F02R_write_skew_defect_validate_before_lock",
            ProtocolMode::DefectValidateBeforeLock,
        ),
        (
            "D2",
            "F03_deadlock_free_sorted_locks_strict",
            "F03R_unsorted_locks_deadlock_defect",
            ProtocolMode::DefectUnsortedWriteLocks,
        ),
        (
            "D3",
            "F01_lost_update_strict",
            "F01R_lost_update_defect_skip_self_locked_tid",
            ProtocolMode::DefectSkipSelfLockedTidCheck,
        ),
        (
            "D4",
            "F05_multi_worker_causal_tid_strict",
            "F05R_ignore_read_set_tid_defect",
            ProtocolMode::DefectIgnoreReadSetInCommitTid,
        ),
        (
            "D5",
            "F04_cross_epoch_snapshot_strict",
            "F04R_snapshot_reads_head_defect",
            ProtocolMode::DefectSnapshotReadsHead,
        ),
        (
            "D6",
            "F09_epoch_advance_during_commit_strict",
            "F09R_publish_reads_current_epoch_defect",
            ProtocolMode::DefectPublishReadsCurrentEpoch,
        ),
    ];

    for (disc_id, green_id, red_id, defect_mode) in pairs {
        let green_fx = by_id[green_id];
        let red_fx = by_id[red_id];

        assert_eq!(
            red_fx.get("discriminator_id").and_then(|v| v.as_str()),
            Some(disc_id)
        );
        assert_eq!(
            green_fx.get("paired_with").and_then(|v| v.as_str()),
            Some(red_id)
        );
        assert_eq!(
            red_fx.get("paired_with").and_then(|v| v.as_str()),
            Some(green_id)
        );

        // Identical trace inputs!
        assert_eq!(
            green_fx.get("initial_epoch"),
            red_fx.get("initial_epoch"),
            "{disc_id}: initial_epoch differs"
        );
        assert_eq!(
            green_fx.get("initial_records"),
            red_fx.get("initial_records"),
            "{disc_id}: initial_records differ"
        );
        assert_eq!(
            green_fx.get("commands"),
            red_fx.get("commands"),
            "{disc_id}: commands differ"
        );

        let mut green_bytes = Vec::new();
        write_canonical_json(green_fx, &mut green_bytes).unwrap();

        // Run GREEN under SiloStrict
        let green_spec = decode_trace_spec(&green_bytes, Some(ProtocolMode::SiloStrict)).unwrap();
        let green_report = run_trace(&green_spec).unwrap();
        assert_eq!(green_report.cli_exit_code, 0, "{disc_id} green failed");
        assert_eq!(green_report.oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(
            green_report.oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified
        );
        assert_eq!(green_report.oracle.tid_order_verdict, TidOrderVerdict::Pass);
        assert!(!green_report.oracle.deadlock_detected);
        assert!(!green_report.oracle.snapshot_epoch_leak);
        check_subset(
            &report_to_json_value(&green_report),
            green_fx.get("expected").unwrap(),
            green_id,
        );

        // Run RED on the EXACT SAME trace bytes under defect_mode
        let red_spec = decode_trace_spec(&green_bytes, Some(defect_mode)).unwrap();
        let red_report = run_trace(&red_spec).unwrap();
        assert_eq!(red_report.cli_exit_code, 1, "{disc_id} red did not fail");
        assert_eq!(red_report.held_locks_after, 0, "{disc_id} leaked locks");
        assert_eq!(
            red_report.placeholder_count_after, 0,
            "{disc_id} leaked placeholders"
        );
        check_subset(
            &report_to_json_value(&red_report),
            red_fx.get("expected").unwrap(),
            red_id,
        );
    }
}

#[test]
fn built_in_self_check_passes() {
    let report = run_self_check();
    assert!(report.passed, "self-check failed: {:?}", report.cases);
    assert!(report.cases.len() >= 11);
    assert!(report
        .cases
        .iter()
        .any(|c| c.name == "D7_range_phantom_skip_node_validation" && c.passed));
    assert!(report
        .cases
        .iter()
        .any(|c| c.name == "D8_unsafe_gc_ignores_active_snapshot" && c.passed));
    assert!(report
        .cases
        .iter()
        .any(|c| c.name == "SSER_stale_read_realtime_violation_detected" && c.passed));
}

#[cfg(feature = "mutants")]
mod mutant_proofs {
    use std::rc::Rc;

    use silo_occ_kernel::mutants::{
        checked_next_in_epoch_unchecked_carry, run_trace_with_mutant,
        verify_history_without_epoch_out, CodeMutant,
    };
    use silo_occ_kernel::{
        run_trace, DsgVerdict, ProtocolMode, SeedRecord, SerialEquivVerdict, Store, StoreError,
        StoreLimits, TidVersion, TidWord, TraceCommand, TraceLimits, TraceSpec, SEQ_MAX,
    };

    fn seed(key: &str, value: Option<&str>, tid: TidWord) -> SeedRecord {
        SeedRecord {
            key: Rc::from(key),
            value: value.map(Rc::from),
            tid,
        }
    }

    #[test]
    fn m1_unchecked_tid_seq_carry_is_caught() {
        let at_max = TidVersion::try_new(1, SEQ_MAX).unwrap();
        assert_eq!(
            TidVersion::checked_next_in_epoch(Some(at_max), None, None, 1),
            Err(StoreError::TidSeqOverflow { epoch: 1 })
        );
        let mutated = checked_next_in_epoch_unchecked_carry(Some(at_max), None, None, 1);
        assert_eq!(
            mutated.epoch(),
            2,
            "M1 mutant must silently carry SEQ_MAX+1 into epoch 2"
        );
        assert_eq!(mutated.seq(), 0);
    }

    #[test]
    fn m2_disabling_f1_snapshot_below_seed_epoch_causes_certificate_mismatch() {
        let ep1 = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
        let spec = TraceSpec {
            id: Some("m2_f1_mutant".to_string()),
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![seed("A", Some("v1"), ep1)],
            commands: vec![
                TraceCommand::BeginSnapshot {
                    tx: Rc::from("T_snap"),
                    snapshot_epoch: 0,
                },
                TraceCommand::Read {
                    tx: Rc::from("T_snap"),
                    key: Rc::from("A"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T_snap"),
                    if_active: false,
                },
            ],
        };

        let green = run_trace(&spec).unwrap();
        assert_eq!(green.cli_exit_code, 0);
        assert_eq!(
            green.oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified
        );

        let red = run_trace_with_mutant(&spec, CodeMutant::AllowSnapshotBelowSeedEpoch).unwrap();
        assert_eq!(red.cli_exit_code, 1);
        assert_eq!(red.oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(
            red.oracle.serial_equiv_verdict,
            SerialEquivVerdict::CertificateMismatch
        );
    }

    #[test]
    fn m3_non_atomic_phase3_history_check_causes_partial_publish() {
        let mut limits = TraceLimits::default();
        limits.store.max_history_per_key = 1;
        let spec = TraceSpec {
            id: Some("m3_partial_history".to_string()),
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits,
            initial_epoch: 1,
            initial_records: vec![
                seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
                seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                // Fill B's 1-slot history in epoch 1 (A still has 0 history)
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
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
                // T2 writes BOTH A and B in epoch 2: A fits, B overflows max_history_per_key=1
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
            ],
        };

        let green = run_trace(&spec).unwrap();
        assert_eq!(green.final_state.get("A").map(|v| v.as_ref()), Some("a0"));
        assert_eq!(green.final_state.get("B").map(|v| v.as_ref()), Some("b1"));

        let red = run_trace_with_mutant(&spec, CodeMutant::NonAtomicPhase3HistoryCheck).unwrap();
        assert_eq!(
            red.final_state.get("A").map(|v| v.as_ref()),
            Some("a2"),
            "M3 mutant must expose partial publish of A before B fails"
        );
        assert_eq!(red.final_state.get("B").map(|v| v.as_ref()), Some("b1"));
    }

    #[test]
    fn m4_negative_read_allocating_slot_inflates_table() {
        let spec = TraceSpec {
            id: Some("m4_neg_read_alloc".to_string()),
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
                    key: Rc::from("MISSING_KEY"),
                },
                TraceCommand::Commit {
                    tx: Rc::from("T1"),
                    if_active: false,
                },
            ],
        };

        let green = run_trace(&spec).unwrap();
        assert_eq!(green.store_slot_count, 0);

        let red = run_trace_with_mutant(&spec, CodeMutant::NegativeReadAllocatesSlot).unwrap();
        assert_eq!(
            red.store_slot_count, 1,
            "M4 mutant must illegally allocate a slot on absent-key read"
        );
    }

    #[test]
    fn m5_omitting_epoch_out_barriers_misses_snap_edge_cycle() {
        // Construct a history where T_snap(epoch=1) reads K written by T_w2(epoch=2) via D5,
        // with NO rw edge from T_snap -> T_w2, so the ONLY cycle path T_snap -> T_w2 is
        // the implicit EpochOut snap edge (T_snap --snap--> T_w2 --wr(K)--> T_snap).
        let mut store = Store::new(
            1,
            &[seed("K", Some("k0"), TidWord::GENESIS_PRESENT)],
            StoreLimits::default(),
            ProtocolMode::DefectSnapshotReadsHead,
        )
        .unwrap();
        store.advance_epoch();
        store.begin("T_w2", 0);
        store.write("T_w2", "K", "k2");
        store.commit("T_w2", false);
        store.begin_snapshot("T_snap", 1);
        store.read("T_snap", "K");
        store.commit("T_snap", false);
        let hist = store.finish_trace();

        let green_oracle = silo_occ_kernel::verify_history(&hist, 10);
        assert_eq!(green_oracle.dsg_verdict, DsgVerdict::Cycle);

        let red_oracle = verify_history_without_epoch_out(&hist, 10);
        assert_eq!(
            red_oracle.dsg_verdict,
            DsgVerdict::Acyclic,
            "M5 mutant omitting EpochOut barriers must miss the snap-only cycle"
        );
    }

    #[test]
    fn m6_skipping_split_node_version_bump_escapes_right_sibling_phantom() {
        let spec = TraceSpec {
            id: Some("m6_split_bump_mutant".to_string()),
            description: None,
            protocol_mode: ProtocolMode::SiloStrict,
            limits: TraceLimits::default(),
            initial_epoch: 1,
            initial_records: vec![
                seed("A0", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K00", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K01", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K02", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K03", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K04", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K05", Some("0"), TidWord::GENESIS_PRESENT),
                seed("K06", Some("0"), TidWord::GENESIS_PRESENT),
            ],
            commands: vec![
                TraceCommand::Begin {
                    tx: Rc::from("T1"),
                    worker_id: 0,
                },
                TraceCommand::Scan {
                    tx: Rc::from("T1"),
                    low: Rc::from("K08"),
                    high: Rc::from("K12"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T1"),
                    key: Rc::from("A0"),
                    value: Rc::from("1"),
                },
                TraceCommand::Begin {
                    tx: Rc::from("T2"),
                    worker_id: 1,
                },
                TraceCommand::Read {
                    tx: Rc::from("T2"),
                    key: Rc::from("A0"),
                },
                TraceCommand::Write {
                    tx: Rc::from("T2"),
                    key: Rc::from("K09"),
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
        };

        let green = run_trace(&spec).unwrap();
        assert_eq!(green.cli_exit_code, 0);
        assert_eq!(green.oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(
            green.oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified
        );
        assert_eq!(green.aborted.len(), 1);
        assert!(matches!(
            green.aborted[0].reason,
            silo_occ_kernel::AbortReason::RangeNodeVersionChanged { .. }
        ));

        let red = run_trace_with_mutant(&spec, CodeMutant::SkipSplitNodeVersionBump).unwrap();
        assert_eq!(red.cli_exit_code, 1);
        assert_eq!(red.oracle.dsg_verdict, DsgVerdict::Cycle);
        assert_eq!(
            red.oracle.dsg_cycle.as_deref(),
            Some(
                &[
                    "T1 --rw(K09)--> T2".to_string(),
                    "T2 --rw(A0)--> T1".to_string(),
                ][..]
            )
        );
        assert_eq!(
            red.oracle.serial_equiv_verdict,
            SerialEquivVerdict::NonSerializable
        );
    }

    #[test]
    fn m7_gc_ignoring_active_snapshots_triggers_g1_and_cycle() {
        let spec = TraceSpec {
            id: Some("m7_unsafe_gc_mutant".to_string()),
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
        };

        let green = run_trace(&spec).unwrap();
        assert_eq!(green.cli_exit_code, 0);
        assert!(!green.oracle.g1_violation);
        assert_eq!(green.oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(
            green.oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified
        );

        let red = run_trace_with_mutant(&spec, CodeMutant::GcIgnoresActiveSnapshots).unwrap();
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
    }
}

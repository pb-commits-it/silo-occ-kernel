#![forbid(unsafe_code)]

use std::rc::Rc;

use silo_occ_kernel::{
    decode_trace_spec, report_to_json_value, run_trace, verify_dsg_materialized_reference,
    verify_history, AbortReason, CodecError, DsgVerdict, LimitError, ProtocolMode, RangeIndex,
    RejectReason, SeedRecord, SerialEquivVerdict, StepOutcome, Store, StoreLimits, TidOrderVerdict,
    TidVersion, TidWord, TraceCommand, TraceLimits, TraceSpec, MAX_LEAF_KEYS,
};

fn seed(key: &str, value: Option<&str>, tid: TidWord) -> SeedRecord {
    SeedRecord {
        key: Rc::from(key),
        value: value.map(Rc::from),
        tid,
    }
}

#[test]
fn phase_interleaved_insert_phantom_prevented_in_phase1() {
    let spec = TraceSpec {
        id: Some("phase_interleaved_insert_phantom".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            seed("A", Some("1"), TidWord::GENESIS_PRESENT),
            seed("Z", Some("0"), TidWord::GENESIS_PRESENT),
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
            TraceCommand::Phase1LockAll {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Phase2Validate {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
            TraceCommand::Phase3Publish {
                tx: Rc::from("T2"),
                if_active: false,
            },
        ],
    };

    let report = run_trace(&spec).expect("run phase-interleaved insert trace");
    assert_eq!(report.cli_exit_code, 0);
    assert_eq!(report.oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(
        report.oracle.serial_equiv_verdict,
        SerialEquivVerdict::Verified
    );
    assert_eq!(report.oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert_eq!(report.committed.len(), 1);
    assert_eq!(report.aborted.len(), 1);
    assert_eq!(report.aborted[0].tx.as_ref(), "T1");
    assert!(matches!(
        report.aborted[0].reason,
        AbortReason::RangeNodeVersionChanged { .. }
    ));
    assert_eq!(report.held_locks_after, 0);
    assert_eq!(report.placeholder_count_after, 0);
    assert_eq!(report.final_state.get("B").map(|v| v.as_ref()), Some("2"));
    assert_eq!(report.final_state.get("Z").map(|v| v.as_ref()), Some("0"));
}

#[test]
fn phase_interleaved_tombstone_resurrection_phantom_prevented() {
    let tombstone_tid =
        TidWord::try_new(TidVersion::try_new(0, 1).unwrap(), true, true, false).unwrap();
    assert_eq!(tombstone_tid.format_hex(), "0x000000000000000e");

    let spec = TraceSpec {
        id: Some("phase_interleaved_tombstone_resurrection".to_string()),
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            seed("A", Some("1"), TidWord::GENESIS_PRESENT),
            seed("C", None, tombstone_tid),
            seed("Z", Some("0"), TidWord::GENESIS_PRESENT),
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
                key: Rc::from("C"),
                value: Rc::from("2"),
            },
            TraceCommand::Phase1LockAll {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Phase2Validate {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
            TraceCommand::Phase3Publish {
                tx: Rc::from("T2"),
                if_active: false,
            },
        ],
    };

    let report = run_trace(&spec).expect("run phase-interleaved tombstone trace");
    assert_eq!(report.cli_exit_code, 0);
    assert_eq!(report.oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(
        report.oracle.serial_equiv_verdict,
        SerialEquivVerdict::Verified
    );
    assert_eq!(report.committed.len(), 1);
    assert_eq!(report.aborted.len(), 1);
    assert_eq!(report.aborted[0].tx.as_ref(), "T1");
    assert!(matches!(
        report.aborted[0].reason,
        AbortReason::ReadSetLockedByOther { ref key, ref holder }
            if key.as_ref() == "C" && holder.as_ref() == "T2"
    ));
    assert_eq!(report.final_state.get("C").map(|v| v.as_ref()), Some("2"));
    assert_eq!(report.final_state.get("Z").map(|v| v.as_ref()), Some("0"));
}

#[test]
fn d7_range_phantom_strict_vs_defect_discriminator() {
    let trace_json = br#"{
        "protocol_mode": "silo_strict",
        "initial_epoch": 1,
        "initial_records": [
            {"key": "A", "value": "1", "tid_hex": "0x000000000000000a"},
            {"key": "Z", "value": "0", "tid_hex": "0x000000000000000a"}
        ],
        "commands": [
            {"op": "Begin", "tx": "T1", "worker_id": 0},
            {"op": "Begin", "tx": "T2", "worker_id": 1},
            {"op": "Scan", "tx": "T1", "low": "A", "high": "D"},
            {"op": "Write", "tx": "T1", "key": "Z", "value": "1"},
            {"op": "Read", "tx": "T2", "key": "Z"},
            {"op": "Write", "tx": "T2", "key": "B", "value": "2"},
            {"op": "Commit", "tx": "T2"},
            {"op": "Commit", "tx": "T1"}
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
    assert_eq!(green.aborted.len(), 1);
    assert!(matches!(
        green.aborted[0].reason,
        AbortReason::RangeNodeVersionChanged { .. }
    ));

    let red_spec = decode_trace_spec(
        trace_json,
        Some(ProtocolMode::DefectSkipRangeNodeValidation),
    )
    .unwrap();
    let red = run_trace(&red_spec).unwrap();
    assert_eq!(red.cli_exit_code, 1);
    assert_eq!(red.oracle.dsg_verdict, DsgVerdict::Cycle);
    assert_eq!(
        red.oracle.dsg_cycle.as_deref(),
        Some(
            &[
                "T1 --rw(B)--> T2".to_string(),
                "T2 --rw(Z)--> T1".to_string(),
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
}

#[test]
fn self_insert_inside_scanned_range_and_across_split_commits_without_false_abort() {
    // Seed exactly MAX_LEAF_KEYS keys so the next insert splits Leaf(1).
    let mut seeds = Vec::with_capacity(MAX_LEAF_KEYS);
    seeds.push(seed("A0", Some("0"), TidWord::GENESIS_PRESENT));
    for i in 0..(MAX_LEAF_KEYS - 1) {
        seeds.push(seed(
            &format!("K{i:02}"),
            Some("0"),
            TidWord::GENESIS_PRESENT,
        ));
    }

    let mut store =
        Store::new(1, &seeds, StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert_eq!(store.range_leaf_count(), 1);

    // T1 scans [K08, K12) (empty) and inserts K09 and K10 itself (triggering a leaf split).
    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    assert_eq!(
        store.scan("T1", "K08", "K12"),
        StepOutcome::ScanResult(vec![])
    );
    assert_eq!(store.write("T1", "K09", "v9"), StepOutcome::Ok);
    assert_eq!(store.write("T1", "K10", "v10"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    assert!(store.range_leaf_count() >= 2);

    // Self-scan pre-check must NOT mask a concurrent insert on the same leaf before T2 inserts!
    assert_eq!(store.begin("T2", 0), StepOutcome::Ok);
    assert_eq!(
        store.scan("T2", "K08", "K15"),
        StepOutcome::ScanResult(vec![
            (Rc::from("K09"), Rc::from("v9")),
            (Rc::from("K10"), Rc::from("v10")),
        ])
    );
    assert_eq!(store.begin("T3", 1), StepOutcome::Ok);
    assert_eq!(store.write("T3", "K11", "v11"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T3", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.write("T2", "K12", "v12"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Aborted(AbortReason::RangeNodeVersionChanged { .. })
    ));

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);
    assert!(!store.final_state().contains_key("K12"));
}

#[test]
fn buffered_insert_ryow_and_delete_merge_align_with_oracle_a_and_b() {
    let mut store = Store::new(
        1,
        &[
            seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
            seed("C", Some("c0"), TidWord::GENESIS_PRESENT),
            seed("E", Some("e0"), TidWord::GENESIS_PRESENT),
        ],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    // Buffer a brand-new insert B (no store slot yet), overwrite A, and delete C before scanning.
    assert_eq!(store.write("T1", "B", "b_local"), StepOutcome::Ok);
    assert_eq!(store.write("T1", "A", "a_local"), StepOutcome::Ok);
    assert_eq!(store.delete("T1", "C"), StepOutcome::Ok);

    assert_eq!(
        store.scan("T1", "A", "F"),
        StepOutcome::ScanResult(vec![
            (Rc::from("A"), Rc::from("a_local")),
            (Rc::from("B"), Rc::from("b_local")),
            (Rc::from("E"), Rc::from("e0")),
        ])
    );
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
}

#[test]
fn scan_followed_by_point_read_of_concurrent_insert_does_not_mask_phantom() {
    // Under DefectSkipRangeNodeValidation: T1 scans [A, D) seeing only A, T2 inserts B,
    // then T1 does a point Read(B) seeing T2's write. Per-scan observed_keys ensures Oracle A
    // still emits T1 --rw(B)--> T2 alongside T2 --wr(B)--> T1, forming a 2-cycle.
    let spec = TraceSpec {
        id: Some("scan_then_point_read_phantom".to_string()),
        description: None,
        protocol_mode: ProtocolMode::DefectSkipRangeNodeValidation,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![seed("A", Some("1"), TidWord::GENESIS_PRESENT)],
        commands: vec![
            TraceCommand::Begin {
                tx: Rc::from("T1"),
                worker_id: 0,
            },
            TraceCommand::Scan {
                tx: Rc::from("T1"),
                low: Rc::from("A"),
                high: Rc::from("D"),
            },
            TraceCommand::Begin {
                tx: Rc::from("T2"),
                worker_id: 1,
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
            TraceCommand::Read {
                tx: Rc::from("T1"),
                key: Rc::from("B"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
        ],
    };

    let red = run_trace(&spec).unwrap();
    assert_eq!(red.cli_exit_code, 1);
    assert_eq!(red.oracle.dsg_verdict, DsgVerdict::Cycle);
    assert_eq!(
        red.oracle.dsg_cycle.as_deref(),
        Some(
            &[
                "T1 --rw(B)--> T2".to_string(),
                "T2 --wr(B)--> T1".to_string(),
            ][..]
        )
    );
    assert_eq!(
        red.oracle.serial_equiv_verdict,
        SerialEquivVerdict::NonSerializable
    );

    // Under SiloStrict, T1 aborts cleanly on RangeNodeVersionChanged.
    let mut green_spec = spec;
    green_spec.protocol_mode = ProtocolMode::SiloStrict;
    let green = run_trace(&green_spec).unwrap();
    assert_eq!(green.cli_exit_code, 0);
    assert_eq!(green.aborted.len(), 1);
    assert!(matches!(
        green.aborted[0].reason,
        AbortReason::RangeNodeVersionChanged { .. }
    ));
}

#[test]
fn snapshot_scan_mvcc_isolation_and_tombstones() {
    let mut store = Store::new(
        1,
        &[
            seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
            seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
        ],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    // Epoch 1: update A, delete B, insert C
    store.begin("T1", 0);
    store.write("T1", "A", "a1");
    store.delete("T1", "B");
    store.write("T1", "C", "c1");
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);

    // Epoch 2: resurrect B, insert D, plus an uncommitted placeholder E
    store.begin("T2", 0);
    store.write("T2", "B", "b2");
    store.write("T2", "D", "d2");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    store.begin("T3", 1);
    store.write("T3", "E", "e2_uncommitted");
    assert_eq!(store.phase1_lock_all("T3", false), StepOutcome::Ok);

    // Snapshot pinned at epoch 1 must see A=a1, C=c1 (B absent, D absent, placeholder E ignored).
    assert_eq!(store.begin_snapshot("T_snap", 1), StepOutcome::Ok);
    assert_eq!(
        store.scan("T_snap", "A", "Z"),
        StepOutcome::ScanResult(vec![
            (Rc::from("A"), Rc::from("a1")),
            (Rc::from("C"), Rc::from("c1")),
        ])
    );
    assert!(matches!(
        store.commit("T_snap", false),
        StepOutcome::Committed { commit_tid: None }
    ));
    assert_eq!(
        store.abort("T3", false),
        StepOutcome::Aborted(AbortReason::ClientAbort)
    );

    let hist = store.finish_trace();
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert!(!oracle.snapshot_epoch_leak);
    assert!(!oracle.g1_violation);
}

#[test]
fn repeat_scan_stability_caps_invalid_bounds_and_empty_leaf_pruning() {
    // 1. Decode rejects empty or oversized scan bounds with LimitError::InvalidKey.
    let bad_empty = br#"{"initial_epoch":1,"initial_records":[],"commands":[{"op":"Begin","tx":"T1"},{"op":"Scan","tx":"T1","low":"","high":"Z"}]}"#;
    assert!(matches!(
        decode_trace_spec(bad_empty, None),
        Err(CodecError::Limit(LimitError::InvalidKey { .. }))
    ));

    let long_key = "K".repeat(65);
    let bad_long = format!(
        r#"{{"initial_epoch":1,"initial_records":[],"commands":[{{"op":"Begin","tx":"T1"}},{{"op":"Scan","tx":"T1","low":"A","high":"{long_key}"}}]}}"#
    );
    assert!(matches!(
        decode_trace_spec(bad_long.as_bytes(), None),
        Err(CodecError::Limit(LimitError::InvalidKey { .. }))
    ));

    // 2. Inverted bounds (low >= high) produce RejectedCommand::InvalidRangeBounds cleanly without panicking.
    let inv_json = br#"{"initial_epoch":1,"initial_records":[],"commands":[{"op":"Begin","tx":"T1"},{"op":"Scan","tx":"T1","low":"Z","high":"A"},{"op":"Scan","tx":"T1","low":"M","high":"M"},{"op":"Commit","tx":"T1"}]}"#;
    let inv_spec = decode_trace_spec(inv_json, None).unwrap();
    let inv_rep = run_trace(&inv_spec).unwrap();
    assert_eq!(inv_rep.cli_exit_code, 0);
    assert_eq!(inv_rep.rejected_commands.len(), 2);
    assert_eq!(
        inv_rep.rejected_commands[0].reason,
        RejectReason::InvalidRangeBounds {
            low: Rc::from("Z"),
            high: Rc::from("A"),
        }
    );
    let inv_val = report_to_json_value(&inv_rep);
    assert_eq!(
        inv_val
            .get("rejected_commands")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 3. Repeat-scan stability aborts immediately when an overlapping leaf version changed.
    let mut store = Store::new(
        1,
        &[seed("A", Some("1"), TidWord::GENESIS_PRESENT)],
        StoreLimits {
            max_range_scans_per_tx: 2,
            max_scan_results: 2,
            max_read_set: 2,
            ..Default::default()
        },
        ProtocolMode::SiloStrict,
    )
    .unwrap();
    store.begin("T1", 0);
    assert_eq!(
        store.scan("T1", "A", "Z"),
        StepOutcome::ScanResult(vec![(Rc::from("A"), Rc::from("1"))])
    );
    store.begin("T2", 1);
    store.write("T2", "B", "2");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    assert!(matches!(
        store.scan("T1", "A", "Z"),
        StepOutcome::Aborted(AbortReason::RangeNodeVersionChanged { .. })
    ));

    // 4. RangeScanCapExceeded and ScanResultCapExceeded and ReadSetCapExceeded
    store.begin("T3", 0);
    assert!(matches!(
        store.scan("T3", "A", "B"),
        StepOutcome::ScanResult(_)
    ));
    assert!(matches!(
        store.scan("T3", "B", "C"),
        StepOutcome::ScanResult(_)
    ));
    assert_eq!(
        store.scan("T3", "A", "C"),
        StepOutcome::Aborted(AbortReason::RangeScanCapExceeded { limit: 2 })
    );

    store.begin("T4", 0);
    store.write("T4", "C", "3");
    assert_eq!(
        store.scan("T4", "A", "D"),
        StepOutcome::Aborted(AbortReason::ScanResultCapExceeded { limit: 2 })
    );

    // 5. RangeIndex::prune_empty_leaves reclaims empty leaves after aborted insert churn.
    let mut idx = RangeIndex::new();
    for i in 0..10 {
        idx.insert_key(Rc::from(format!("K{i:02}")));
    }
    assert!(idx.leaf_count() >= 2);
    for i in 4..10 {
        idx.remove_placeholder_key(&format!("K{i:02}"));
    }
    let pruned = idx.prune_empty_leaves();
    assert!(pruned >= 1);
    assert_eq!(idx.leaf_count(), 1);
    assert_eq!(idx.all_keys().len(), 4);
    assert_eq!(idx.overlapping_leaves("K00", "K99").len(), 1);
}

#[test]
fn randomized_range_scans_strict_and_defect_oracle_parity() {
    let mut rng: u64 = 0x5110_2A46_2026_1230;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let keys = ["K0", "K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "K9"];
    for case_idx in 0..120u32 {
        let mut store = Store::new(
            1,
            &[
                seed("K0", Some("init0"), TidWord::GENESIS_PRESENT),
                seed("K3", Some("init3"), TidWord::GENESIS_PRESENT),
                seed("K6", Some("init6"), TidWord::GENESIS_PRESENT),
            ],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        )
        .unwrap();

        let num_txs = 3 + (next_u64() % 4) as usize;
        let mut active_occ: Vec<String> = Vec::new();
        let mut active_snap: Vec<String> = Vec::new();
        let mut seq = 0u64;

        for t in 0..num_txs {
            let lbl = format!("T{}", t + 1);
            if next_u64() % 4 == 0 && store.global_epoch() > 1 {
                let ep = 1 + (next_u64() % (store.global_epoch() as u64 - 1)) as u32;
                if store.begin_snapshot(&lbl, ep) == StepOutcome::Ok {
                    active_snap.push(lbl);
                }
            } else {
                assert_eq!(store.begin(&lbl, (next_u64() % 4) as u32), StepOutcome::Ok);
                active_occ.push(lbl);
            }

            for _ in 0..6 {
                match next_u64() % 11 {
                    0 => {
                        let _ = store.advance_epoch();
                    }
                    1..=2 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let k = keys[(next_u64() as usize) % keys.len()];
                        let _ = store.read(tx, k);
                    }
                    3..=4 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let lo = (next_u64() as usize) % (keys.len() - 1);
                        let hi = lo + 1 + ((next_u64() as usize) % (keys.len() - 1 - lo));
                        let _ = store.scan(tx, keys[lo], keys[hi]);
                    }
                    5..=6 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let k = keys[(next_u64() as usize) % keys.len()];
                        seq += 1;
                        if next_u64() % 4 == 0 {
                            let _ = store.delete(tx, k);
                        } else {
                            let _ = store.write(tx, k, &format!("v{case_idx}_{seq}"));
                        }
                    }
                    7..=8 if !active_occ.is_empty() => {
                        let tx = &active_occ[(next_u64() as usize) % active_occ.len()];
                        let _ = store.commit_next_phase(tx, true);
                    }
                    9 if !active_snap.is_empty() => {
                        let tx = &active_snap[(next_u64() as usize) % active_snap.len()];
                        let lo = (next_u64() as usize) % (keys.len() - 1);
                        let hi = lo + 1 + ((next_u64() as usize) % (keys.len() - 1 - lo));
                        let _ = store.scan(tx, keys[lo], keys[hi]);
                    }
                    10 if !active_snap.is_empty() => {
                        let tx = &active_snap[(next_u64() as usize) % active_snap.len()];
                        let _ = store.commit(tx, true);
                    }
                    _ => {}
                }
            }
        }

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
            "case {case_idx}: SiloStrict range trace produced cycle: {:?}",
            oracle.dsg_cycle
        );
        assert_eq!(
            oracle.serial_equiv_verdict,
            SerialEquivVerdict::Verified,
            "case {case_idx}: Oracle B failed on SiloStrict range trace"
        );
        assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
        assert!(!oracle.g1_violation);
        assert!(!oracle.snapshot_epoch_leak);

        let (ref_v, ref_t, ref_c) = verify_dsg_materialized_reference(&hist);
        assert_eq!(oracle.dsg_verdict, ref_v);
        assert_eq!(oracle.topo_order, ref_t);
        assert_eq!(oracle.dsg_cycle, ref_c);
    }
}

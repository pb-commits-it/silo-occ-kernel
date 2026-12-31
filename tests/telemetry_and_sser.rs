#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::rc::Rc;

use silo_occ_kernel::{
    analyze_conflict_graph, run_trace, verify_history, verify_strict_serializability,
    verify_strict_serializability_materialized_reference, write_canonical_report, AbortCategory,
    AtomicTelemetry, BackoffPolicy, BenchLatencySummary, CommittedTxRecord, CommittedVersion,
    DsgVerdict, ExecutionHistory, OccStrictSerialVerdict, ProtocolMode, ReadObservation,
    RealTimeInterval, SeedRecord, SerialEquivVerdict, TidVersion, TidWord, TraceCommand,
    TraceLimits, TraceSpec, TxId, WriteRecord,
};

fn build_stale_read_history(t2_rt: Option<RealTimeInterval>) -> ExecutionHistory {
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

    ExecutionHistory {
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
                real_time: t2_rt,
            },
        ],
        aborted_txs: Vec::new(),
        version_order,
        wait_for_snapshots: Vec::new(),
    }
}

#[test]
fn stale_read_realtime_violation_and_missing_metadata_fail_closed() {
    // 1. Stale read after T1 completed: serializable (T2 -> T1) yet NOT strictly serializable!
    let stale = build_stale_read_history(Some(RealTimeInterval {
        invoke_seq: 3,
        complete_seq: 4,
    }));
    let oracle = verify_history(&stale, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.strict_serial_verdict, OccStrictSerialVerdict::Cycle);

    let sser = verify_strict_serializability(&stale);
    assert_eq!(sser.verdict, OccStrictSerialVerdict::Cycle);
    assert_eq!(
        sser.cycle.as_deref(),
        Some(&["T1 --rt--> T2".to_string(), "T2 --rw(A)--> T1".to_string(),][..])
    );
    let ref_sser = verify_strict_serializability_materialized_reference(&stale);
    assert_eq!(sser.verdict, ref_sser.verdict);
    assert_eq!(sser.cycle, ref_sser.cycle);

    // 2. Concurrent (overlapping) interval [2, 4] has NO rt edge -> Pass!
    let concurrent = build_stale_read_history(Some(RealTimeInterval {
        invoke_seq: 2,
        complete_seq: 4,
    }));
    let ok = verify_strict_serializability(&concurrent);
    assert_eq!(ok.verdict, OccStrictSerialVerdict::Pass);
    assert_eq!(ok.topo_order, vec![Rc::from("T2"), Rc::from("T1")]);

    // 3. Missing real_time metadata on an OCC record fails closed!
    let missing = build_stale_read_history(None);
    let miss_rep = verify_strict_serializability(&missing);
    assert_eq!(
        miss_rep.verdict,
        OccStrictSerialVerdict::MissingRealTimeMetadata
    );
    let miss_ref = verify_strict_serializability_materialized_reference(&missing);
    assert_eq!(
        miss_ref.verdict,
        OccStrictSerialVerdict::MissingRealTimeMetadata
    );

    // 4. Snapshot records with real_time: None are allowed (exempt from rt by design).
    let snap_only = ExecutionHistory {
        initial_state: BTreeMap::new(),
        final_state: BTreeMap::new(),
        committed_txs: vec![CommittedTxRecord {
            id: TxId(1),
            label: Rc::from("S1"),
            worker_id: None,
            snapshot_epoch: Some(1),
            commit_tid: None,
            delete_only: false,
            reads: Vec::new(),
            range_reads: Vec::new(),
            writes: Vec::new(),
            real_time: None,
        }],
        aborted_txs: Vec::new(),
        version_order: BTreeMap::new(),
        wait_for_snapshots: Vec::new(),
    };
    assert_eq!(
        verify_strict_serializability(&snap_only).verdict,
        OccStrictSerialVerdict::Pass
    );
}

#[test]
fn randomized_250_histories_barrier_vs_materialized_sser_exact_parity() {
    let mut rng: u64 = 0x5110_55E2_2026_1230;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let keys: [Rc<str>; 4] = [
        Rc::from("K0"),
        Rc::from("K1"),
        Rc::from("K2"),
        Rc::from("K3"),
    ];

    let mut acyclic_count = 0usize;
    let mut cyclic_count = 0usize;

    for case in 0..250u32 {
        let num_txs = 2 + (next_u64() % 10) as usize;
        let mut version_order: BTreeMap<Rc<str>, Vec<CommittedVersion>> = BTreeMap::new();
        for k in &keys {
            version_order.insert(
                Rc::clone(k),
                vec![CommittedVersion {
                    writer_tx: TxId::GENESIS,
                    tid: TidWord::GENESIS_PRESENT,
                    value: Some(Rc::from("v0")),
                }],
            );
        }

        let mut committed_txs = Vec::with_capacity(num_txs);
        let mut clock = 1u64;
        for i in 0..num_txs {
            let tx_id = TxId((i + 1) as u32);
            let is_snap = next_u64() % 5 == 0;
            let ep = 1 + (next_u64() % 3) as u32;

            let (reads, writes, commit_tid, snapshot_epoch, real_time) = if is_snap {
                let k = &keys[(next_u64() as usize) % keys.len()];
                let vs = &version_order[k];
                let vidx = (next_u64() as usize) % vs.len();
                let obs = ReadObservation {
                    key: Rc::clone(k),
                    observed_tid: vs[vidx].tid,
                    value: vs[vidx].value.clone(),
                    source_tx: vs[vidx].writer_tx,
                    version_idx: vidx,
                };
                (vec![obs], Vec::new(), None, Some(ep), None)
            } else {
                let mut tx_reads = Vec::new();
                let r_count = (next_u64() % 3) as usize;
                for _ in 0..r_count {
                    let k = &keys[(next_u64() as usize) % keys.len()];
                    let vs = &version_order[k];
                    let vidx = (next_u64() as usize) % vs.len();
                    tx_reads.push(ReadObservation {
                        key: Rc::clone(k),
                        observed_tid: vs[vidx].tid,
                        value: vs[vidx].value.clone(),
                        source_tx: vs[vidx].writer_tx,
                        version_idx: vidx,
                    });
                }
                let mut tx_writes = Vec::new();
                let tid = if next_u64() % 3 != 0 {
                    let k = &keys[(next_u64() as usize) % keys.len()];
                    let v = Rc::<str>::from(format!("v_{case}_{i}"));
                    let w_tid = TidWord::try_new(
                        TidVersion::try_new(ep, (i + 1) as u32).unwrap(),
                        false,
                        true,
                        false,
                    )
                    .unwrap();
                    version_order.get_mut(k).unwrap().push(CommittedVersion {
                        writer_tx: tx_id,
                        tid: w_tid,
                        value: Some(Rc::clone(&v)),
                    });
                    tx_writes.push(WriteRecord {
                        key: Rc::clone(k),
                        value: Some(v),
                    });
                    Some(w_tid)
                } else {
                    None
                };

                // Mix monotonic, overlapping, and deliberately inverted real-time intervals.
                let invoke = if case % 2 == 0 {
                    clock + (next_u64() % 3)
                } else {
                    1 + (next_u64() % 12)
                };
                let complete = invoke + 1 + (next_u64() % 4);
                clock = clock.max(invoke);

                (
                    tx_reads,
                    tx_writes,
                    tid,
                    None,
                    Some(RealTimeInterval {
                        invoke_seq: invoke,
                        complete_seq: complete,
                    }),
                )
            };

            committed_txs.push(CommittedTxRecord {
                id: tx_id,
                label: Rc::from(format!("T{}", i + 1)),
                worker_id: if is_snap { None } else { Some((i % 4) as u32) },
                snapshot_epoch,
                commit_tid,
                delete_only: false,
                reads,
                range_reads: Vec::new(),
                writes,
                real_time,
            });
        }

        let hist = ExecutionHistory {
            initial_state: BTreeMap::new(),
            final_state: BTreeMap::new(),
            committed_txs,
            aborted_txs: Vec::new(),
            version_order,
            wait_for_snapshots: Vec::new(),
        };

        let barrier = verify_strict_serializability(&hist);
        let reference = verify_strict_serializability_materialized_reference(&hist);

        assert_eq!(
            barrier.verdict, reference.verdict,
            "case {case}: verdict mismatch"
        );
        assert_eq!(
            barrier.topo_order, reference.topo_order,
            "case {case}: topo_order mismatch"
        );
        assert_eq!(
            barrier.cycle, reference.cycle,
            "case {case}: cycle mismatch"
        );
        assert!(barrier.rt_virtual_nodes <= num_txs);
        assert!(barrier.rt_barrier_edges <= 3 * num_txs);

        match barrier.verdict {
            OccStrictSerialVerdict::Pass => acyclic_count += 1,
            OccStrictSerialVerdict::Cycle => cyclic_count += 1,
            OccStrictSerialVerdict::MissingRealTimeMetadata => {
                panic!("unexpected MissingRealTimeMetadata")
            }
        }
    }

    assert!(
        acyclic_count > 30,
        "expected >30 acyclic histories, got {acyclic_count}"
    );
    assert!(
        cyclic_count > 30,
        "expected >30 cyclic histories, got {cyclic_count}"
    );
}

#[test]
fn conflict_graph_stats_edges_sccs_dag_path_and_top_keys() {
    // 1. Acyclic 3-tx chain: T1 writes A -> T2 reads A, reads B -> T3 writes B.
    let spec = TraceSpec {
        id: None,
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            SeedRecord {
                key: Rc::from("A"),
                value: Some(Rc::from("a0")),
                tid: TidWord::GENESIS_PRESENT,
            },
            SeedRecord {
                key: Rc::from("B"),
                value: Some(Rc::from("b0")),
                tid: TidWord::GENESIS_PRESENT,
            },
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
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
            TraceCommand::Begin {
                tx: Rc::from("T2"),
                worker_id: 1,
            },
            TraceCommand::Read {
                tx: Rc::from("T2"),
                key: Rc::from("A"),
            },
            TraceCommand::Read {
                tx: Rc::from("T2"),
                key: Rc::from("B"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T2"),
                if_active: false,
            },
            TraceCommand::Begin {
                tx: Rc::from("T3"),
                worker_id: 2,
            },
            TraceCommand::Write {
                tx: Rc::from("T3"),
                key: Rc::from("B"),
                value: Rc::from("b1"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T3"),
                if_active: false,
            },
        ],
    };

    let rep = run_trace(&spec).unwrap();
    assert_eq!(rep.cli_exit_code, 0);
    let stats = &rep.oracle.conflict_graph_stats;
    assert_eq!(stats.wr_edges, 2); // T1--wr(A)-->T2, T0--wr(B)-->T2
    assert_eq!(stats.ww_edges, 2); // T0--ww(A)-->T1, T0--ww(B)-->T3
    assert_eq!(stats.rw_edges, 1); // T2--rw(B)-->T3
    assert_eq!(stats.longest_dag_path, 2); // T1 -> T2 -> T3
    assert_eq!(stats.strongly_connected_components, 3);
    assert!(!stats.top_conflict_keys.is_empty());

    // 2. Cyclic stale-read history: T1 and T2 collapse into 1 SCC, longest_dag_path == 0.
    let stale = build_stale_read_history(Some(RealTimeInterval {
        invoke_seq: 3,
        complete_seq: 4,
    }));
    let cyc_stats = analyze_conflict_graph(&stale);
    assert_eq!(cyc_stats.strongly_connected_components, 1);
    assert_eq!(cyc_stats.longest_dag_path, 0);
    assert_eq!(cyc_stats.top_conflict_keys[0].0, "A");
}

/// Extracts top-level JSON object keys in exact emitted byte order without re-sorting.
fn extract_top_level_key_order(json: &str) -> Vec<String> {
    let bytes = json.as_bytes();
    assert_eq!(bytes[0], b'{');
    let mut keys = Vec::new();
    let mut i = 1usize;
    let mut depth = 1usize;
    let mut in_str = false;
    let mut esc = false;
    let mut expect_key = true;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if depth == 1 && expect_key && b == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            keys.push(json[start..i].to_string());
            expect_key = false;
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b',' if depth == 1 => expect_key = true,
            _ => {}
        }
        i += 1;
    }
    keys
}

#[test]
fn canonical_report_json_top_level_and_telemetry_keys_sorted_and_deterministic() {
    let spec = TraceSpec {
        id: None,
        description: None,
        protocol_mode: ProtocolMode::SiloStrict,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            SeedRecord {
                key: Rc::from("A"),
                value: Some(Rc::from("1")),
                tid: TidWord::GENESIS_PRESENT,
            },
            SeedRecord {
                key: Rc::from("B"),
                value: Some(Rc::from("1")),
                tid: TidWord::GENESIS_PRESENT,
            },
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
            TraceCommand::Read {
                tx: Rc::from("T1"),
                key: Rc::from("A"),
            },
            TraceCommand::Write {
                tx: Rc::from("T1"),
                key: Rc::from("B"),
                value: Rc::from("2"),
            },
            TraceCommand::Read {
                tx: Rc::from("T2"),
                key: Rc::from("B"),
            },
            TraceCommand::Write {
                tx: Rc::from("T2"),
                key: Rc::from("A"),
                value: Rc::from("2"),
            },
            TraceCommand::Commit {
                tx: Rc::from("T1"),
                if_active: false,
            },
            TraceCommand::Commit {
                tx: Rc::from("T2"),
                if_active: false,
            },
        ],
    };

    let rep1 = run_trace(&spec).unwrap();
    let rep2 = run_trace(&spec).unwrap();

    let mut buf1 = Vec::new();
    let mut buf2 = Vec::new();
    write_canonical_report(&rep1, &mut buf1).unwrap();
    write_canonical_report(&rep2, &mut buf2).unwrap();
    assert_eq!(
        buf1, buf2,
        "run-trace canonical JSON must be byte-identical"
    );

    let json_str = std::str::from_utf8(&buf1).unwrap();
    let top_keys = extract_top_level_key_order(json_str);
    let mut sorted = top_keys.clone();
    sorted.sort();
    assert_eq!(
        top_keys, sorted,
        "top-level JSON keys must be in strict ASCII alphabetical order"
    );

    // Check strict_serial_verdict and telemetry sit strictly between store_slot_count and tid_order_verdict.
    let idx_slot = top_keys
        .iter()
        .position(|k| k == "store_slot_count")
        .unwrap();
    assert_eq!(top_keys[idx_slot + 1], "strict_serial_verdict");
    assert_eq!(top_keys[idx_slot + 2], "telemetry");
    assert_eq!(top_keys[idx_slot + 3], "tid_order_verdict");

    // Check telemetry nested key order.
    let tel_start = json_str.find("\"telemetry\":{").unwrap() + "\"telemetry\":".len();
    let tel_keys = extract_top_level_key_order(&json_str[tel_start..]);
    let mut tel_sorted = tel_keys.clone();
    tel_sorted.sort();
    assert_eq!(tel_keys, tel_sorted);

    assert_eq!(rep1.telemetry.committed_write_occ, 1);
    assert_eq!(rep1.telemetry.aborted_total, 1);
    assert_eq!(
        rep1.telemetry.top_contended_keys,
        vec![("B".to_string(), 1)]
    );
}

#[test]
fn backoff_policy_saturation_nonzero_seed_and_contention_scaling() {
    assert_eq!(
        BackoffPolicy::None.next_delay_us(0, 0, 0, AbortCategory::WriteLockConflict),
        None
    );

    let fixed = BackoffPolicy::Fixed {
        base_us: 25,
        max_retries: 2,
    };
    assert_eq!(
        fixed.next_delay_us(0, 0, 0, AbortCategory::WriteLockConflict),
        Some(25)
    );
    assert_eq!(
        fixed.next_delay_us(1, 0, 0, AbortCategory::WriteLockConflict),
        Some(25)
    );
    assert_eq!(
        fixed.next_delay_us(2, 0, 0, AbortCategory::WriteLockConflict),
        None
    );

    // Zero inputs & extreme attempt values must never panic or trap xorshift at 0.
    let exp = BackoffPolicy::ExponentialJitter {
        base_us: 10,
        max_us: 1_000,
        max_retries: u32::MAX,
    };
    let d0 = exp
        .next_delay_us(0, 0, 0, AbortCategory::ReadLockConflict)
        .unwrap();
    let d_huge = exp
        .next_delay_us(1_000_000, 0, 0, AbortCategory::ReadLockConflict)
        .unwrap();
    assert!(d0 <= 10);
    assert!(d_huge <= 1_000);
    // Deterministic across repeated calls
    assert_eq!(
        exp.next_delay_us(3, 7, 250, AbortCategory::WriteLockConflict),
        exp.next_delay_us(3, 7, 250, AbortCategory::WriteLockConflict)
    );

    // ContentionAdaptive: immediate minimal retry on EpochBoundary; 2x/4x scaling on contention.
    let adaptive = BackoffPolicy::ContentionAdaptive {
        base_us: 100,
        max_us: 10_000,
        max_retries: 10,
        high_abort_permille: 200,
    };
    assert_eq!(
        adaptive.next_delay_us(5, 0, 800, AbortCategory::EpochBoundary),
        Some(0)
    );
    let low_c = adaptive
        .next_delay_us(0, 1, 50, AbortCategory::WriteLockConflict)
        .unwrap();
    let med_c = adaptive
        .next_delay_us(0, 1, 250, AbortCategory::WriteLockConflict)
        .unwrap();
    let high_c = adaptive
        .next_delay_us(0, 1, 500, AbortCategory::WriteLockConflict)
        .unwrap();
    assert!((50..=100).contains(&low_c));
    assert!((100..=200).contains(&med_c));
    assert!((200..=400).contains(&high_c));
}

#[test]
fn bench_latency_summary_and_atomic_telemetry_quantiles() {
    assert_eq!(
        BenchLatencySummary::from_samples(&mut []),
        BenchLatencySummary::default()
    );

    let mut single = [42u64];
    assert_eq!(
        BenchLatencySummary::from_samples(&mut single),
        BenchLatencySummary {
            count: 1,
            min_us: 42,
            p50_us: 42,
            p95_us: 42,
            p99_us: 42,
            max_us: 42,
        }
    );

    let mut samples: Vec<u64> = (1..=101u64).rev().collect();
    let summary = BenchLatencySummary::from_samples(&mut samples);
    assert_eq!(summary.count, 101);
    assert_eq!(summary.min_us, 1);
    assert_eq!(summary.p50_us, 51);
    assert_eq!(summary.p95_us, 96);
    assert_eq!(summary.p99_us, 100);
    assert_eq!(summary.max_us, 101);

    let tel = AtomicTelemetry::new();
    tel.record_commit_write();
    tel.record_commit_read_only();
    tel.record_commit_snapshot();
    tel.record_abort(AbortCategory::WriteLockConflict, false);
    tel.record_abort(AbortCategory::ResourceLimit, true);
    tel.record_retry();

    // 2 aborts out of 5 total = 400 permille.
    assert_eq!(tel.abort_rate_permille(), 400);
    let snap = tel.snapshot();
    assert_eq!(snap.committed_write_occ, 1);
    assert_eq!(snap.committed_read_only_occ, 1);
    assert_eq!(snap.committed_snapshots, 1);
    assert_eq!(snap.aborted_total, 2);
    assert_eq!(snap.retries_total, 1);
    assert_eq!(snap.history_cap_exceeded_aborts, 1);
    assert_eq!(
        snap.aborts_by_category[&AbortCategory::WriteLockConflict],
        1
    );
    assert_eq!(snap.aborts_by_category[&AbortCategory::ResourceLimit], 1);
}

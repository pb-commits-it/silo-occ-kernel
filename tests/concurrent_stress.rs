#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use silo_occ_kernel::{
    verify_history, verify_strict_serializability, BackoffPolicy, ConcurrentAbortReason,
    ConcurrentSeedRecord, ConcurrentStore, DsgVerdict, OccStrictSerialVerdict, PhaseBarrierHooks,
    ProtocolMode, SerialEquivVerdict, Store, StoreLimits, TidOrderVerdict, TidVersion, TidWord,
    WalReader, WalWriter,
};

fn next_rand(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn suite1_bank_transfer_conservation_and_safe_snapshot_auditors() {
    const ACCOUNTS: usize = 8;
    const INIT_BAL: i64 = 1_000;
    const EXPECTED_SUM: i64 = (ACCOUNTS as i64) * INIT_BAL;

    let seeds: Vec<ConcurrentSeedRecord> = (0..ACCOUNTS)
        .map(|i| {
            ConcurrentSeedRecord::present(
                &format!("ACC{i:02}"),
                &INIT_BAL.to_string(),
                TidWord::GENESIS_PRESENT,
            )
        })
        .collect();

    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &seeds,
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            true,
        )
        .expect("init concurrent store"),
    );

    let done = Arc::new(AtomicBool::new(false));
    let policy = BackoffPolicy::ContentionAdaptive {
        base_us: 5,
        max_us: 200,
        max_retries: 64,
        high_abort_permille: 200,
    };

    let mut handles = Vec::new();

    // 6 transfer workers
    for w in 0..6usize {
        let st = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            let mut rng =
                0x5110_BA4C_0000_0001u64 ^ (w as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut committed = 0u64;
            for _ in 0..40 {
                let from = (next_rand(&mut rng) as usize) % ACCOUNTS;
                let mut to = (next_rand(&mut rng) as usize) % ACCOUNTS;
                if to == from {
                    to = (to + 1) % ACCOUNTS;
                }
                let amt = 1 + ((next_rand(&mut rng) % 25) as i64);
                let from_k = format!("ACC{from:02}");
                let to_k = format!("ACC{to:02}");
                let res = st.execute_with_retry(w, policy, |tx| {
                    let b_from: i64 = tx
                        .read(&from_k)?
                        .expect("account exists")
                        .parse()
                        .expect("i64");
                    let b_to: i64 = tx
                        .read(&to_k)?
                        .expect("account exists")
                        .parse()
                        .expect("i64");
                    if b_from >= amt {
                        tx.write(&from_k, &(b_from - amt).to_string())?;
                        tx.write(&to_k, &(b_to + amt).to_string())?;
                    }
                    Ok(())
                });
                if res.is_ok() {
                    committed += 1;
                }
            }
            committed
        }));
    }

    // 1 epoch advancer (bounded to 10 advances so history stays well under max_history_per_key=64)
    let adv_handle = {
        let st = Arc::clone(&store);
        let done_flag = Arc::clone(&done);
        thread::spawn(move || {
            let mut advances = 0u32;
            while !done_flag.load(Ordering::Relaxed) && advances < 10 {
                thread::yield_now();
                if st.advance_epoch().is_ok() {
                    advances += 1;
                }
            }
        })
    };

    // 1 safe-snapshot auditor verifying conservation on every snapshot
    let audit_handle = {
        let st = Arc::clone(&store);
        let done_flag = Arc::clone(&done);
        thread::spawn(move || {
            let mut snapshots_checked = 0u64;
            while !done_flag.load(Ordering::Relaxed) || snapshots_checked < 3 {
                if let Ok(mut snap) = st.begin_safe_snapshot() {
                    let mut sum = 0i64;
                    for i in 0..ACCOUNTS {
                        let k = format!("ACC{i:02}");
                        let v: i64 = snap
                            .read(&k)
                            .expect("account present in snapshot")
                            .parse()
                            .expect("i64");
                        sum += v;
                    }
                    snap.commit();
                    assert_eq!(sum, EXPECTED_SUM, "bank conservation violated in snapshot");
                    snapshots_checked += 1;
                    if snapshots_checked >= 15 && done_flag.load(Ordering::Relaxed) {
                        break;
                    }
                } else {
                    if done_flag.load(Ordering::Relaxed) {
                        let _ = st.advance_epoch();
                    }
                    thread::yield_now();
                }
            }
            snapshots_checked
        })
    };

    let mut total_committed = 0u64;
    for h in handles {
        total_committed += h.join().expect("transfer worker panicked");
    }
    done.store(true, Ordering::Relaxed);
    adv_handle.join().expect("advancer panicked");
    let snapshots_checked = audit_handle.join().expect("auditor panicked");

    assert!(
        total_committed >= 200,
        "too few committed transfers: {total_committed}"
    );
    assert!(
        snapshots_checked >= 3,
        "expected at least 3 snapshot audits"
    );
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);

    // Final conservation check
    let final_state = store.final_state();
    let final_sum: i64 = (0..ACCOUNTS)
        .map(|i| final_state[&format!("ACC{i:02}")].parse::<i64>().unwrap())
        .sum();
    assert_eq!(final_sum, EXPECTED_SUM);

    // Full Oracle A + Oracle B + Strict-Serializability verification
    let hist = store.export_history();
    let sser = verify_strict_serializability(&hist);
    assert_eq!(
        sser.verdict,
        OccStrictSerialVerdict::Pass,
        "bank transfer SSER cycle: {:?}",
        sser.cycle
    );
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);
    assert!(!oracle.snapshot_epoch_leak);
}

#[test]
fn suite2_concurrent_range_scan_phantoms_and_barrier_forced_interleavings() {
    // Part A: 6-thread concurrent range-scan vs insert/delete/split stress
    let seeds = vec![
        ConcurrentSeedRecord::present("K00", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("K05", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("K10", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("K15", "0", TidWord::GENESIS_PRESENT),
    ];
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &seeds,
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            true,
        )
        .unwrap(),
    );
    let policy = BackoffPolicy::ExponentialJitter {
        base_us: 5,
        max_us: 100,
        max_retries: 32,
    };

    let mut handles = Vec::new();
    for w in 0..6usize {
        let st = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            let mut rng =
                0x5110_2A46_0000_0001u64 ^ (w as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            for iter in 0..25 {
                let _ = st.execute_with_retry(w, policy, |tx| {
                    if w % 2 == 0 {
                        // Scanner + writer touching another key
                        let lo = (next_rand(&mut rng) % 12) as usize;
                        let hi = lo + 4 + ((next_rand(&mut rng) % 6) as usize);
                        let rows = tx.scan(&format!("K{lo:02}"), &format!("K{hi:02}"))?;
                        tx.write("K15", &format!("seen_{w}_{iter}_{}", rows.len()))?;
                    } else {
                        // Inserter / deleter causing leaf splits across K00..K24
                        let _ = tx.read("K15")?;
                        let k_idx = (next_rand(&mut rng) % 24) as usize;
                        let key = format!("K{k_idx:02}");
                        if next_rand(&mut rng) % 4 == 0 && k_idx != 15 {
                            tx.delete(&key)?;
                        } else {
                            tx.write(&key, &format!("w{w}_{iter}"))?;
                        }
                    }
                    Ok(())
                });
            }
        }));
    }
    for h in handles {
        h.join().expect("range stress worker panicked");
    }
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);
    assert!(
        store.range_leaf_count() >= 2,
        "expected leaf splits during stress"
    );

    let hist = store.export_history();
    let sser = verify_strict_serializability(&hist);
    assert_eq!(
        sser.verdict,
        OccStrictSerialVerdict::Pass,
        "concurrent range stress SSER cycle: {:?}",
        sser.cycle
    );
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);

    // Part B: Barrier-forced phase-interleaved insert phantom (T2 paused between Phase 2 and Phase 3)
    {
        let st = Arc::new(
            ConcurrentStore::new(
                1,
                &[
                    ConcurrentSeedRecord::present("A", "1", TidWord::GENESIS_PRESENT),
                    ConcurrentSeedRecord::present("Z", "0", TidWord::GENESIS_PRESENT),
                ],
                StoreLimits::default(),
                ProtocolMode::SiloStrict,
                true,
            )
            .unwrap(),
        );
        let b_scanned = Arc::new(Barrier::new(2));
        let b_after_p2 = Arc::new(Barrier::new(2));
        let b_before_p3 = Arc::new(Barrier::new(2));

        let st1 = Arc::clone(&st);
        let s1 = Arc::clone(&b_scanned);
        let a1 = Arc::clone(&b_after_p2);
        let p1 = Arc::clone(&b_before_p3);
        let h1 = thread::spawn(move || {
            let mut t1 = st1.begin_tx(0).unwrap();
            let rows = t1.scan("A", "D").unwrap();
            assert_eq!(rows.len(), 1);
            t1.write("Z", "1").unwrap();
            s1.wait();
            // Wait until T2 has finished Phase 1 & Phase 2 (and is paused BEFORE Phase 3).
            a1.wait();
            let res = t1.commit();
            p1.wait();
            res
        });

        let st2 = Arc::clone(&st);
        let s2 = Arc::clone(&b_scanned);
        let a2 = Arc::clone(&b_after_p2);
        let p2 = Arc::clone(&b_before_p3);
        let h2 = thread::spawn(move || {
            s2.wait();
            let mut t2 = st2.begin_tx(1).unwrap();
            assert_eq!(t2.read("Z").unwrap().as_deref(), Some("0"));
            t2.write("B", "2").unwrap();
            let hooks = PhaseBarrierHooks {
                before_phase1: None,
                after_phase2: Some(a2),
                before_phase3: Some(p2),
            };
            t2.commit_with_hooks(&hooks)
        });

        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(
            matches!(
                r1,
                Err(ConcurrentAbortReason::RangeNodeVersionChanged { .. })
            ),
            "T1 must abort on Phase-1 placeholder leaf bump, got {r1:?}"
        );
        assert!(r2.is_ok(), "T2 must commit cleanly, got {r2:?}");

        let h = st.export_history();
        assert_eq!(
            verify_strict_serializability(&h).verdict,
            OccStrictSerialVerdict::Pass
        );
        let rep = verify_history(&h, 10);
        assert_eq!(rep.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(rep.serial_equiv_verdict, SerialEquivVerdict::Verified);
    }

    // Part C: Barrier-forced phase-interleaved tombstone resurrection phantom
    {
        let tomb_tid =
            TidWord::try_new(TidVersion::try_new(0, 1).unwrap(), true, true, false).unwrap();
        let st = Arc::new(
            ConcurrentStore::new(
                1,
                &[
                    ConcurrentSeedRecord::present("A", "1", TidWord::GENESIS_PRESENT),
                    ConcurrentSeedRecord::tombstone("C", tomb_tid),
                    ConcurrentSeedRecord::present("Z", "0", TidWord::GENESIS_PRESENT),
                ],
                StoreLimits::default(),
                ProtocolMode::SiloStrict,
                true,
            )
            .unwrap(),
        );
        let b_scanned = Arc::new(Barrier::new(2));
        let b_after_p2 = Arc::new(Barrier::new(2));
        let b_before_p3 = Arc::new(Barrier::new(2));

        let st1 = Arc::clone(&st);
        let s1 = Arc::clone(&b_scanned);
        let a1 = Arc::clone(&b_after_p2);
        let p1 = Arc::clone(&b_before_p3);
        let h1 = thread::spawn(move || {
            let mut t1 = st1.begin_tx(0).unwrap();
            let rows = t1.scan("A", "D").unwrap();
            assert_eq!(rows.len(), 1);
            t1.write("Z", "1").unwrap();
            s1.wait();
            a1.wait();
            let res = t1.commit();
            p1.wait();
            res
        });

        let st2 = Arc::clone(&st);
        let s2 = Arc::clone(&b_scanned);
        let a2 = Arc::clone(&b_after_p2);
        let p2 = Arc::clone(&b_before_p3);
        let h2 = thread::spawn(move || {
            s2.wait();
            let mut t2 = st2.begin_tx(1).unwrap();
            assert_eq!(t2.read("Z").unwrap().as_deref(), Some("0"));
            t2.write("C", "2").unwrap();
            let hooks = PhaseBarrierHooks {
                before_phase1: None,
                after_phase2: Some(a2),
                before_phase3: Some(p2),
            };
            t2.commit_with_hooks(&hooks)
        });

        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(
            matches!(r1, Err(ConcurrentAbortReason::ReadSetLockedByOther { ref key }) if key.as_ref() == "C"),
            "T1 must abort on locked scanned tombstone C, got {r1:?}"
        );
        assert!(r2.is_ok(), "T2 must commit cleanly, got {r2:?}");

        let h = st.export_history();
        assert_eq!(
            verify_strict_serializability(&h).verdict,
            OccStrictSerialVerdict::Pass
        );
        let rep = verify_history(&h, 10);
        assert_eq!(rep.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(rep.serial_equiv_verdict, SerialEquivVerdict::Verified);
    }
}

#[test]
fn suite3_linearizable_multi_key_cas_conservation() {
    let seeds = vec![
        ConcurrentSeedRecord::present("C0", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("C1", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("C2", "0", TidWord::GENESIS_PRESENT),
        ConcurrentSeedRecord::present("C3", "0", TidWord::GENESIS_PRESENT),
    ];
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &seeds,
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            true,
        )
        .unwrap(),
    );
    let committed_increments = Arc::new(AtomicU64::new(0));
    let policy = BackoffPolicy::ContentionAdaptive {
        base_us: 2,
        max_us: 150,
        max_retries: 64,
        high_abort_permille: 150,
    };

    let mut handles = Vec::new();
    for w in 0..8usize {
        let st = Arc::clone(&store);
        let inc = Arc::clone(&committed_increments);
        handles.push(thread::spawn(move || {
            let mut rng =
                0xCA55_0000_0000_0001u64 ^ (w as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB);
            for _ in 0..30 {
                let c_a = (next_rand(&mut rng) % 4) as usize;
                let c_b = (c_a + 1 + ((next_rand(&mut rng) % 3) as usize)) % 4;
                let ka = format!("C{c_a}");
                let kb = format!("C{c_b}");
                let res = st.execute_with_retry(w, policy, |tx| {
                    let va: u64 = tx.read(&ka)?.unwrap().parse().unwrap();
                    let vb: u64 = tx.read(&kb)?.unwrap().parse().unwrap();
                    tx.write(&ka, &(va + 1).to_string())?;
                    tx.write(&kb, &(vb + 1).to_string())?;
                    Ok(())
                });
                if res.is_ok() {
                    inc.fetch_add(2, Ordering::Relaxed);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("CAS worker panicked");
    }

    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);

    let state = store.final_state();
    let final_sum: u64 = (0..4)
        .map(|i| state[&format!("C{i}")].parse::<u64>().unwrap())
        .sum();
    let expected = committed_increments.load(Ordering::Relaxed);
    assert_eq!(final_sum, expected, "lost update detected in multi-key CAS");
    assert!(expected >= 400);

    let hist = store.export_history();
    assert_eq!(
        verify_strict_serializability(&hist).verdict,
        OccStrictSerialVerdict::Pass
    );
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);
}

#[test]
fn suite4_high_skew_adaptive_backoff_and_quiesced_wal_crash_recovery() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("silo-concurrent-wal-suite4-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("concurrent.wal");

    let seeds: Vec<ConcurrentSeedRecord> = (0..16)
        .map(|i| ConcurrentSeedRecord::present(&format!("H{i:02}"), "0", TidWord::GENESIS_PRESENT))
        .collect();
    let wal = WalWriter::open(&wal_path).unwrap();
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &seeds,
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            false,
        )
        .unwrap()
        .with_wal(wal)
        .unwrap(),
    );

    let policy = BackoffPolicy::ContentionAdaptive {
        base_us: 5,
        max_us: 250,
        max_retries: 64,
        high_abort_permille: 150,
    };

    let mut handles = Vec::new();
    for w in 0..6usize {
        let st = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            let mut rng =
                0x5CE7_1111_0000_0001u64 ^ (w as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for i in 0..35 {
                // High skew: 75% hit H00/H01, 25% hit H02..H15 (plus occasional brand-new key)
                let roll = next_rand(&mut rng) % 100;
                let key = if roll < 50 {
                    "H00".to_string()
                } else if roll < 75 {
                    "H01".to_string()
                } else if roll < 95 {
                    format!("H{:02}", 2 + (next_rand(&mut rng) % 14))
                } else {
                    format!("N{:02}", w * 4 + (i % 4))
                };
                let _ = st.execute_with_retry(w, policy, |tx| {
                    let cur: u64 = tx
                        .read(&key)?
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    tx.write(&key, &(cur + 1).to_string())?;
                    Ok(())
                });
                if i % 12 == 0 && w == 0 {
                    let _ = st.advance_epoch();
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("high-skew worker panicked");
    }

    // Quiesce -> advance epoch -> flush all sealed epochs to WAL.
    let new_ep = store.advance_epoch().unwrap();
    let target_flush = new_ep - 1;
    let flush_stats = store.flush_durable_epoch(target_flush).unwrap();
    assert_eq!(flush_stats.epoch, target_flush);
    assert_eq!(store.durable_epoch(), target_flush);
    assert!(flush_stats.record_count > 0);

    let live_state = store.final_state();
    let live_tids = store.final_head_tids();
    let live_range_keys = store.range_index_keys();
    drop(store);

    // Recover via WalReader::recover_and_prepare_append and rebuild Store.
    let (recovered, _writer) = WalReader::recover_and_prepare_append(&wal_path, None).unwrap();
    assert_eq!(recovered.durable_epoch, target_flush);
    assert_eq!(recovered.truncated_tail_bytes, 0);

    // Note: untouched genesis seeds (epoch 0, never written in WAL) live only in initial seeds;
    // every key written during the run must match live_state & live_tids bit-for-bit!
    for (k, tid) in &recovered.final_head_tids {
        assert_eq!(live_tids.get(k), Some(tid), "TID mismatch on key {k}");
        assert_eq!(
            recovered.final_state.get(k),
            live_state.get(k),
            "value mismatch on key {k}"
        );
    }
    for (k, tid) in &live_tids {
        if tid.epoch() > 0 {
            assert_eq!(
                recovered.final_head_tids.get(k),
                Some(tid),
                "missing written key {k} in WAL recovery"
            );
        }
    }

    // Rebuilding Store from recovered state restores exact RangeIndex key membership for all WAL keys.
    let rebuilt =
        Store::from_recovered(&recovered, StoreLimits::default(), ProtocolMode::SiloStrict)
            .unwrap();
    let rebuilt_keys: Vec<String> = rebuilt
        .range_index_keys()
        .into_iter()
        .map(|k| k.to_string())
        .collect();
    let expected_written_keys: Vec<String> = live_range_keys
        .into_iter()
        .filter(|k| live_tids.get(k).is_some_and(|t| t.epoch() > 0))
        .collect();
    assert_eq!(rebuilt_keys, expected_written_keys);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn suite5_barrier_forced_concurrent_defect_write_skew() {
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &[
                ConcurrentSeedRecord::present("A", "1", TidWord::GENESIS_PRESENT),
                ConcurrentSeedRecord::present("B", "1", TidWord::GENESIS_PRESENT),
            ],
            StoreLimits::default(),
            ProtocolMode::DefectValidateBeforeLock,
            true,
        )
        .unwrap(),
    );

    let read_barrier = Arc::new(Barrier::new(2));
    let after_p2_barrier = Arc::new(Barrier::new(2));

    let st1 = Arc::clone(&store);
    let rb1 = Arc::clone(&read_barrier);
    let p2_1 = Arc::clone(&after_p2_barrier);
    let h1 = thread::spawn(move || {
        let mut t1 = st1.begin_tx(0).unwrap();
        assert_eq!(t1.read("A").unwrap().as_deref(), Some("1"));
        t1.write("B", "0").unwrap();
        rb1.wait();
        let hooks = PhaseBarrierHooks {
            before_phase1: None,
            after_phase2: Some(p2_1),
            before_phase3: None,
        };
        t1.commit_with_hooks(&hooks)
    });

    let st2 = Arc::clone(&store);
    let rb2 = Arc::clone(&read_barrier);
    let p2_2 = Arc::clone(&after_p2_barrier);
    let h2 = thread::spawn(move || {
        let mut t2 = st2.begin_tx(1).unwrap();
        assert_eq!(t2.read("B").unwrap().as_deref(), Some("1"));
        t2.write("A", "0").unwrap();
        rb2.wait();
        let hooks = PhaseBarrierHooks {
            before_phase1: None,
            after_phase2: Some(p2_2),
            before_phase3: None,
        };
        t2.commit_with_hooks(&hooks)
    });

    assert!(h1.join().unwrap().is_ok(), "T1 must commit under defect");
    assert!(h2.join().unwrap().is_ok(), "T2 must commit under defect");
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);

    let hist = store.export_history();
    let sser = verify_strict_serializability(&hist);
    assert_eq!(sser.verdict, OccStrictSerialVerdict::Cycle);
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Cycle);
    assert_eq!(
        oracle.serial_equiv_verdict,
        SerialEquivVerdict::NonSerializable
    );
}

#[test]
fn quiescent_gc_ownership_empty_leaf_prune_and_placeholder_archive_exclusion() {
    let mut store = ConcurrentStore::new(
        1,
        &[ConcurrentSeedRecord::present(
            "A",
            "a0",
            TidWord::GENESIS_PRESENT,
        )],
        StoreLimits {
            max_history_per_key: 2,
            ..Default::default()
        },
        ProtocolMode::SiloStrict,
        true,
    )
    .unwrap();

    // 1. New key inserted in epoch 2 must NOT archive its placeholder head into history:
    //    a snapshot pinned at epoch 1 reading NEW must see None attributed to T0 (zero G1 violation!).
    assert_eq!(store.advance_epoch().unwrap(), 2);
    {
        let mut tx = store.begin_tx(0).unwrap();
        tx.write("NEW", "n2").unwrap();
        tx.commit().unwrap();
    }
    {
        let mut snap = store.begin_safe_snapshot().unwrap();
        assert_eq!(snap.snapshot_epoch(), 1);
        assert_eq!(snap.read("NEW"), None);
        assert_eq!(snap.read("A").as_deref(), Some("a0"));
        snap.commit();
    }

    // 2. Multi-epoch updates on A + periodic ownership-enforced gc_quiescent_history(&mut self)
    //    keep history strictly within max_history_per_key=2.
    for ep in 2..=8u32 {
        let mut tx = store.begin_tx(0).unwrap();
        tx.write("A", &format!("a{ep}")).unwrap();
        tx.commit().unwrap();
        store.advance_epoch().unwrap();
        let gc = store.gc_quiescent_history().unwrap();
        assert_eq!(gc.new_gc_floor_epoch, ep);
        assert!(store.total_history_entries() <= 2);
    }

    // 3. Aborted placeholder inserts that split leaves leave empty leaves behind;
    //    gc_quiescent_history(&mut self) prunes empty leaves cleanly!
    {
        let mut tx = store.begin_tx(0).unwrap();
        for i in 0..12 {
            tx.write(&format!("Z{i:02}"), "tmp").unwrap();
        }
        // Trigger Phase 1 locks? Instead insert 10 keys via a tx that aborts on max_keys/conflict,
        // or commit then check; let's force a Phase-1 split + abort via a second tx locking Z11!
        let mut blocker = store.begin_tx(1).unwrap();
        blocker.write("Z11", "keep").unwrap();
        blocker.commit().unwrap();
        drop(tx);
    }
    // Cause a leaf split during an aborted Phase-1 insert by holding lock on Z99 while tx inserts Z00..Z09 + Z99!
    {
        let mut init_z = store.begin_tx(0).unwrap();
        init_z.write("Z99", "lock_target").unwrap();
        init_z.commit().unwrap();

        // Pause blocker after Phase 2 holding lock on Z99 while inserter inserts Z00..Z09 then conflicts on Z99.
        let st = Arc::new(store);
        let b_after_p2 = Arc::new(Barrier::new(2));
        let b_before_p3 = Arc::new(Barrier::new(2));

        let st_b = Arc::clone(&st);
        let a2 = Arc::clone(&b_after_p2);
        let p3 = Arc::clone(&b_before_p3);
        let hb = thread::spawn(move || {
            let mut tb = st_b.begin_tx(1).unwrap();
            tb.write("Z99", "updated").unwrap();
            let hooks = PhaseBarrierHooks {
                before_phase1: None,
                after_phase2: Some(a2),
                before_phase3: Some(p3),
            };
            tb.commit_with_hooks(&hooks).unwrap();
        });

        b_after_p2.wait();
        {
            let mut t_abort = st.begin_tx(0).unwrap();
            for i in 0..10 {
                t_abort.write(&format!("M{i:02}"), "ephemeral").unwrap();
            }
            t_abort.write("Z99", "conflict").unwrap();
            let res = t_abort.commit();
            assert!(matches!(
                res,
                Err(ConcurrentAbortReason::WriteLockConflict { .. })
            ));
        }
        b_before_p3.wait();
        hb.join().unwrap();

        // Extract exclusive &mut ConcurrentStore via Arc::try_unwrap (static quiescence!)
        let mut owned = Arc::try_unwrap(st).ok().expect("sole Arc owner");
        let leaves_before = owned.range_leaf_count();
        assert!(leaves_before >= 2);
        owned.advance_epoch().unwrap();
        owned.gc_quiescent_history().unwrap();
        assert!(
            owned.range_leaf_count() < leaves_before,
            "quiescent GC must prune empty leaves left by aborted inserts"
        );

        let hist = owned.export_history();
        assert_eq!(
            verify_strict_serializability(&hist).verdict,
            OccStrictSerialVerdict::Pass
        );
        let oracle = verify_history(&hist, 10);
        assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
        assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
        assert!(!oracle.g1_violation);
    }
}

#[test]
fn aborted_placeholder_concurrent_insert_stress_without_wal() {
    const ROUNDS: usize = 400;

    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &[ConcurrentSeedRecord::present(
                "X",
                "locked_anchor",
                TidWord::GENESIS_PRESENT,
            )],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            true,
        )
        .unwrap(),
    );

    let b_anchor_locked = Arc::new(Barrier::new(2));
    let b_release_anchor = Arc::new(Barrier::new(2));
    let b_race_start = Arc::new(Barrier::new(2));
    let current_round = Arc::new(AtomicUsize::new(0));
    let aborter_attempts = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));

    // Parked blocker thread holds write lock on "X" until all rounds complete so worker 0
    // always inserts a placeholder for K{round} (since "K..." < "X") and then aborts on "X".
    let st_anchor = Arc::clone(&store);
    let locked_sig = Arc::clone(&b_anchor_locked);
    let release_sig = Arc::clone(&b_release_anchor);
    let h_anchor = thread::spawn(move || {
        let mut tx_anchor = st_anchor.begin_tx(2).unwrap();
        tx_anchor.write("X", "updated_anchor").unwrap();
        let hooks = PhaseBarrierHooks {
            before_phase1: None,
            after_phase2: Some(locked_sig),
            before_phase3: Some(release_sig),
        };
        tx_anchor.commit_with_hooks(&hooks).unwrap();
    });

    b_anchor_locked.wait();

    let st_aborter = Arc::clone(&store);
    let round_a = Arc::clone(&current_round);
    let attempts_a = Arc::clone(&aborter_attempts);
    let done_a = Arc::clone(&done);
    let start_a = Arc::clone(&b_race_start);
    let h_aborter = thread::spawn(move || {
        start_a.wait();
        let mut local_attempts = 0u64;
        while !done_a.load(Ordering::Acquire) {
            let idx = round_a.load(Ordering::Acquire);
            if idx >= ROUNDS {
                break;
            }
            let key = format!("K{idx:04}");
            let mut tx_a = st_aborter.begin_tx(0).unwrap();
            tx_a.write(&key, "a").unwrap();
            tx_a.write("X", "conflict").unwrap();
            let outcome = tx_a.commit();
            assert!(outcome.is_err(), "tx_a must abort on locked anchor X");
            local_attempts += 1;
            if local_attempts % 4 == 0 {
                thread::yield_now();
            }
        }
        attempts_a.store(local_attempts, Ordering::Release);
    });

    let st_inserter = Arc::clone(&store);
    let round_b = Arc::clone(&current_round);
    let done_b = Arc::clone(&done);
    let start_b = Arc::clone(&b_race_start);
    let h_inserter = thread::spawn(move || {
        start_b.wait();
        for idx in 0..ROUNDS {
            round_b.store(idx, Ordering::Release);
            let key = format!("K{idx:04}");
            loop {
                let mut tx_b = st_inserter.begin_tx(1).unwrap();
                tx_b.write(&key, "b").unwrap();
                match tx_b.commit() {
                    Ok(Some(_tid)) => break,
                    Ok(None) => panic!("write tx must produce commit TID"),
                    Err(ConcurrentAbortReason::WriteLockConflict { .. }) => {
                        thread::yield_now();
                    }
                    Err(other) => panic!("unexpected abort on blind insert {key}: {other:?}"),
                }
            }
            let heads = st_inserter.final_head_tids();
            assert!(
                heads.contains_key(&key),
                "committed insert {key} missing from live final_head_tids"
            );
        }
        done_b.store(true, Ordering::Release);
    });

    h_inserter.join().expect("inserter thread panicked");
    h_aborter.join().expect("aborter thread panicked");
    b_release_anchor.wait();
    h_anchor.join().expect("anchor thread panicked");

    assert!(
        aborter_attempts.load(Ordering::Acquire) > 0,
        "aborter thread must execute concurrent placeholder rollbacks"
    );

    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);

    let final_state = store.final_state();
    let final_tids = store.final_head_tids();
    assert_eq!(
        final_state.get("X").map(String::as_str),
        Some("updated_anchor")
    );
    for idx in 0..ROUNDS {
        let key = format!("K{idx:04}");
        assert_eq!(
            final_state.get(&key).map(String::as_str),
            Some("b"),
            "lost committed write for {key}"
        );
        assert!(final_tids.contains_key(&key));
    }

    let hist = store.export_history();
    assert_eq!(
        verify_strict_serializability(&hist).verdict,
        OccStrictSerialVerdict::Pass
    );
    let oracle = verify_history(&hist, 10);
    assert_eq!(oracle.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(oracle.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(oracle.tid_order_verdict, TidOrderVerdict::Pass);
    assert!(!oracle.g1_violation);
}

#[test]
fn aborted_placeholder_concurrent_insert_stress_with_wal() {
    const ROUNDS: usize = 400;

    let dir: PathBuf = std::env::temp_dir().join(format!(
        "silo-concurrent-placeholder-wal-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("placeholder.wal");

    let wal = WalWriter::open(&wal_path).unwrap();
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &[ConcurrentSeedRecord::present(
                "X",
                "locked_anchor",
                TidWord::GENESIS_PRESENT,
            )],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            false,
        )
        .unwrap()
        .with_wal(wal)
        .unwrap(),
    );

    let b_anchor_locked = Arc::new(Barrier::new(2));
    let b_release_anchor = Arc::new(Barrier::new(2));
    let b_race_start = Arc::new(Barrier::new(2));
    let current_round = Arc::new(AtomicUsize::new(0));
    let aborter_attempts = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));

    let st_anchor = Arc::clone(&store);
    let locked_sig = Arc::clone(&b_anchor_locked);
    let release_sig = Arc::clone(&b_release_anchor);
    let h_anchor = thread::spawn(move || {
        let mut tx_anchor = st_anchor.begin_tx(2).unwrap();
        tx_anchor.write("X", "updated_anchor").unwrap();
        let hooks = PhaseBarrierHooks {
            before_phase1: None,
            after_phase2: Some(locked_sig),
            before_phase3: Some(release_sig),
        };
        tx_anchor.commit_with_hooks(&hooks).unwrap();
    });

    b_anchor_locked.wait();

    let st_aborter = Arc::clone(&store);
    let round_a = Arc::clone(&current_round);
    let attempts_a = Arc::clone(&aborter_attempts);
    let done_a = Arc::clone(&done);
    let start_a = Arc::clone(&b_race_start);
    let h_aborter = thread::spawn(move || {
        start_a.wait();
        let mut local_attempts = 0u64;
        while !done_a.load(Ordering::Acquire) {
            let idx = round_a.load(Ordering::Acquire);
            if idx >= ROUNDS {
                break;
            }
            let key = format!("K{idx:04}");
            let mut tx_a = st_aborter.begin_tx(0).unwrap();
            tx_a.write(&key, "a").unwrap();
            tx_a.write("X", "conflict").unwrap();
            let outcome = tx_a.commit();
            assert!(outcome.is_err());
            local_attempts += 1;
            if local_attempts % 4 == 0 {
                thread::yield_now();
            }
        }
        attempts_a.store(local_attempts, Ordering::Release);
    });

    let st_inserter = Arc::clone(&store);
    let round_b = Arc::clone(&current_round);
    let done_b = Arc::clone(&done);
    let start_b = Arc::clone(&b_race_start);
    let h_inserter = thread::spawn(move || {
        start_b.wait();
        for idx in 0..ROUNDS {
            round_b.store(idx, Ordering::Release);
            let key = format!("K{idx:04}");
            loop {
                let mut tx_b = st_inserter.begin_tx(1).unwrap();
                tx_b.write(&key, "b").unwrap();
                match tx_b.commit() {
                    Ok(Some(_tid)) => break,
                    Ok(None) => panic!("write tx must produce commit TID"),
                    Err(ConcurrentAbortReason::WriteLockConflict { .. }) => {
                        thread::yield_now();
                    }
                    Err(other) => panic!("unexpected abort on blind insert {key}: {other:?}"),
                }
            }
        }
        done_b.store(true, Ordering::Release);
    });

    h_inserter.join().expect("inserter thread panicked");
    h_aborter.join().expect("aborter thread panicked");
    b_release_anchor.wait();
    h_anchor.join().expect("anchor thread panicked");

    assert!(
        aborter_attempts.load(Ordering::Acquire) > 0,
        "aborter thread must execute concurrent placeholder rollbacks"
    );

    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);

    let next_ep = store.advance_epoch().unwrap();
    let flush = store.flush_durable_epoch(next_ep - 1).unwrap();
    assert_eq!(flush.epoch, 1);
    assert_eq!(flush.record_count, ROUNDS + 1);

    let live_state = store.final_state();
    let live_tids = store.final_head_tids();
    drop(store);

    let recovered = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(recovered.durable_epoch, 1);
    assert_eq!(recovered.recovered_records, ROUNDS + 1);
    assert_eq!(
        recovered.final_state, live_state,
        "live state diverged from WAL recovery"
    );
    assert_eq!(
        recovered.final_head_tids, live_tids,
        "live head TIDs diverged from WAL recovery"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn worker_id_exclusivity_rejects_concurrent_duplicate_worker_and_preserves_watermark() {
    let store = Arc::new(
        ConcurrentStore::new(
            1,
            &[ConcurrentSeedRecord::present(
                "A",
                "a0",
                TidWord::GENESIS_PRESENT,
            )],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
            true,
        )
        .unwrap(),
    );

    // 1. Same-thread reuse of an already-active worker_id fails closed and preserves epoch pin.
    let mut tx_first = store.begin_tx(0).unwrap();
    assert_eq!(store.advance_epoch().unwrap(), 2);
    // Worker 0 started in epoch 1, so safe_snapshot_epoch is pinned at 0 (not 1).
    assert_eq!(store.safe_snapshot_epoch(), Some(0));

    assert!(matches!(
        store.begin_tx(0),
        Err(ConcurrentAbortReason::WorkerBusy { worker_id: 0 })
    ));
    let retry_policy = BackoffPolicy::Fixed {
        base_us: 1,
        max_retries: 4,
    };
    assert_eq!(
        store.execute_with_retry(0, retry_policy, |_| Ok(())),
        Err(ConcurrentAbortReason::WorkerBusy { worker_id: 0 })
    );
    // Rejected duplicate begins must NOT clear worker 0's active-epoch watermark!
    assert_eq!(store.safe_snapshot_epoch(), Some(0));

    tx_first.write("A", "a1").unwrap();
    tx_first.commit().unwrap();
    // After tx_first finishes, safe_snapshot_epoch advances to 1 and worker 0 can be reused.
    assert_eq!(store.safe_snapshot_epoch(), Some(1));
    {
        let mut tx_reused = store.begin_tx(0).unwrap();
        assert_eq!(tx_reused.read("A").unwrap().as_deref(), Some("a1"));
        tx_reused.commit().unwrap();
    }

    // 2. Cross-thread contention on the same worker_id fails closed without disturbing holder.
    let b_held = Arc::new(Barrier::new(2));
    let b_checked = Arc::new(Barrier::new(2));

    let st_holder = Arc::clone(&store);
    let held_a = Arc::clone(&b_held);
    let checked_a = Arc::clone(&b_checked);
    let h_holder = thread::spawn(move || {
        let mut tx_holder = st_holder.begin_tx(2).unwrap();
        held_a.wait();
        checked_a.wait();
        tx_holder.write("A", "from_holder").unwrap();
        tx_holder.commit().unwrap();
    });

    let st_contender = Arc::clone(&store);
    let held_b = Arc::clone(&b_held);
    let checked_b = Arc::clone(&b_checked);
    let h_contender = thread::spawn(move || {
        held_b.wait();
        assert!(matches!(
            st_contender.begin_tx(2),
            Err(ConcurrentAbortReason::WorkerBusy { worker_id: 2 })
        ));
        assert_eq!(
            st_contender.execute_with_retry(2, retry_policy, |_| Ok(())),
            Err(ConcurrentAbortReason::WorkerBusy { worker_id: 2 })
        );
        checked_b.wait();
    });

    h_holder.join().unwrap();
    h_contender.join().unwrap();

    assert_eq!(
        store.final_state().get("A").map(String::as_str),
        Some("from_holder")
    );
    assert_eq!(store.held_lock_count(), 0);

    // Worker 2 is immediately reusable once holder has terminated.
    let tx_after = store.begin_tx(2).unwrap();
    tx_after.commit().unwrap();
}

use std::io::Write;
use std::rc::Rc;

use silo_occ_kernel::{
    decode_trace_spec, parse_json_bytes, run_trace, run_trace_json_to_writer,
    verify_dsg_materialized_reference, verify_history, AbortReason, CodecError, DsgVerdict,
    LimitError, ProtocolMode, RejectReason, SeedRecord, SerialEquivVerdict, StepOutcome, Store,
    StoreError, StoreLimits, TidVersion, TidWord, TraceCommand, TraceLimits, TraceSpec,
    HARD_MAX_ACTIVE_TXS, HARD_MAX_BARRIER_EDGES, HARD_MAX_BARRIER_EPOCHS,
    HARD_MAX_BARRIER_VIRTUAL_NODES, HARD_MAX_CHECKPOINT_BYTES, HARD_MAX_EPOCH_ADVANCES,
    HARD_MAX_HISTORY_PER_KEY, HARD_MAX_INPUT_BYTES, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES,
    HARD_MAX_KEYS, HARD_MAX_KEY_BYTES, HARD_MAX_ORACLE_PERM_TXS, HARD_MAX_RANGE_SCANS_PER_TX,
    HARD_MAX_READ_SET, HARD_MAX_SCAN_RESULTS, HARD_MAX_TOTAL_HISTORY_ENTRIES, HARD_MAX_TOTAL_TXS,
    HARD_MAX_TRACE_STEPS, HARD_MAX_VALUE_BYTES, HARD_MAX_WAL_FILE_BYTES, HARD_MAX_WAL_FRAME_BYTES,
    HARD_MAX_WAL_RECORDS_PER_BATCH, HARD_MAX_WORKERS, HARD_MAX_WRITE_SET,
};

fn seed(key: &str, value: Option<&str>, tid: TidWord) -> SeedRecord {
    SeedRecord {
        key: Rc::from(key),
        value: value.map(Rc::from),
        tid,
    }
}

#[test]
fn store_and_trace_limits_enforce_zero_and_hard_ceilings() {
    assert!(StoreLimits::default().validated().is_ok());
    assert!(StoreLimits::hard_max().validated().is_ok());
    assert!(TraceLimits::default().validated().is_ok());
    assert!(TraceLimits::hard_max().validated().is_ok());

    let bad = StoreLimits {
        max_keys: 0,
        ..Default::default()
    };
    assert!(matches!(
        bad.validated(),
        Err(LimitError::ZeroNotAllowed { field: "max_keys" })
    ));

    type LimitMutator = (&'static str, fn(&mut TraceLimits));
    let ceiling_checks: Vec<LimitMutator> = vec![
        ("max_keys", |l| l.store.max_keys = HARD_MAX_KEYS + 1),
        ("max_key_bytes", |l| {
            l.store.max_key_bytes = HARD_MAX_KEY_BYTES + 1
        }),
        ("max_value_bytes", |l| {
            l.store.max_value_bytes = HARD_MAX_VALUE_BYTES + 1
        }),
        ("max_active_txs", |l| {
            l.store.max_active_txs = HARD_MAX_ACTIVE_TXS + 1
        }),
        ("max_total_txs", |l| {
            l.store.max_total_txs = HARD_MAX_TOTAL_TXS + 1
        }),
        ("max_workers", |l| {
            l.store.max_workers = HARD_MAX_WORKERS + 1
        }),
        ("max_read_set", |l| {
            l.store.max_read_set = HARD_MAX_READ_SET + 1
        }),
        ("max_write_set", |l| {
            l.store.max_write_set = HARD_MAX_WRITE_SET + 1
        }),
        ("max_scan_results", |l| {
            l.store.max_scan_results = HARD_MAX_SCAN_RESULTS + 1
        }),
        ("max_range_scans_per_tx", |l| {
            l.store.max_range_scans_per_tx = HARD_MAX_RANGE_SCANS_PER_TX + 1
        }),
        ("max_epoch_advances", |l| {
            l.store.max_epoch_advances = HARD_MAX_EPOCH_ADVANCES + 1
        }),
        ("max_history_per_key", |l| {
            l.store.max_history_per_key = HARD_MAX_HISTORY_PER_KEY + 1
        }),
        ("max_total_history_entries", |l| {
            l.store.max_total_history_entries = HARD_MAX_TOTAL_HISTORY_ENTRIES + 1
        }),
        ("max_trace_steps", |l| {
            l.max_trace_steps = HARD_MAX_TRACE_STEPS + 1
        }),
        ("max_oracle_perm_txs", |l| {
            l.max_oracle_perm_txs = HARD_MAX_ORACLE_PERM_TXS + 1
        }),
        ("max_input_bytes", |l| {
            l.max_input_bytes = HARD_MAX_INPUT_BYTES + 1
        }),
        ("max_json_depth", |l| {
            l.max_json_depth = HARD_MAX_JSON_DEPTH + 1
        }),
        ("max_json_values", |l| {
            l.max_json_values = HARD_MAX_JSON_VALUES + 1
        }),
    ];

    for (name, mutate) in ceiling_checks {
        let mut lim = TraceLimits::hard_max();
        mutate(&mut lim);
        assert!(
            matches!(
                lim.validated(),
                Err(LimitError::ExceedsHardCeiling { field, .. }) if field == name
            ),
            "expected ExceedsHardCeiling for {name}"
        );
    }
}

#[test]
fn phase3_multi_key_history_cap_is_atomic_with_zero_leaks() {
    // 1. Per-key max_history_per_key=1 atomicity
    let lim = StoreLimits {
        max_history_per_key: 1,
        ..Default::default()
    };
    let mut store = Store::new(
        1,
        &[
            seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
            seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
        ],
        lim,
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    // Update B in epoch 1 so B's history has 1 entry (full), A has 0 entries
    store.begin("T1", 0);
    store.write("T1", "B", "b1");
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.total_history_entries(), 1);
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);

    // T2 updates both A and B in epoch 2 -> must abort cleanly before mutating A!
    store.begin("T2", 0);
    store.write("T2", "A", "a2");
    store.write("T2", "B", "b2");
    let out = store.commit("T2", false);
    assert!(matches!(
        out,
        StepOutcome::Aborted(AbortReason::HistoryCapExceeded { ref key, limit: 1 })
            if key.as_ref() == "B"
    ));
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);
    assert_eq!(store.total_history_entries(), 1);
    assert_eq!(store.final_state().get("A").map(|v| v.as_ref()), Some("a0"));
    assert_eq!(store.final_state().get("B").map(|v| v.as_ref()), Some("b1"));
    assert_eq!(store.final_head_tids()["A"], TidWord::GENESIS_PRESENT);

    // 2. Total history cap atomicity (max_total_history_entries=1, A and B both need archive -> 2 > 1)
    let lim2 = StoreLimits {
        max_total_history_entries: 1,
        ..Default::default()
    };
    let mut store2 = Store::new(
        1,
        &[
            seed("A", Some("a0"), TidWord::GENESIS_PRESENT),
            seed("B", Some("b0"), TidWord::GENESIS_PRESENT),
        ],
        lim2,
        ProtocolMode::SiloStrict,
    )
    .unwrap();
    store2.begin("T1", 0);
    store2.write("T1", "A", "a1");
    store2.write("T1", "B", "b1");
    assert_eq!(
        store2.commit("T1", false),
        StepOutcome::Aborted(AbortReason::TotalHistoryCapExceeded { limit: 1 })
    );
    assert_eq!(store2.held_lock_count(), 0);
    assert_eq!(store2.total_history_entries(), 0);
    assert_eq!(
        store2.final_state().get("A").map(|v| v.as_ref()),
        Some("a0")
    );
    assert_eq!(
        store2.final_state().get("B").map(|v| v.as_ref()),
        Some("b0")
    );
}

#[test]
fn phase1_max_keys_rolls_back_all_placeholders_and_locks() {
    let lim = StoreLimits {
        max_keys: 2,
        ..Default::default()
    };
    let mut store = Store::new(
        1,
        &[seed("A", Some("a0"), TidWord::GENESIS_PRESENT)],
        lim,
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    // T1 writes existing A + two new keys B and C -> A locked, B gets placeholder (2/2), C hits MaxKeys!
    store.begin("T1", 0);
    store.write("T1", "A", "a1");
    store.write("T1", "B", "b1");
    store.write("T1", "C", "c1");
    assert_eq!(
        store.phase1_lock_all("T1", false),
        StepOutcome::Aborted(AbortReason::MaxKeysExceeded { limit: 2 })
    );
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);
    assert_eq!(store.store_slot_count(), 1);
    assert_eq!(store.final_state().get("A").map(|v| v.as_ref()), Some("a0"));
}

#[test]
fn repeat_read_opacity_and_locked_on_read_abort_cleanly() {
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

    // Repeat-read opacity: T1 reads A, T2 commits A="a1", T1 reads A again -> immediate abort!
    store.begin("T1", 0);
    assert_eq!(
        store.read("T1", "A"),
        StepOutcome::ReadResult(Some(Rc::from("a0")))
    );
    store.begin("T2", 0);
    store.write("T2", "A", "a1");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    assert!(matches!(
        store.read("T1", "A"),
        StepOutcome::Aborted(AbortReason::ReadSetVersionChanged { ref key, .. }) if key.as_ref() == "A"
    ));

    // LockedOnRead: T3 locks B in Phase 1, T4 tries to read B -> immediate LockedOnRead abort!
    store.begin("T3", 0);
    store.write("T3", "B", "b1");
    assert_eq!(store.phase1_lock_all("T3", false), StepOutcome::Ok);
    store.begin("T4", 0);
    assert_eq!(
        store.read("T4", "B"),
        StepOutcome::Aborted(AbortReason::LockedOnRead {
            key: Rc::from("B"),
            holder: Rc::from("T3"),
        })
    );
    assert_eq!(
        store.abort("T3", false),
        StepOutcome::Aborted(AbortReason::ClientAbort)
    );
    assert_eq!(store.held_lock_count(), 0);
}

#[test]
fn runtime_rejections_and_write_set_cap_and_epoch_overflow() {
    let lim = StoreLimits {
        max_active_txs: 1,
        max_total_txs: 2,
        max_write_set: 1,
        max_epoch_advances: 1,
        ..Default::default()
    };

    let mut store = Store::new(
        1,
        &[seed("A", Some("a0"), TidWord::GENESIS_PRESENT)],
        lim,
        ProtocolMode::SiloStrict,
    )
    .unwrap();

    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    // DuplicateTxId
    assert_eq!(
        store.begin("T1", 0),
        StepOutcome::Rejected(RejectReason::DuplicateTxId)
    );
    // MaxActiveTxs
    assert_eq!(
        store.begin("T2", 0),
        StepOutcome::Rejected(RejectReason::MaxActiveTxs { limit: 1 })
    );
    // InvalidPhaseOrder: Phase2Validate in Active
    assert_eq!(
        store.phase2_validate("T1", false),
        StepOutcome::Rejected(RejectReason::InvalidPhaseOrder)
    );
    // UnknownTx
    assert_eq!(
        store.read("NOPE", "A"),
        StepOutcome::Rejected(RejectReason::UnknownTx)
    );
    // WriteSetCapExceeded on 2nd distinct key (overwriting 1st key is allowed!)
    assert_eq!(store.write("T1", "A", "a1"), StepOutcome::Ok);
    assert_eq!(store.write("T1", "A", "a2"), StepOutcome::Ok);
    assert_eq!(
        store.write("T1", "B", "b1"),
        StepOutcome::Aborted(AbortReason::WriteSetCapExceeded { limit: 1 })
    );
    // TxAlreadyTerminated vs *IfActive
    assert_eq!(
        store.commit("T1", false),
        StepOutcome::Rejected(RejectReason::TxAlreadyTerminated)
    );
    assert_eq!(
        store.commit("T1", true),
        StepOutcome::SkippedAlreadyTerminated
    );

    // AdvanceEpoch up to cap=1, then MaxEpochAdvances
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    assert_eq!(
        store.advance_epoch(),
        StepOutcome::Rejected(RejectReason::MaxEpochAdvances { limit: 1 })
    );

    // Snapshot write rejection
    assert_eq!(store.begin_snapshot("S1", 1), StepOutcome::Ok);
    assert_eq!(
        store.write("S1", "A", "nope"),
        StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot)
    );
    assert_eq!(
        store.phase1_lock_all("S1", false),
        StepOutcome::Rejected(RejectReason::WriteInReadOnlySnapshot)
    );
    assert!(matches!(
        store.commit("S1", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    // MaxTotalTxs (T1 + S1 = 2)
    assert_eq!(
        store.begin("T3", 0),
        StepOutcome::Rejected(RejectReason::MaxTotalTxs { limit: 2 })
    );

    // EpochOverflow at u32::MAX
    let mut max_store = Store::new(
        u32::MAX,
        &[],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();
    assert_eq!(
        max_store.advance_epoch(),
        StepOutcome::Rejected(RejectReason::EpochOverflow {
            global_epoch: u32::MAX
        })
    );
}

#[test]
fn strict_seed_validation_rejects_every_malformed_seed() {
    // initial_epoch == 0
    assert_eq!(
        Store::new(0, &[], StoreLimits::default(), ProtocolMode::SiloStrict).err(),
        Some(StoreError::InvalidInitialEpoch { initial_epoch: 0 })
    );

    // Duplicate seed key
    assert!(matches!(
        Store::new(
            1,
            &[
                seed("A", Some("1"), TidWord::GENESIS_PRESENT),
                seed("A", Some("2"), TidWord::GENESIS_PRESENT),
            ],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::DuplicateSeedKey { .. })
    ));

    // LOCK_BIT == 1
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", Some("1"), TidWord::GENESIS_LOCKED)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedTid { .. })
    ));

    // LATEST_BIT == 0
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", Some("1"), TidWord::GENESIS_ARCHIVED)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedTid { .. })
    ));

    // tid.epoch() > initial_epoch
    let future_tid =
        TidWord::try_new(TidVersion::try_new(2, 1).unwrap(), false, true, false).unwrap();
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", Some("1"), future_tid)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedTid { .. })
    ));

    // tid.version() == ZERO
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", None, TidWord::ABSENT_UNSEEN)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedTid { .. })
    ));

    // ABSENT_BIT == 1 with non-null value
    let tomb_tid = TidWord::try_new(TidVersion::try_new(0, 1).unwrap(), true, true, false).unwrap();
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", Some("oops"), tomb_tid)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedAbsentValue { .. })
    ));

    // ABSENT_BIT == 0 with null value
    assert!(matches!(
        Store::new(
            1,
            &[seed("A", None, TidWord::GENESIS_PRESENT)],
            StoreLimits::default(),
            ProtocolMode::SiloStrict,
        ),
        Err(StoreError::InvalidSeedAbsentValue { .. })
    ));

    // Valid tombstone seed IS accepted and omitted from initial_state/final_state
    let store = Store::new(
        1,
        &[seed("T", None, tomb_tid)],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
    )
    .expect("valid tombstone seed");
    assert_eq!(store.store_slot_count(), 1);
    assert!(store.final_state().is_empty());
    assert_eq!(store.final_head_tids()["T"], tomb_tid);
}

#[test]
fn strict_json_codec_caps_and_escape_validation() {
    // Depth 16 accepted, depth 17 rejected
    let depth16 = format!("{}0{}", "[".repeat(16), "]".repeat(16));
    assert!(parse_json_bytes(
        depth16.as_bytes(),
        HARD_MAX_JSON_DEPTH,
        HARD_MAX_JSON_VALUES
    )
    .is_ok());
    let depth17 = format!("{}0{}", "[".repeat(17), "]".repeat(17));
    assert_eq!(
        parse_json_bytes(
            depth17.as_bytes(),
            HARD_MAX_JSON_DEPTH,
            HARD_MAX_JSON_VALUES
        ),
        Err(CodecError::MaxDepthExceeded {
            limit: HARD_MAX_JSON_DEPTH
        })
    );

    // Value cap: 65_536 accepted, 65_537 rejected
    let mut exact_vals = String::with_capacity(140_000);
    exact_vals.push('[');
    for i in 0..65_535 {
        if i > 0 {
            exact_vals.push(',');
        }
        exact_vals.push('0');
    }
    exact_vals.push(']');
    assert!(parse_json_bytes(exact_vals.as_bytes(), 16, 65_536).is_ok());

    let mut over_vals = String::with_capacity(140_000);
    over_vals.push('[');
    for i in 0..65_536 {
        if i > 0 {
            over_vals.push(',');
        }
        over_vals.push('0');
    }
    over_vals.push(']');
    assert_eq!(
        parse_json_bytes(over_vals.as_bytes(), 16, 65_536),
        Err(CodecError::MaxValuesExceeded { limit: 65_536 })
    );

    // Duplicate object key rejected
    assert_eq!(
        parse_json_bytes(br#"{"a":1,"b":2,"a":3}"#, 16, 100),
        Err(CodecError::DuplicateKey {
            key: "a".to_string()
        })
    );

    // Trailing tokens rejected
    assert!(matches!(
        parse_json_bytes(br#"{"a":1} extra"#, 16, 100),
        Err(CodecError::TrailingTokens { .. })
    ));

    // Unescaped control char rejected
    assert!(matches!(
        parse_json_bytes(b"\"hello\x01world\"", 16, 100),
        Err(CodecError::UnescapedControlChar { .. })
    ));

    // Lone surrogates rejected, valid surrogate pair accepted
    assert!(matches!(
        parse_json_bytes(br#""\uD83D""#, 16, 100),
        Err(CodecError::InvalidSurrogate { .. })
    ));
    assert!(matches!(
        parse_json_bytes(br#""\uDE00""#, 16, 100),
        Err(CodecError::InvalidSurrogate { .. })
    ));
    let emoji = parse_json_bytes(br#""\uD83D\uDE00""#, 16, 100).unwrap();
    assert_eq!(emoji.as_str(), Some("\u{1F600}"));

    // Invalid UTF-8 rejected
    assert_eq!(
        parse_json_bytes(&[0xFF, 0xFE], 16, 100),
        Err(CodecError::InvalidUtf8)
    );

    // > 256 KiB rejected by decode_trace_spec
    let oversized = vec![b' '; HARD_MAX_INPUT_BYTES + 1];
    assert_eq!(
        decode_trace_spec(&oversized, None),
        Err(CodecError::InputTooLarge {
            limit: HARD_MAX_INPUT_BYTES
        })
    );
}

#[test]
fn barrier_bounds_100_and_1024_distinct_epochs() {
    assert_eq!(HARD_MAX_BARRIER_EPOCHS, 1_024);
    assert_eq!(HARD_MAX_BARRIER_VIRTUAL_NODES, 2_048);
    assert_eq!(HARD_MAX_BARRIER_EDGES, 4_094);

    // 1. Example: 99 snapshots at distinct old epochs (1..=99) + 1 writer at epoch 100 -> 398 barrier edges
    let mut store100 = Store::new(
        100,
        &[seed("A", Some("a0"), TidWord::GENESIS_PRESENT)],
        StoreLimits::hard_max(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();
    for ep in 1..=99u32 {
        let lbl = format!("S{ep}");
        assert_eq!(store100.begin_snapshot(&lbl, ep), StepOutcome::Ok);
        assert_eq!(
            store100.read(&lbl, "A"),
            StepOutcome::ReadResult(Some(Rc::from("a0")))
        );
        assert!(matches!(
            store100.commit(&lbl, false),
            StepOutcome::Committed { .. }
        ));
    }
    store100.begin("W100", 0);
    store100.write("W100", "A", "a100");
    assert!(matches!(
        store100.commit("W100", false),
        StepOutcome::Committed { .. }
    ));
    let hist100 = store100.finish_trace();
    let rep100 = verify_history(&hist100, 10);
    assert_eq!(rep100.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(rep100.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(rep100.barrier_stats.distinct_epochs, 100);
    assert_eq!(rep100.barrier_stats.virtual_nodes, 200);
    assert_eq!(rep100.barrier_stats.barrier_edges, 398);
    let (ref_v, ref_t, ref_c) = verify_dsg_materialized_reference(&hist100);
    assert_eq!(rep100.dsg_verdict, ref_v);
    assert_eq!(rep100.topo_order, ref_t);
    assert_eq!(rep100.dsg_cycle, ref_c);

    // 2. Hard-cap saturation: 1_023 snapshots at epochs 1..=1_023 + 1 writer at epoch 1_024 -> exact 2_048 nodes & 4_094 edges!
    let mut store1024 = Store::new(
        1_024,
        &[seed("A", Some("a0"), TidWord::GENESIS_PRESENT)],
        StoreLimits::hard_max(),
        ProtocolMode::SiloStrict,
    )
    .unwrap();
    for ep in 1..=1_023u32 {
        let lbl = format!("S{ep}");
        assert_eq!(store1024.begin_snapshot(&lbl, ep), StepOutcome::Ok);
        assert!(matches!(
            store1024.commit(&lbl, false),
            StepOutcome::Committed { .. }
        ));
    }
    store1024.begin("W1024", 0);
    store1024.write("W1024", "A", "a1024");
    assert!(matches!(
        store1024.commit("W1024", false),
        StepOutcome::Committed { .. }
    ));
    let hist1024 = store1024.finish_trace();
    let rep1024 = verify_history(&hist1024, 10);
    assert_eq!(rep1024.dsg_verdict, DsgVerdict::Acyclic);
    assert_eq!(rep1024.serial_equiv_verdict, SerialEquivVerdict::Verified);
    assert_eq!(
        rep1024.barrier_stats.distinct_epochs,
        HARD_MAX_BARRIER_EPOCHS
    );
    assert_eq!(
        rep1024.barrier_stats.virtual_nodes,
        HARD_MAX_BARRIER_VIRTUAL_NODES
    );
    assert_eq!(rep1024.barrier_stats.barrier_edges, HARD_MAX_BARRIER_EDGES);
}

#[test]
fn object_dense_and_escape_heavy_streamed_workloads() {
    // 1. Object-dense JSON: 32_767 one-member objects (262_137 bytes <= 256 KiB, 65_535 <= 65_536 values)
    let mut dense = String::with_capacity(HARD_MAX_INPUT_BYTES);
    dense.push('[');
    for i in 0..32_767 {
        if i > 0 {
            dense.push(',');
        }
        dense.push_str(r#"{"a":0}"#);
    }
    dense.push(']');
    assert!(dense.len() <= HARD_MAX_INPUT_BYTES);
    let parsed = parse_json_bytes(dense.as_bytes(), HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
        .expect("parse 32_767-object dense JSON");
    assert_eq!(parsed.as_array().unwrap().len(), 32_767);

    // 2. Escape-heavy control-character trace: 8 keys x 512 B '\u0001' read by 600 sequential snapshots
    let escaped_val: String = "\\u0001".repeat(512);
    let mut trace = String::with_capacity(HARD_MAX_INPUT_BYTES);
    trace.push_str(r#"{"initial_epoch":2,"limits_override":{"max_total_txs":1024,"max_trace_steps":8192,"max_value_bytes":512},"initial_records":["#);
    for k in 0..8 {
        if k > 0 {
            trace.push(',');
        }
        trace.push_str(&format!(
            r#"{{"key":"{k}","value":"{escaped_val}","tid_hex":"0x000000000000000a"}}"#
        ));
    }
    trace.push_str(r#"],"commands":["#);
    let mut first = true;
    for s in 0..600 {
        if !first {
            trace.push(',');
        }
        first = false;
        trace.push_str(&format!(
            r#"{{"op":"BeginSnapshot","tx":"s{s}","snapshot_epoch":1}}"#
        ));
        for k in 0..8 {
            trace.push_str(&format!(r#",{{"op":"Read","tx":"s{s}","key":"{k}"}}"#));
        }
        trace.push_str(&format!(r#",{{"op":"Commit","tx":"s{s}"}}"#));
    }
    trace.push_str("]}");
    assert!(
        trace.len() <= HARD_MAX_INPUT_BYTES,
        "trace {} > {}",
        trace.len(),
        HARD_MAX_INPUT_BYTES
    );

    struct ByteCounter(usize);
    impl Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut counter = ByteCounter(0);
    let rc = run_trace_json_to_writer(trace.as_bytes(), None, &mut counter)
        .expect("stream escape-heavy trace");
    assert_eq!(rc, 0);
    assert!(
        counter.0 > 14_000_000,
        "expected >14 MB escaped canonical JSON output, got {}",
        counter.0
    );
}

#[test]
fn large_red_case_above_oracle_b_perm_cap_reports_skipped() {
    // 12 committed txs (> max_oracle_perm_txs = 10) with a D1 write-skew cycle between T1 and T2
    let mut cmds = vec![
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
    ];
    for i in 3..=12 {
        let lbl = Rc::<str>::from(format!("T{i}"));
        cmds.push(TraceCommand::Begin {
            tx: lbl.clone(),
            worker_id: 0,
        });
        cmds.push(TraceCommand::Write {
            tx: lbl.clone(),
            key: Rc::from("C"),
            value: Rc::from(format!("c{i}")),
        });
        cmds.push(TraceCommand::Commit {
            tx: lbl,
            if_active: false,
        });
    }

    let spec = TraceSpec {
        id: Some("large_red_12".to_string()),
        description: None,
        protocol_mode: ProtocolMode::DefectValidateBeforeLock,
        limits: TraceLimits::default(),
        initial_epoch: 1,
        initial_records: vec![
            seed("A", Some("1"), TidWord::GENESIS_PRESENT),
            seed("B", Some("1"), TidWord::GENESIS_PRESENT),
            seed("C", Some("0"), TidWord::GENESIS_PRESENT),
        ],
        commands: cmds,
    };

    let rep = run_trace(&spec).unwrap();
    assert_eq!(rep.cli_exit_code, 1);
    assert_eq!(rep.committed.len(), 12);
    assert_eq!(rep.oracle.dsg_verdict, DsgVerdict::Cycle);
    assert_eq!(
        rep.oracle.serial_equiv_verdict,
        SerialEquivVerdict::SkippedExceedsPermCap
    );
    assert!(rep.oracle.valid_serial_orders.is_empty());
}

#[test]
fn wal_hard_bounds_and_recovery_epoch_overflow_fail_closed() {
    assert_eq!(HARD_MAX_WAL_FRAME_BYTES, 4 * 1024 * 1024);
    assert_eq!(HARD_MAX_WAL_FILE_BYTES, 64 * 1024 * 1024);
    assert_eq!(HARD_MAX_WAL_RECORDS_PER_BATCH, 4_096);
    assert_eq!(HARD_MAX_CHECKPOINT_BYTES, 4 * 1024 * 1024);

    let max_recovered = silo_occ_kernel::RecoveredState {
        checkpoint_epoch: 0,
        wal_base_epoch: 0,
        wal_crc_salt: Some(1),
        durable_epoch: u32::MAX,
        max_observed_epoch: u32::MAX,
        recovered_records: 0,
        last_durable_end_offset: 44,
        truncated_tail_bytes: 0,
        quarantined_tail_path: None,
        final_state: std::collections::BTreeMap::new(),
        final_head_tids: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        Store::from_recovered(
            &max_recovered,
            StoreLimits::default(),
            ProtocolMode::SiloStrict
        )
        .err(),
        Some(StoreError::EpochOverflow { epoch: u32::MAX })
    );
}

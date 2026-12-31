#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use silo_occ_kernel::{
    crc32_ieee, crc32_salted, AbortReason, ConcurrentError, ConcurrentStore, ProtocolMode,
    RejectReason, StepOutcome, Store, StoreLimits, TidVersion, TidWord, WalError, WalReader,
    WalRecord, WalWriteEntry, WalWriter, FRAME_KIND_DURABLE_MARKER, FRAME_KIND_EPOCH_BATCH,
    HARD_MAX_WAL_FILE_BYTES, HARD_MAX_WAL_RECORDS_PER_BATCH, WAL_FRAME_HEADER_BYTES,
    WAL_HEADER_FRAME_BYTES, WAL_MAGIC, WAL_MARKER_FRAME_BYTES, WAL_VERSION,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("silo-wal-test-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_raw_epoch_batch(epoch: u32, key: &str, val: &str, seq: u32, salt: u64) -> Vec<u8> {
    let tid =
        TidWord::try_new(TidVersion::try_new(epoch, seq).unwrap(), false, true, false).unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(&tid.raw().to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // worker_id
    payload.extend_from_slice(&1u32.to_le_bytes()); // write_count
    payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
    payload.extend_from_slice(key.as_bytes());
    payload.push(1u8);
    payload.extend_from_slice(&(val.len() as u32).to_le_bytes());
    payload.extend_from_slice(val.as_bytes());

    let mut frame = Vec::new();
    frame.extend_from_slice(&WAL_MAGIC);
    frame.extend_from_slice(&WAL_VERSION.to_le_bytes());
    frame.extend_from_slice(&FRAME_KIND_EPOCH_BATCH.to_le_bytes());
    frame.extend_from_slice(&epoch.to_le_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    let crc = crc32_salted(salt, &frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame
}

#[test]
fn orphan_batch_resurrection_prevented_and_quarantined() {
    let tmp = TempDir::new("orphan");
    let wal_path = tmp.path().join("store.wal");

    let salt = {
        let mut store =
            Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
        let wal = WalWriter::open(&wal_path).unwrap();
        let salt = wal.crc_salt();
        store.attach_wal(wal).unwrap();

        assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
        assert_eq!(store.write("T1", "K", "ep1_val"), StepOutcome::Ok);
        assert!(matches!(
            store.commit("T1", false),
            StepOutcome::Committed { .. }
        ));
        assert_eq!(store.advance_epoch(), StepOutcome::Ok);
        let st = store.flush_durable_epoch().unwrap();
        assert_eq!(st.epoch, 1);
        salt
    };

    // Append an orphaned EpochBatch(2) with NO DurableEpochMarker(2) (simulating crash mid-flush).
    let orphan = make_raw_epoch_batch(2, "K", "ep2_orphan_never_acked", 5, salt);
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&orphan).unwrap();
        f.sync_all().unwrap();
    }

    // Recover and prepare append: orphan must be quarantined & truncated, restart epoch >= 3.
    let (rec1, writer) = WalReader::recover_and_prepare_append(&wal_path, None).unwrap();
    assert_eq!(rec1.durable_epoch, 1);
    assert_eq!(rec1.max_observed_epoch, 2);
    assert_eq!(rec1.truncated_tail_bytes, orphan.len() as u64);
    assert_eq!(
        rec1.final_state.get("K").map(String::as_str),
        Some("ep1_val")
    );
    let q_path = rec1
        .quarantined_tail_path
        .as_ref()
        .expect("quarantine path");
    assert_eq!(fs::read(q_path).unwrap(), orphan);

    let mut restarted =
        Store::from_recovered(&rec1, StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert_eq!(restarted.global_epoch(), 3);
    restarted.attach_wal(writer).unwrap();

    // Commit new write on the same key K in epoch 3, flush durable epoch 3, and recover again.
    assert_eq!(restarted.begin("T_new", 0), StepOutcome::Ok);
    assert_eq!(restarted.write("T_new", "K", "ep3_val"), StepOutcome::Ok);
    assert!(matches!(
        restarted.commit("T_new", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(restarted.advance_epoch(), StepOutcome::Ok);
    restarted.flush_durable_epoch().unwrap();
    drop(restarted);

    let rec2 = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(rec2.durable_epoch, 3);
    assert_eq!(rec2.truncated_tail_bytes, 0);
    assert_eq!(
        rec2.final_state.get("K").map(String::as_str),
        Some("ep3_val")
    );
    assert_eq!(rec2.final_head_tids["K"].epoch(), 3);
    assert!(q_path.is_file(), "quarantine file must remain preserved");
}

#[test]
fn torn_tail_restart_append_and_unique_quarantine_filenames() {
    let tmp = TempDir::new("torn-tail");
    let wal_path = tmp.path().join("store.wal");

    {
        let mut store =
            Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
        store
            .attach_wal(WalWriter::open(&wal_path).unwrap())
            .unwrap();
        store.begin("T1", 0);
        store.write("T1", "A", "a1");
        assert!(matches!(
            store.commit("T1", false),
            StepOutcome::Committed { .. }
        ));
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();
    }

    // First torn tail (partial header + zeros) at durable_epoch=1.
    let tail1 = b"SILOWAL2\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00";
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(tail1).unwrap();
    }
    let (rec1, writer1) = WalReader::recover_and_prepare_append(&wal_path, None).unwrap();
    let q1 = rec1
        .quarantined_tail_path
        .clone()
        .expect("first quarantine");
    assert_eq!(fs::read(&q1).unwrap(), tail1);
    drop(writer1);

    // Second torn tail at the EXACT SAME (durable_epoch=1, truncation_offset) must NOT overwrite q1!
    let tail2 = b"\x00\x00\x00\x00\xDE\xAD\xBE\xEF";
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(tail2).unwrap();
    }
    let (rec2, writer2) = WalReader::recover_and_prepare_append(&wal_path, None).unwrap();
    let q2 = rec2
        .quarantined_tail_path
        .clone()
        .expect("second quarantine");
    assert_ne!(q1, q2, "second quarantine file must have a unique filename");
    assert_eq!(fs::read(&q1).unwrap(), tail1, "first quarantine preserved");
    assert_eq!(fs::read(&q2).unwrap(), tail2, "second quarantine preserved");

    // Append and flush epoch 2 after restart.
    let mut store2 =
        Store::from_recovered(&rec2, StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store2.attach_wal(writer2).unwrap();
    store2.begin("T2", 0);
    store2.write("T2", "B", "b2");
    assert!(matches!(
        store2.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    store2.advance_epoch();
    store2.flush_durable_epoch().unwrap();
    drop(store2);

    let final_rec = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(final_rec.durable_epoch, 2);
    assert_eq!(
        final_rec.final_state.get("A").map(String::as_str),
        Some("a1")
    );
    assert_eq!(
        final_rec.final_state.get("B").map(String::as_str),
        Some("b2")
    );
}

#[test]
fn stale_checkpoint_reset_rejected_without_truncating_wal() {
    let tmp = TempDir::new("stale-ckpt");
    let wal_path = tmp.path().join("store.wal");
    let ckpt_path = tmp.path().join("store.ckpt");

    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store
        .attach_wal(WalWriter::open(&wal_path).unwrap())
        .unwrap();

    // Epoch 1
    store.begin("T1", 0);
    store.write("T1", "A", "a1");
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();

    // Epoch 2
    store.begin("T2", 0);
    store.write("T2", "B", "b2");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();
    assert_eq!(store.durable_epoch(), 2);

    let wal_len_before = fs::metadata(&wal_path).unwrap().len();
    let err = store.checkpoint_and_reset_wal(&ckpt_path, 1).unwrap_err();
    assert_eq!(
        err,
        WalError::CheckpointNotAtDurableEpoch {
            checkpoint_epoch: 1,
            durable_epoch: 2,
        }
    );
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        wal_len_before,
        "WAL must not be truncated on stale checkpoint rejection"
    );
    assert!(!ckpt_path.exists());

    drop(store);
    let rec = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(rec.durable_epoch, 2);
    assert_eq!(rec.final_state.get("A").map(String::as_str), Some("a1"));
    assert_eq!(rec.final_state.get("B").map(String::as_str), Some("b2"));
}

#[test]
fn crash_immediately_after_checkpoint_and_reset_recovers_epoch_floor() {
    let tmp = TempDir::new("crash-after-reset");
    let wal_path = tmp.path().join("store.wal");
    let ckpt_path = tmp.path().join("store.ckpt");

    {
        let mut store =
            Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
        store
            .attach_wal(WalWriter::open(&wal_path).unwrap())
            .unwrap();

        store.begin("T1", 0);
        store.write("T1", "A", "a1");
        assert!(matches!(
            store.commit("T1", false),
            StepOutcome::Committed { .. }
        ));
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();

        store.begin("T2", 0);
        store.write("T2", "B", "b2");
        assert!(matches!(
            store.commit("T2", false),
            StepOutcome::Committed { .. }
        ));
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();

        let ck = store.checkpoint_and_reset_wal(&ckpt_path, 2).unwrap();
        assert_eq!(ck.checkpoint_epoch, 2);
        assert_eq!(ck.entry_count, 2);
        // Immediate crash right after reset (no post-reset flushes).
    }

    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        WAL_HEADER_FRAME_BYTES as u64
    );

    let (rec1, writer) =
        WalReader::recover_and_prepare_append(&wal_path, Some(&ckpt_path)).unwrap();
    assert_eq!(rec1.checkpoint_epoch, 2);
    assert_eq!(rec1.durable_epoch, 2);
    assert_eq!(writer.durable_epoch(), 2);

    let mut restarted =
        Store::from_recovered(&rec1, StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert_eq!(restarted.global_epoch(), 3);
    restarted.attach_wal(writer).unwrap();

    restarted.begin("T3", 0);
    restarted.write("T3", "C", "c3");
    restarted.write("T3", "A", "a3");
    assert!(matches!(
        restarted.commit("T3", false),
        StepOutcome::Committed { .. }
    ));
    restarted.advance_epoch();
    restarted.flush_durable_epoch().unwrap();
    drop(restarted);

    let rec2 = WalReader::recover(&wal_path, Some(&ckpt_path), true).unwrap();
    assert_eq!(rec2.checkpoint_epoch, 2);
    assert_eq!(rec2.durable_epoch, 3);
    assert_eq!(rec2.final_state.get("A").map(String::as_str), Some("a3"));
    assert_eq!(rec2.final_state.get("B").map(String::as_str), Some("b2"));
    assert_eq!(rec2.final_state.get("C").map(String::as_str), Some("c3"));
}

#[test]
fn in_place_checkpoint_and_reset_continuation_without_zero_hole() {
    let tmp = TempDir::new("reset-continue");
    let wal_path = tmp.path().join("store.wal");
    let ckpt_path = tmp.path().join("store.ckpt");

    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store
        .attach_wal(WalWriter::open(&wal_path).unwrap())
        .unwrap();

    // Flush epochs 1 and 2.
    store.begin("T1", 0);
    store.write("T1", "A", "a1");
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();

    store.begin("T2", 0);
    store.write("T2", "B", "b2");
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();

    // Reset live WAL in place at durable_epoch=2.
    store.checkpoint_and_reset_wal(&ckpt_path, 2).unwrap();

    // Continue committing and flushing epochs 3 and 4 on the SAME WalWriter!
    store.begin("T3", 0);
    store.write("T3", "C", "c3");
    assert!(matches!(
        store.commit("T3", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();

    store.begin("T4", 1);
    store.write("T4", "A", "a4");
    store.delete("T4", "B");
    assert!(matches!(
        store.commit("T4", false),
        StepOutcome::Committed { .. }
    ));
    store.advance_epoch();
    store.flush_durable_epoch().unwrap();

    let live_state = store.final_state();
    let live_tids = store.final_head_tids();
    drop(store);

    // Byte 0 of WAL MUST be WAL_MAGIC (zero hole bytes from stale file cursor!).
    let raw_wal = fs::read(&wal_path).unwrap();
    assert_eq!(&raw_wal[0..8], &WAL_MAGIC);

    // Both strict and default recovery must recover all pre-reset and post-reset epochs cleanly.
    let rec_strict = WalReader::recover(&wal_path, Some(&ckpt_path), true).unwrap();
    let rec_default = WalReader::recover(&wal_path, Some(&ckpt_path), false).unwrap();
    assert_eq!(rec_strict, rec_default);
    assert_eq!(rec_strict.checkpoint_epoch, 2);
    assert_eq!(rec_strict.durable_epoch, 4);
    assert_eq!(rec_strict.truncated_tail_bytes, 0);
    assert_eq!(rec_strict.final_state.len(), live_state.len());
    for (k, v) in &live_state {
        assert_eq!(
            rec_strict.final_state.get(k.as_ref()).map(String::as_str),
            Some(v.as_ref())
        );
    }
    for (k, tid) in &live_tids {
        assert_eq!(rec_strict.final_head_tids.get(k.as_ref()), Some(tid));
    }
}

#[test]
fn wal_header_requires_checkpoint_and_salt_defeats_marker_mimicry() {
    let tmp = TempDir::new("header-salt");
    let wal_path = tmp.path().join("store.wal");
    let ckpt_ep1 = tmp.path().join("ckpt_ep1.ckpt");
    let ckpt_ep2 = tmp.path().join("ckpt_ep2.ckpt");

    // 1. WAL reset at epoch 2 MUST refuse recovery without matching checkpoint.
    {
        let mut store =
            Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
        store
            .attach_wal(WalWriter::open(&wal_path).unwrap())
            .unwrap();

        store.begin("T1", 0);
        store.write("T1", "K", "v1");
        store.commit("T1", false);
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();
        let snap1 = store.capture_checkpoint_snapshot(1).unwrap();
        silo_occ_kernel::write_checkpoint_atomic(&ckpt_ep1, &snap1).unwrap();

        store.begin("T2", 0);
        store.write("T2", "K", "v2");
        store.commit("T2", false);
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();
        store.checkpoint_and_reset_wal(&ckpt_ep2, 2).unwrap();
    }

    assert_eq!(
        WalReader::recover(&wal_path, None, false).unwrap_err(),
        WalError::MissingRequiredCheckpoint { base_epoch: 2 }
    );
    assert_eq!(
        WalReader::recover(&wal_path, Some(&ckpt_ep1), false).unwrap_err(),
        WalError::CheckpointBaseMismatch {
            base_epoch: 2,
            checkpoint_epoch: 1,
        }
    );
    let ok = WalReader::recover(&wal_path, Some(&ckpt_ep2), true).unwrap();
    assert_eq!(ok.durable_epoch, 2);
    assert_eq!(ok.final_state.get("K").map(String::as_str), Some("v2"));

    // 2. Embedded unsalted valid-CRC 44-byte marker inside a torn batch payload MUST NOT
    //    fool the forward scan into misclassifying a torn tail as mid-log corruption.
    let wal2_path = tmp.path().join("mimicry.wal");
    let salt = {
        let mut w = WalWriter::open(&wal2_path).unwrap();
        let salt = w.crc_salt();
        let tid1 =
            TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
        w.append_commit(WalRecord {
            commit_tid: tid1,
            worker_id: 0,
            writes: vec![WalWriteEntry {
                key: "SAFE".to_string(),
                value: Some("ok".to_string()),
            }],
        })
        .unwrap();
        w.flush_epoch(1).unwrap();
        salt
    };

    // Build an ASCII-only UTF-8 44-byte marker frame with valid UNSALTED IEEE CRC32.
    let mut forged_marker = [0u8; WAL_MARKER_FRAME_BYTES];
    forged_marker[0..8].copy_from_slice(&WAL_MAGIC);
    forged_marker[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
    forged_marker[10..12].copy_from_slice(&FRAME_KIND_DURABLE_MARKER.to_le_bytes());
    forged_marker[16..20].copy_from_slice(&0u32.to_le_bytes());
    forged_marker[20..24].copy_from_slice(&16u32.to_le_bytes());
    let mut found_utf8 = false;
    for attempt in 1u32..50_000 {
        forged_marker[12..16].copy_from_slice(&attempt.to_le_bytes());
        let unsalted_crc = crc32_ieee(&forged_marker[0..40]);
        forged_marker[40..44].copy_from_slice(&unsalted_crc.to_le_bytes());
        if std::str::from_utf8(&forged_marker).is_ok() {
            found_utf8 = true;
            break;
        }
    }
    assert!(found_utf8, "expected to synthesize UTF-8 unsalted marker");
    let forged_str = std::str::from_utf8(&forged_marker).unwrap();

    // Write a torn (truncated) epoch-2 batch containing `forged_str` as its value.
    let mut torn_batch = make_raw_epoch_batch(2, "MIMIC", forged_str, 1, salt);
    torn_batch.truncate(torn_batch.len() - 3); // tear trailing CRC
    {
        let mut f = OpenOptions::new().append(true).open(&wal2_path).unwrap();
        f.write_all(&torn_batch).unwrap();
    }

    let rec = WalReader::recover(&wal2_path, None, false).unwrap();
    assert_eq!(rec.durable_epoch, 1);
    assert_eq!(rec.truncated_tail_bytes, torn_batch.len() as u64);
    assert_eq!(rec.final_state.get("SAFE").map(String::as_str), Some("ok"));
    assert!(!rec.final_state.contains_key("MIMIC"));
}

#[test]
fn multi_epoch_multi_worker_group_commit_recovery_and_range_index_parity() {
    let tmp = TempDir::new("multi-worker");
    let wal_path = tmp.path().join("store.wal");

    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store
        .attach_wal(WalWriter::open(&wal_path).unwrap())
        .unwrap();

    for ep in 1..=3u32 {
        for w in 0..4u32 {
            let lbl = format!("T_{ep}_{w}");
            let key = format!("K{:02}", w * 3 + (ep % 3));
            assert_eq!(store.begin(&lbl, w), StepOutcome::Ok);
            if ep == 3 && w == 1 {
                assert_eq!(store.delete(&lbl, &key), StepOutcome::Ok);
            } else {
                assert_eq!(
                    store.write(&lbl, &key, &format!("val_{ep}_{w}")),
                    StepOutcome::Ok
                );
            }
            assert!(matches!(
                store.commit(&lbl, false),
                StepOutcome::Committed { .. }
            ));
        }
        assert_eq!(store.advance_epoch(), StepOutcome::Ok);
        store.flush_durable_epoch().unwrap();
    }

    let live_state = store.final_state();
    let live_tids = store.final_head_tids();
    let live_range_keys = store.range_index_keys();
    drop(store);

    // Double-replay idempotency.
    let rec1 = WalReader::recover(&wal_path, None, true).unwrap();
    let rec2 = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(rec1, rec2);
    assert_eq!(rec1.durable_epoch, 3);
    assert_eq!(rec1.recovered_records, 12);

    let rebuilt =
        Store::from_recovered(&rec1, StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert_eq!(rebuilt.global_epoch(), 4);
    assert_eq!(rebuilt.final_state(), live_state);
    assert_eq!(rebuilt.final_head_tids(), live_tids);
    assert_eq!(rebuilt.range_index_keys(), live_range_keys);
}

#[test]
fn multi_frame_large_epoch_exceeding_4096_records() {
    let tmp = TempDir::new("large-epoch");
    let wal_path = tmp.path().join("large.wal");

    let total_recs = HARD_MAX_WAL_RECORDS_PER_BATCH + 104;
    {
        let mut writer = WalWriter::open(&wal_path).unwrap();
        for seq in 1..=(total_recs as u32) {
            let tid =
                TidWord::try_new(TidVersion::try_new(1, seq).unwrap(), false, true, false).unwrap();
            let key = format!("K{:03}", seq % 64);
            writer
                .append_commit(WalRecord {
                    commit_tid: tid,
                    worker_id: seq % 4,
                    writes: vec![WalWriteEntry {
                        key,
                        value: Some(format!("v{seq}")),
                    }],
                })
                .unwrap();
        }
        let st = writer.flush_epoch(1).unwrap();
        assert_eq!(st.batch_count, 2);
        assert_eq!(st.record_count, total_recs);
    }

    let rec = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(rec.durable_epoch, 1);
    assert_eq!(rec.recovered_records, total_recs);
    assert_eq!(rec.final_state.len(), 64);
    let last_seq = total_recs as u32;
    let last_key = format!("K{:03}", last_seq % 64);
    assert_eq!(
        rec.final_state.get(&last_key).map(String::as_str),
        Some(format!("v{last_seq}").as_str())
    );
}

#[test]
fn corruption_oversize_poisoned_writer_file_cap_and_linear_resync() {
    let tmp = TempDir::new("failures");

    // 1. Non-tail bit-flip returns ChecksumMismatch.
    let flip_wal = tmp.path().join("flip.wal");
    {
        let mut w = WalWriter::open(&flip_wal).unwrap();
        for ep in 1..=2u32 {
            let tid =
                TidWord::try_new(TidVersion::try_new(ep, 1).unwrap(), false, true, false).unwrap();
            w.append_commit(WalRecord {
                commit_tid: tid,
                worker_id: 0,
                writes: vec![WalWriteEntry {
                    key: format!("K{ep}"),
                    value: Some(format!("V{ep}")),
                }],
            })
            .unwrap();
            w.flush_epoch(ep).unwrap();
        }
    }
    let mut raw = fs::read(&flip_wal).unwrap();
    // Flip a byte inside EpochBatch(1) payload (right after header at offset 44 + 24).
    raw[WAL_HEADER_FRAME_BYTES + WAL_FRAME_HEADER_BYTES] ^= 0xFF;
    fs::write(&flip_wal, &raw).unwrap();
    assert!(matches!(
        WalReader::recover(&flip_wal, None, false),
        Err(WalError::ChecksumMismatch { .. })
    ));

    // 2. Oversize payload_len = 0xFFFF_FFFF fails closed without allocating.
    let oversize_wal = tmp.path().join("oversize.wal");
    {
        let _w = WalWriter::open(&oversize_wal).unwrap();
    }
    {
        let mut f = OpenOptions::new().append(true).open(&oversize_wal).unwrap();
        let mut bad_hdr = [0u8; WAL_FRAME_HEADER_BYTES];
        bad_hdr[0..8].copy_from_slice(&WAL_MAGIC);
        bad_hdr[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
        bad_hdr[10..12].copy_from_slice(&FRAME_KIND_EPOCH_BATCH.to_le_bytes());
        bad_hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
        bad_hdr[16..20].copy_from_slice(&1u32.to_le_bytes());
        bad_hdr[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        f.write_all(&bad_hdr).unwrap();
    }
    assert!(matches!(
        WalReader::recover(&oversize_wal, None, false),
        Err(WalError::FrameOversize {
            field: "payload_len",
            ..
        })
    ));

    // 3. Writer poisoned on simulated I/O error rejects subsequent append_commit & flush_epoch.
    let poison_wal = tmp.path().join("poison.wal");
    let mut pw = WalWriter::open(&poison_wal).unwrap();
    pw.arm_simulated_io_error_once();
    let tid1 = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
    pw.append_commit(WalRecord {
        commit_tid: tid1,
        worker_id: 0,
        writes: vec![WalWriteEntry {
            key: "A".to_string(),
            value: Some("1".to_string()),
        }],
    })
    .unwrap();
    assert!(matches!(pw.flush_epoch(1), Err(WalError::Io(_))));
    assert!(pw.is_poisoned());
    assert_eq!(pw.durable_epoch(), 0);
    assert_eq!(pw.flush_epoch(2), Err(WalError::WriterPoisoned));
    assert_eq!(
        pw.append_commit(WalRecord {
            commit_tid: TidWord::try_new(TidVersion::try_new(2, 1).unwrap(), false, true, false)
                .unwrap(),
            worker_id: 0,
            writes: vec![WalWriteEntry {
                key: "B".to_string(),
                value: Some("2".to_string()),
            }],
        }),
        Err(WalError::WriterPoisoned)
    );

    // 4. Writer-side HARD_MAX_WAL_FILE_BYTES enforcement (pre-extend clean WAL just below cap).
    let cap_wal = tmp.path().join("cap.wal");
    let mut cw = WalWriter::open(&cap_wal).unwrap();
    // Write one small epoch then check oversized payload is rejected before writing.
    // To stay fast in debug tests, test file-size rejection via a synthetic large tail on reader
    // AND writer cap rejection when file_bytes approaches HARD_MAX_WAL_FILE_BYTES.
    let big_val = "X".repeat(512);
    let mut big_writes = Vec::with_capacity(128);
    for i in 0..128 {
        big_writes.push(WalWriteEntry {
            key: format!("K{i:03}"),
            value: Some(big_val.clone()),
        });
    }
    // Each record is 67,216 bytes; 1,010 records in one epoch = ~67.9 MB > HARD_MAX_WAL_FILE_BYTES (64 MiB).
    for seq in 1..=1_010u32 {
        let tid =
            TidWord::try_new(TidVersion::try_new(1, seq).unwrap(), false, true, false).unwrap();
        cw.append_commit(WalRecord {
            commit_tid: tid,
            worker_id: 0,
            writes: big_writes.clone(),
        })
        .unwrap();
    }
    assert!(matches!(
        cw.flush_epoch(1),
        Err(WalError::WalFileCapExceeded {
            limit,
            ..
        }) if limit == HARD_MAX_WAL_FILE_BYTES
    ));
    assert_eq!(cw.durable_epoch(), 0);
    assert_eq!(cw.file_bytes(), WAL_HEADER_FRAME_BYTES as u64);

    // 5. Linear-time resync on crafted repeated-magic buffer (~512 KiB of marker prefixes).
    let resync_wal = tmp.path().join("resync.wal");
    {
        let mut rw = WalWriter::open(&resync_wal).unwrap();
        let tid = TidWord::try_new(TidVersion::try_new(1, 1).unwrap(), false, true, false).unwrap();
        rw.append_commit(WalRecord {
            commit_tid: tid,
            worker_id: 0,
            writes: vec![WalWriteEntry {
                key: "OK".to_string(),
                value: Some("yes".to_string()),
            }],
        })
        .unwrap();
        rw.flush_epoch(1).unwrap();
    }
    {
        let mut f = OpenOptions::new().append(true).open(&resync_wal).unwrap();
        let mut pattern = [0u8; 44];
        pattern[0..8].copy_from_slice(&WAL_MAGIC);
        pattern[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
        pattern[10..12].copy_from_slice(&FRAME_KIND_DURABLE_MARKER.to_le_bytes());
        pattern[20..24].copy_from_slice(&16u32.to_le_bytes());
        // ~12,000 repeated marker headers with invalid CRCs (~528 KiB).
        let mut buf = Vec::with_capacity(12_000 * 44);
        for _ in 0..12_000 {
            buf.extend_from_slice(&pattern);
        }
        f.write_all(&buf).unwrap();
    }
    let rec_resync = WalReader::recover(&resync_wal, None, false).unwrap();
    assert_eq!(rec_resync.durable_epoch, 1);
    assert_eq!(rec_resync.truncated_tail_bytes, 12_000 * 44);
    assert_eq!(
        rec_resync.final_state.get("OK").map(String::as_str),
        Some("yes")
    );
    let _ = Rc::<str>::from("ok");
}

#[test]
fn store_rejects_empty_key_and_oversize_key_value_before_mutating_state_or_wal() {
    let tmp = TempDir::new("store-kv-bounds");
    let wal_path = tmp.path().join("bounds.wal");

    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store
        .attach_wal(WalWriter::open(&wal_path).unwrap())
        .unwrap();

    // T1 attempts an over-long value (600 bytes > default 256 and > HARD_MAX_VALUE_BYTES 512).
    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    let big_val = "v".repeat(600);
    assert_eq!(
        store.write("T1", "BIG", &big_val),
        StepOutcome::Rejected(RejectReason::ValueTooLarge {
            len: 600,
            max: store.limits().max_value_bytes,
        })
    );
    // Over-long key rejected on write, delete, and read before touching state.
    let big_key = "k".repeat(129);
    assert_eq!(
        store.write("T1", &big_key, "ok"),
        StepOutcome::Rejected(RejectReason::InvalidKey {
            len: 129,
            max: store.limits().max_key_bytes,
        })
    );
    assert_eq!(
        store.delete("T1", ""),
        StepOutcome::Rejected(RejectReason::InvalidKey {
            len: 0,
            max: store.limits().max_key_bytes,
        })
    );
    assert_eq!(
        store.read("T1", ""),
        StepOutcome::Rejected(RejectReason::InvalidKey {
            len: 0,
            max: store.limits().max_key_bytes,
        })
    );
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    // T2 attempts an empty key write.
    assert_eq!(store.begin("T2", 0), StepOutcome::Ok);
    assert_eq!(
        store.write("T2", "", "empty_key_val"),
        StepOutcome::Rejected(RejectReason::InvalidKey {
            len: 0,
            max: store.limits().max_key_bytes,
        })
    );
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { commit_tid: None }
    ));

    // T3 commits a valid write.
    assert_eq!(store.begin("T3", 0), StepOutcome::Ok);
    assert_eq!(store.write("T3", "OK", "good"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T3", false),
        StepOutcome::Committed {
            commit_tid: Some(_)
        }
    ));

    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    let stats = store.flush_durable_epoch().unwrap();
    assert_eq!(stats.epoch, 1);
    assert_eq!(stats.record_count, 1);

    let live_state = store.final_state();
    let live_tids = store.final_head_tids();
    assert_eq!(live_state.len(), 1);
    assert_eq!(live_state.get("OK").map(|v| v.as_ref()), Some("good"));
    assert!(!live_state.contains_key("BIG"));
    assert!(!live_state.contains_key(""));
    drop(store);

    let recovered = WalReader::recover(&wal_path, None, true).unwrap();
    assert_eq!(recovered.durable_epoch, 1);
    assert_eq!(recovered.recovered_records, 1);
    assert_eq!(recovered.final_state.len(), live_state.len());
    assert_eq!(
        recovered.final_state.get("OK").map(String::as_str),
        Some("good")
    );
    for (k, tid) in &live_tids {
        assert_eq!(recovered.final_head_tids.get(k.as_ref()), Some(tid));
    }
}

#[test]
fn store_wal_append_failure_aborts_before_publish_and_keeps_recovery_consistent() {
    let tmp = TempDir::new("store-wal-fail");
    let wal_path = tmp.path().join("fail.wal");

    let mut store = Store::new(1, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    store
        .attach_wal(WalWriter::open(&wal_path).unwrap())
        .unwrap();

    // Commit and durably flush epoch 1.
    assert_eq!(store.begin("T1", 0), StepOutcome::Ok);
    assert_eq!(store.write("T1", "K1", "v1"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T1", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    store.flush_durable_epoch().unwrap();

    // Poison the attached WAL via a simulated I/O error on epoch 2 flush.
    let mut wal = store.detach_wal().unwrap();
    wal.arm_simulated_io_error_once();
    store.attach_wal(wal).unwrap();

    assert_eq!(store.begin("T2", 0), StepOutcome::Ok);
    assert_eq!(store.write("T2", "K2", "v2"), StepOutcome::Ok);
    assert!(matches!(
        store.commit("T2", false),
        StepOutcome::Committed { .. }
    ));
    assert_eq!(store.advance_epoch(), StepOutcome::Ok);
    assert!(matches!(store.flush_durable_epoch(), Err(WalError::Io(_))));

    // Any subsequent write commit MUST abort BEFORE mutating live state because WAL append fails!
    assert_eq!(store.begin("T3", 0), StepOutcome::Ok);
    assert_eq!(store.write("T3", "K3", "must_not_publish"), StepOutcome::Ok);
    assert_eq!(
        store.write("T3", "K1", "must_not_overwrite"),
        StepOutcome::Ok
    );
    let outcome = store.commit("T3", false);
    assert!(
        matches!(
            outcome,
            StepOutcome::Aborted(AbortReason::WalAppendFailed { .. })
        ),
        "expected WalAppendFailed abort, got {outcome:?}"
    );
    assert_eq!(store.held_lock_count(), 0);
    assert_eq!(store.placeholder_count(), 0);
    assert!(!store.final_state().contains_key("K3"));
    assert_eq!(
        store.final_state().get("K1").map(|v| v.as_ref()),
        Some("v1")
    );

    // Flushing again fails closed with WriterPoisoned.
    assert_eq!(store.flush_durable_epoch(), Err(WalError::WriterPoisoned));
    drop(store);

    // Recovery preserves epoch 1 cleanly and contains zero trace of T3.
    let recovered = WalReader::recover(&wal_path, None, false).unwrap();
    assert_eq!(recovered.durable_epoch, 1);
    assert_eq!(
        recovered.final_state.get("K1").map(String::as_str),
        Some("v1")
    );
    assert!(!recovered.final_state.contains_key("K3"));
}

#[test]
fn attach_wal_and_concurrent_with_wal_reject_stale_durable_epoch_and_poisoned_wal() {
    let tmp = TempDir::new("wal-attach-guard");
    let wal_path = tmp.path().join("advanced.wal");

    // Create a WAL already at durable_epoch == 2.
    {
        let mut w = WalWriter::open(&wal_path).unwrap();
        for ep in 1..=2u32 {
            let tid =
                TidWord::try_new(TidVersion::try_new(ep, 1).unwrap(), false, true, false).unwrap();
            w.append_commit(WalRecord {
                commit_tid: tid,
                worker_id: 0,
                writes: vec![WalWriteEntry {
                    key: format!("E{ep}"),
                    value: Some(format!("v{ep}")),
                }],
            })
            .unwrap();
            w.flush_epoch(ep).unwrap();
        }
    }

    // 1. Single-threaded Store at global_epoch=1 or 2 rejects WAL at durable_epoch=2.
    let wal_ep2 = WalWriter::open(&wal_path).unwrap();
    assert_eq!(wal_ep2.durable_epoch(), 2);
    let mut store_ep2 =
        Store::new(2, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert_eq!(
        store_ep2.attach_wal(wal_ep2),
        Err(WalError::NonMonotonicEpoch {
            requested: 2,
            durable_epoch: 2,
        })
    );
    assert_eq!(store_ep2.durable_epoch(), 0);

    // Store at global_epoch=3 accepts WAL at durable_epoch=2.
    let wal_ep2_ok = WalWriter::open(&wal_path).unwrap();
    let mut store_ep3 =
        Store::new(3, &[], StoreLimits::default(), ProtocolMode::SiloStrict).unwrap();
    assert!(store_ep3.attach_wal(wal_ep2_ok).is_ok());
    assert_eq!(store_ep3.durable_epoch(), 2);

    // 2. ConcurrentStore at global_epoch=2 rejects WAL at durable_epoch=2.
    let wal_ep2_c = WalWriter::open(&wal_path).unwrap();
    let cstore_ep2 = ConcurrentStore::new(
        2,
        &[],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
        false,
    )
    .unwrap();
    assert!(matches!(
        cstore_ep2.with_wal(wal_ep2_c),
        Err(ConcurrentError::Wal(WalError::NonMonotonicEpoch {
            requested: 2,
            durable_epoch: 2,
        }))
    ));

    // 3. Poisoned WAL is rejected by both Store::attach_wal and ConcurrentStore::with_wal.
    let poison_path = tmp.path().join("poison_attach.wal");
    let mut pw1 = WalWriter::open(&poison_path).unwrap();
    pw1.arm_simulated_io_error_once();
    assert!(matches!(pw1.flush_epoch(1), Err(WalError::Io(_))));
    assert!(pw1.is_poisoned());
    assert_eq!(store_ep3.attach_wal(pw1), Err(WalError::WriterPoisoned));

    let poison_path2 = tmp.path().join("poison_attach2.wal");
    let mut pw2 = WalWriter::open(&poison_path2).unwrap();
    pw2.arm_simulated_io_error_once();
    assert!(matches!(pw2.flush_epoch(1), Err(WalError::Io(_))));
    let cstore_ep3 = ConcurrentStore::new(
        3,
        &[],
        StoreLimits::default(),
        ProtocolMode::SiloStrict,
        false,
    )
    .unwrap();
    assert!(matches!(
        cstore_ep3.with_wal(pw2),
        Err(ConcurrentError::Wal(WalError::WriterPoisoned))
    ));
}

use silo_occ_kernel::{
    parse_json_bytes, StoreError, TidError, TidVersion, TidWord, ABSENT_BIT, EPOCH_MASK,
    EPOCH_SHIFT, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES, LATEST_BIT, LOCK_BIT, SEQ_MASK,
    SEQ_MAX, SEQ_SHIFT, STATUS_MASK, VERSION_MASK,
};

#[test]
fn canonical_masks_and_constants() {
    assert_eq!(LOCK_BIT, 0x0000_0000_0000_0001);
    assert_eq!(LATEST_BIT, 0x0000_0000_0000_0002);
    assert_eq!(ABSENT_BIT, 0x0000_0000_0000_0004);
    assert_eq!(STATUS_MASK, 0x0000_0000_0000_0007);
    assert_eq!(SEQ_SHIFT, 3);
    assert_eq!(SEQ_MAX, 0x1FFF_FFFF);
    assert_eq!(SEQ_MAX, 536_870_911);
    assert_eq!(SEQ_MASK, 0x0000_0000_FFFF_FFF8);
    assert_eq!(EPOCH_SHIFT, 32);
    assert_eq!(EPOCH_MASK, 0xFFFF_FFFF_0000_0000);
    assert_eq!(VERSION_MASK, 0xFFFF_FFFF_FFFF_FFF8);
    assert_eq!(EPOCH_MASK | SEQ_MASK | STATUS_MASK, u64::MAX);
    assert_eq!(EPOCH_MASK & SEQ_MASK, 0);
    assert_eq!(SEQ_MASK & STATUS_MASK, 0);
    assert_eq!(EPOCH_MASK & STATUS_MASK, 0);

    assert_eq!(TidWord::ABSENT_UNSEEN.raw(), 0x0000_0000_0000_0006);
    assert_eq!(
        TidWord::ABSENT_LOCKED_PLACEHOLDER.raw(),
        0x0000_0000_0000_0007
    );
    assert_eq!(TidWord::GENESIS_PRESENT.raw(), 0x0000_0000_0000_000a);
    assert_eq!(TidWord::GENESIS_LOCKED.raw(), 0x0000_0000_0000_000b);
    assert_eq!(TidWord::GENESIS_ARCHIVED.raw(), 0x0000_0000_0000_0008);
}

#[test]
fn all_fixture_tid_word_vectors_round_trip_bit_exact() {
    let raw = std::fs::read("tests/fixtures.json").expect("read tests/fixtures.json");
    let doc = parse_json_bytes(&raw, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
        .expect("parse fixtures.json");

    let spec = doc.get("tid_layout_spec").expect("tid_layout_spec");
    assert_eq!(spec.get("bits").and_then(|v| v.as_u64()), Some(64));
    assert_eq!(
        spec.get("seq_max").and_then(|v| v.as_u64()),
        Some(SEQ_MAX as u64)
    );
    assert_eq!(
        spec.get("absent_bit").and_then(|v| v.as_str()),
        Some("0x0000000000000004")
    );
    assert_eq!(
        spec.get("latest_bit").and_then(|v| v.as_str()),
        Some("0x0000000000000002")
    );
    assert_eq!(
        spec.get("lock_bit").and_then(|v| v.as_str()),
        Some("0x0000000000000001")
    );
    assert_eq!(
        spec.get("status_mask").and_then(|v| v.as_str()),
        Some("0x0000000000000007")
    );
    assert_eq!(
        spec.get("version_mask").and_then(|v| v.as_str()),
        Some("0xfffffffffffffff8")
    );

    let vectors = doc
        .get("tid_word_vectors")
        .and_then(|v| v.as_array())
        .expect("tid_word_vectors array");
    assert_eq!(vectors.len(), 15, "expected 15 canonical TID word vectors");

    for vec_obj in vectors {
        let name = vec_obj.get("name").and_then(|v| v.as_str()).unwrap();
        let epoch = vec_obj.get("epoch").and_then(|v| v.as_u64()).unwrap() as u32;
        let seq = vec_obj.get("seq").and_then(|v| v.as_u64()).unwrap() as u32;
        let absent = vec_obj.get("absent").and_then(|v| v.as_bool()).unwrap();
        let latest = vec_obj.get("latest").and_then(|v| v.as_bool()).unwrap();
        let locked = vec_obj.get("locked").and_then(|v| v.as_bool()).unwrap();
        let expected_hex = vec_obj
            .get("expected_hex")
            .and_then(|v| v.as_str())
            .unwrap();
        let expected_u64 = vec_obj
            .get("expected_u64")
            .and_then(|v| v.as_u64())
            .unwrap();

        let ver = TidVersion::try_new(epoch, seq).expect("valid TidVersion");
        let word = TidWord::try_new(ver, absent, latest, locked).expect("valid TidWord");
        assert_eq!(word.raw(), expected_u64, "raw mismatch for {name}");
        assert_eq!(word.format_hex(), expected_hex, "hex mismatch for {name}");
        assert_eq!(word.epoch(), epoch, "epoch mismatch for {name}");
        assert_eq!(word.seq(), seq, "seq mismatch for {name}");
        assert_eq!(word.version(), ver, "version mismatch for {name}");
        assert_eq!(word.is_absent(), absent, "absent mismatch for {name}");
        assert_eq!(word.is_latest(), latest, "latest mismatch for {name}");
        assert_eq!(word.is_locked(), locked, "locked mismatch for {name}");

        let parsed = TidWord::parse_hex(expected_hex).expect("parse_hex");
        assert_eq!(parsed, word, "parse_hex round-trip for {name}");

        assert!(word.with_lock().is_locked());
        assert!(!word.without_lock().is_locked());
        assert!(!word.clear_latest().is_latest());
        assert_eq!(word.with_lock().version(), ver);
        assert_eq!(word.clear_latest().version(), ver);
    }
}

#[test]
fn version_ordering_matches_masked_raw_and_packed_u61() {
    let samples = [
        TidVersion::ZERO,
        TidVersion::GENESIS,
        TidVersion::try_new(0, SEQ_MAX).unwrap(),
        TidVersion::epoch_floor(1),
        TidVersion::try_new(1, 1).unwrap(),
        TidVersion::try_new(1, 2).unwrap(),
        TidVersion::try_new(1, SEQ_MAX).unwrap(),
        TidVersion::epoch_floor(2),
        TidVersion::try_new(2, 1).unwrap(),
        TidVersion::try_new(u32::MAX, 0).unwrap(),
        TidVersion::try_new(u32::MAX, 1).unwrap(),
        TidVersion::try_new(u32::MAX, SEQ_MAX).unwrap(),
    ];

    for i in 0..samples.len() {
        for j in 0..samples.len() {
            let a = samples[i];
            let b = samples[j];
            let wa = TidWord::try_new(a, i % 2 == 0, true, j % 2 == 0).unwrap();
            let wb = TidWord::try_new(b, j % 2 == 0, false, i % 2 == 0).unwrap();
            assert_eq!(
                a.cmp(&b),
                (wa.raw() & VERSION_MASK).cmp(&(wb.raw() & VERSION_MASK))
            );
            assert_eq!(a.cmp(&b), a.packed_u61().cmp(&b.packed_u61()));
        }
    }
}

#[test]
fn seq_out_of_range_and_bad_hex_rejected() {
    assert_eq!(
        TidVersion::try_new(1, SEQ_MAX + 1),
        Err(TidError::SeqOutOfRange { seq: SEQ_MAX + 1 })
    );
    assert_eq!(
        TidVersion::try_new(0, u32::MAX),
        Err(TidError::SeqOutOfRange { seq: u32::MAX })
    );

    // Strict lowercase 0x + 16 hex digits
    for bad in [
        "0x000000000000000A",
        "000000000000000a",
        "0x00000000000000a",
        "0x0000000000000000a",
        "0x000000000000000g",
        "",
        "0X000000000000000a",
    ] {
        assert!(
            matches!(
                TidWord::parse_hex(bad),
                Err(TidError::InvalidHexFormat { .. })
            ),
            "expected InvalidHexFormat for {bad:?}"
        );
    }
}

#[test]
fn checked_next_in_epoch_monotonicity_regression_and_overflow() {
    // Epoch 0 is reserved for genesis
    assert_eq!(
        TidVersion::checked_next_in_epoch(None, None, None, 0),
        Err(StoreError::InvalidInitialEpoch { initial_epoch: 0 })
    );

    // Basic epoch floor
    let v = TidVersion::checked_next_in_epoch(None, None, None, 1).unwrap();
    assert_eq!(v, TidVersion::try_new(1, 1).unwrap());

    // Max across read_max, write_max, worker_last, and epoch_floor
    let v = TidVersion::checked_next_in_epoch(
        Some(TidVersion::try_new(1, 3).unwrap()),
        Some(TidVersion::GENESIS),
        None,
        1,
    )
    .unwrap();
    assert_eq!(v, TidVersion::try_new(1, 4).unwrap());

    // Crossing into newer epoch resets seq to 1
    let v = TidVersion::checked_next_in_epoch(
        Some(TidVersion::try_new(1, 999).unwrap()),
        Some(TidVersion::try_new(1, 500).unwrap()),
        Some(TidVersion::try_new(1, 1234).unwrap()),
        2,
    )
    .unwrap();
    assert_eq!(v, TidVersion::try_new(2, 1).unwrap());

    // Epoch regression fails closed
    assert_eq!(
        TidVersion::checked_next_in_epoch(Some(TidVersion::try_new(3, 1).unwrap()), None, None, 2),
        Err(StoreError::EpochRegression {
            observed: 3,
            current: 2,
        })
    );

    // SEQ_MAX overflow fails closed without carrying into epoch + 1 or wrapping
    assert_eq!(
        TidVersion::checked_next_in_epoch(
            Some(TidVersion::try_new(1, SEQ_MAX).unwrap()),
            None,
            None,
            1
        ),
        Err(StoreError::TidSeqOverflow { epoch: 1 })
    );

    // u32::MAX epoch works up to SEQ_MAX and overflows cleanly at SEQ_MAX
    let max_ep_first = TidVersion::checked_next_in_epoch(None, None, None, u32::MAX).unwrap();
    assert_eq!(max_ep_first, TidVersion::try_new(u32::MAX, 1).unwrap());
    assert_eq!(
        TidVersion::checked_next_in_epoch(
            None,
            Some(TidVersion::try_new(u32::MAX, SEQ_MAX).unwrap()),
            None,
            u32::MAX
        ),
        Err(StoreError::TidSeqOverflow { epoch: u32::MAX })
    );
}

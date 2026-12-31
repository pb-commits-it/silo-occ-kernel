use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;

use silo_occ_kernel::{
    parse_json_bytes, ProtocolMode, StepOutcome, Store, StoreLimits, WalWriter,
    HARD_MAX_INPUT_BYTES, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES, WAL_FRAME_HEADER_BYTES,
    WAL_HEADER_FRAME_BYTES,
};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_silo-occ-kernel")
}

/// Pure-stdlib SHA-256 (FIPS 180-4) for verifying frozen fixture parity without external crates.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[test]
fn frozen_fixtures_parity_and_sha256_pin() {
    let tests_fx = std::fs::read("tests/fixtures.json").expect("read tests/fixtures.json");
    let s1_fx = std::fs::read("fixtures/s1_traces.json").expect("read fixtures/s1_traces.json");
    assert_eq!(
        tests_fx, s1_fx,
        "fixtures/s1_traces.json drifted from tests/fixtures.json"
    );
    assert_eq!(
        sha256_hex(&tests_fx),
        "3dba36908186ffaa87d8cda7e64c7c7ae38362f323d04da899dc411ce1b5d7a9"
    );
}

#[test]
fn cli_verify_fixture_and_self_check_are_deterministic_and_exit_0() {
    let out1 = Command::new(bin())
        .args(["verify-fixture", "tests/fixtures.json", "--format", "json"])
        .output()
        .expect("spawn verify-fixture");
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let out2 = Command::new(bin())
        .args([
            "verify-fixture",
            "fixtures/s1_traces.json",
            "--format",
            "json",
        ])
        .output()
        .expect("spawn verify-fixture 2");
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(
        out1.stdout, out2.stdout,
        "verify-fixture output must be byte-identical"
    );

    let parsed = parse_json_bytes(&out1.stdout, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)
        .expect("valid canonical JSON");
    assert_eq!(parsed.get("verdict").and_then(|v| v.as_str()), Some("pass"));
    assert_eq!(parsed.get("passed").and_then(|v| v.as_u64()), Some(17));
    assert_eq!(parsed.get("failed").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(
        parsed.get("tid_vectors_passed").and_then(|v| v.as_u64()),
        Some(15)
    );

    // Single case filter
    let one = Command::new(bin())
        .args([
            "verify-fixture",
            "tests/fixtures.json",
            "--case",
            "F09_epoch_advance_during_commit_strict",
            "--format",
            "json",
        ])
        .output()
        .expect("spawn --case");
    assert_eq!(one.status.code(), Some(0));
    let one_doc = parse_json_bytes(&one.stdout, 16, 1024).unwrap();
    assert_eq!(one_doc.get("passed").and_then(|v| v.as_u64()), Some(1));

    // Unknown --case -> exit 2
    let bad_case = Command::new(bin())
        .args([
            "verify-fixture",
            "tests/fixtures.json",
            "--case",
            "NO_SUCH_CASE",
        ])
        .output()
        .expect("spawn bad --case");
    assert_eq!(bad_case.status.code(), Some(2));

    // self-check determinism
    let sc1 = Command::new(bin())
        .args(["self-check", "--format", "json"])
        .output()
        .expect("spawn self-check 1");
    let sc2 = Command::new(bin())
        .args(["self-check", "--format", "json"])
        .output()
        .expect("spawn self-check 2");
    assert_eq!(sc1.status.code(), Some(0));
    assert_eq!(sc2.status.code(), Some(0));
    assert_eq!(sc1.stdout, sc2.stdout, "self-check must be byte-identical");
}

#[test]
fn cli_run_trace_exit_codes_0_1_2_and_defect_override() {
    let dir = std::env::temp_dir().join(format!("silo-occ-cli-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Write-skew trace file (protocol_mode = defect_validate_before_lock in file)
    let trace_path = dir.join("write_skew.json");
    let trace_json = r#"{
        "protocol_mode": "defect_validate_before_lock",
        "initial_epoch": 1,
        "initial_records": [
            {"key": "A", "value": "1", "tid_hex": "0x000000000000000a"},
            {"key": "B", "value": "1", "tid_hex": "0x000000000000000a"}
        ],
        "commands": [
            {"op": "Begin", "tx": "T1", "worker_id": 0},
            {"op": "Begin", "tx": "T2", "worker_id": 0},
            {"op": "Read", "tx": "T1", "key": "A"},
            {"op": "Read", "tx": "T2", "key": "B"},
            {"op": "Write", "tx": "T1", "key": "B", "value": "0"},
            {"op": "Write", "tx": "T2", "key": "A", "value": "0"},
            {"op": "CommitNextPhaseIfActive", "tx": "T1"},
            {"op": "CommitNextPhaseIfActive", "tx": "T2"},
            {"op": "CommitNextPhaseIfActive", "tx": "T1"},
            {"op": "CommitNextPhaseIfActive", "tx": "T2"},
            {"op": "CommitNextPhaseIfActive", "tx": "T1"},
            {"op": "CommitNextPhaseIfActive", "tx": "T2"}
        ]
    }"#;
    std::fs::write(&trace_path, trace_json).unwrap();

    // Without --defect: honors file protocol_mode (defect_validate_before_lock) -> exit 1
    let red = Command::new(bin())
        .arg("run-trace")
        .arg(&trace_path)
        .output()
        .unwrap();
    assert_eq!(red.status.code(), Some(1));
    let red_doc = parse_json_bytes(&red.stdout, 16, 4096).unwrap();
    assert_eq!(
        red_doc.get("dsg_verdict").and_then(|v| v.as_str()),
        Some("cycle")
    );

    // With --defect none: overrides to SiloStrict -> exit 0
    let green1 = Command::new(bin())
        .arg("run-trace")
        .arg(&trace_path)
        .args(["--defect", "none", "--format", "json"])
        .output()
        .unwrap();
    let green2 = Command::new(bin())
        .arg("run-trace")
        .arg(&trace_path)
        .args(["--defect", "none", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(green1.status.code(), Some(0));
    assert_eq!(green1.stdout, green2.stdout);
    let green_doc = parse_json_bytes(&green1.stdout, 16, 4096).unwrap();
    assert_eq!(
        green_doc.get("dsg_verdict").and_then(|v| v.as_str()),
        Some("acyclic")
    );

    // Malformed JSON -> exit 2
    let bad_json = dir.join("bad.json");
    std::fs::write(&bad_json, "{not json").unwrap();
    let r = Command::new(bin())
        .arg("run-trace")
        .arg(&bad_json)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!r.stderr.is_empty());

    // Oversized > 256 KiB -> exit 2
    let big_json = dir.join("big.json");
    std::fs::write(&big_json, vec![b' '; HARD_MAX_INPUT_BYTES + 1]).unwrap();
    let r = Command::new(bin())
        .arg("run-trace")
        .arg(&big_json)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));

    // Bad seed -> exit 2
    let bad_seed = dir.join("bad_seed.json");
    std::fs::write(
        &bad_seed,
        r#"{"initial_epoch":1,"initial_records":[{"key":"A","value":"1","tid_hex":"0x000000000000000b"}],"commands":[]}"#,
    )
    .unwrap();
    let r = Command::new(bin())
        .arg("run-trace")
        .arg(&bad_seed)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));

    // Unknown --defect & missing args -> exit 2
    let r = Command::new(bin())
        .arg("run-trace")
        .arg(&trace_path)
        .args(["--defect", "not_a_real_defect"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));

    let r = Command::new(bin()).output().unwrap();
    assert_eq!(r.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_non_utf8_argv_exits_2_without_panic() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let bad_arg = OsString::from_vec(vec![b'x', 0xFF, 0xFE, b'y']);
    let out = Command::new(bin())
        .arg(bad_arg)
        .output()
        .expect("spawn cli");
    assert_eq!(out.status.code(), Some(2));
    assert!(!out.stderr.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked"),
        "CLI panicked on non-UTF-8 argv: {stderr}"
    );
}

#[test]
fn cli_replay_wal_exit_codes_0_1_2_and_determinism() {
    let dir = std::env::temp_dir().join(format!("silo-occ-replay-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let wal_path = dir.join("replay.wal");
    let ckpt_path = dir.join("replay.ckpt");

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

        store.checkpoint_and_reset_wal(&ckpt_path, 1).unwrap();

        store.begin("T2", 0);
        store.write("T2", "B", "b2");
        assert!(matches!(
            store.commit("T2", false),
            StepOutcome::Committed { .. }
        ));
        store.advance_epoch();
        store.flush_durable_epoch().unwrap();
    }

    // 1. Clean recovery with checkpoint -> exit 0, byte-identical across runs, sorted JSON keys.
    let ok1 = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .arg("--checkpoint")
        .arg(&ckpt_path)
        .args(["--strict-tail", "--format", "json"])
        .output()
        .unwrap();
    let ok2 = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .arg("--checkpoint")
        .arg(&ckpt_path)
        .args(["--strict-tail", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(
        ok1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok1.stderr)
    );
    assert_eq!(ok1.stdout, ok2.stdout);
    let doc = parse_json_bytes(&ok1.stdout, 16, 4096).unwrap();
    assert_eq!(doc.get("verdict").and_then(|v| v.as_str()), Some("ok"));
    assert_eq!(
        doc.get("checkpoint_epoch").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(doc.get("durable_epoch").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        doc.get("final_state")
            .and_then(|s| s.get("A"))
            .and_then(|v| v.as_str()),
        Some("a1")
    );
    assert_eq!(
        doc.get("final_state")
            .and_then(|s| s.get("B"))
            .and_then(|v| v.as_str()),
        Some("b2")
    );

    // 2. Omitting required checkpoint after reset -> exit 1 (structural failure).
    let no_ckpt = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(no_ckpt.status.code(), Some(1));

    // 3. Torn tail: default exits 0 with truncated_tail_bytes > 0; --strict-tail exits 1!
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(b"TORN_TAIL_BYTES").unwrap();
    }
    let torn_ok = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .arg("--checkpoint")
        .arg(&ckpt_path)
        .output()
        .unwrap();
    assert_eq!(torn_ok.status.code(), Some(0));
    let torn_doc = parse_json_bytes(&torn_ok.stdout, 16, 4096).unwrap();
    assert_eq!(
        torn_doc
            .get("truncated_tail_bytes")
            .and_then(|v| v.as_u64()),
        Some(15)
    );

    let torn_strict = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .arg("--checkpoint")
        .arg(&ckpt_path)
        .arg("--strict-tail")
        .output()
        .unwrap();
    assert_eq!(torn_strict.status.code(), Some(1));

    // 4. Bit-flip in non-tail frame -> exit 1.
    let mut raw = std::fs::read(&wal_path).unwrap();
    raw[WAL_HEADER_FRAME_BYTES + WAL_FRAME_HEADER_BYTES] ^= 0x55;
    std::fs::write(&wal_path, &raw).unwrap();
    let corrupt = Command::new(bin())
        .arg("replay-wal")
        .arg(&wal_path)
        .arg("--checkpoint")
        .arg(&ckpt_path)
        .output()
        .unwrap();
    assert_eq!(corrupt.status.code(), Some(1));

    // 5. Missing WAL file & CLI usage error -> exit 2.
    let missing = Command::new(bin())
        .arg("replay-wal")
        .arg(dir.join("does_not_exist.wal"))
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    let no_arg = Command::new(bin()).arg("replay-wal").output().unwrap();
    assert_eq!(no_arg.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_bench_smoke_emit_plates_and_exit_2_on_bad_args() {
    let dir = std::env::temp_dir().join(format!("silo-occ-bench-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let out = Command::new(bin())
        .args([
            "bench",
            "--workload",
            "ycsb-a",
            "--threads",
            "1,2",
            "--ops-per-thread",
            "40",
            "--keys",
            "32",
            "--backoff",
            "adaptive",
            "--wal",
            "off",
            "--format",
            "json",
            "--emit-plates",
        ])
        .arg(&dir)
        .output()
        .expect("spawn bench");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc = parse_json_bytes(&out.stdout, 16, 4096).expect("valid bench JSON");
    assert_eq!(
        doc.get("results")
            .and_then(|v| v.as_array())
            .map(<[silo_occ_kernel::JsonValue]>::len),
        Some(2)
    );
    assert!(dir.join("silo_v02_architecture.svg").is_file());
    assert!(dir.join("ycsb_throughput_scaling.svg").is_file());

    let bad = Command::new(bin())
        .args(["bench", "--workload", "not_a_workload"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

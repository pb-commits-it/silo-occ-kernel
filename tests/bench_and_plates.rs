#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use silo_occ_kernel::{
    parse_json_bytes, render_architecture_svg, run_benchmarks, write_bench_report_json,
    BenchBackoffKind, BenchConfig, BenchWorkload,
};

fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("resolve current directory"))
}

#[test]
fn smoke_test_all_ycsb_workloads_and_wal_mode() {
    let cfg = BenchConfig {
        workloads: vec![
            BenchWorkload::YcsbA,
            BenchWorkload::YcsbAUniform,
            BenchWorkload::YcsbB,
            BenchWorkload::YcsbC,
            BenchWorkload::YcsbE,
        ],
        thread_counts: vec![1, 2],
        ops_per_thread: 50,
        keys: 64,
        backoff: BenchBackoffKind::Adaptive,
        wal_enabled: false,
    };

    let report = run_benchmarks(&cfg).expect("run smoke benchmarks");
    assert_eq!(report.results.len(), 10);
    for cell in &report.results {
        assert!(
            cell.committed_txns > 0,
            "expected > 0 committed txns for {:?} @ {}T",
            cell.workload,
            cell.threads
        );
        assert_eq!(
            cell.abort_breakdown.history_cap_exceeded, 0,
            "smoke workload should not exceed history cap"
        );
    }

    // Verify canonical sorted-key JSON round-trip.
    let mut buf = Vec::new();
    write_bench_report_json(&report, &mut buf).unwrap();
    let parsed = parse_json_bytes(&buf, 16, 4_096).expect("valid bench JSON");
    assert_eq!(
        parsed
            .get("results")
            .and_then(|v| v.as_array())
            .map(<[silo_occ_kernel::JsonValue]>::len),
        Some(10)
    );

    // Smoke test --wal on path cleanly.
    let wal_cfg = BenchConfig {
        workloads: vec![BenchWorkload::YcsbA],
        thread_counts: vec![2],
        ops_per_thread: 40,
        keys: 32,
        backoff: BenchBackoffKind::Exp,
        wal_enabled: true,
    };
    let wal_rep = run_benchmarks(&wal_cfg).expect("run wal smoke benchmark");
    assert_eq!(wal_rep.results.len(), 1);
    assert!(wal_rep.results[0].committed_txns > 0);
}

#[test]
fn architecture_svg_plate_is_byte_for_byte_reproducible() {
    let root = manifest_dir();
    let committed = fs::read_to_string(root.join("docs/plates/silo_v02_architecture.svg"))
        .expect("read docs/plates/silo_v02_architecture.svg");
    let regenerated = render_architecture_svg();
    assert_eq!(
        committed, regenerated,
        "docs/plates/silo_v02_architecture.svg drifted from render_architecture_svg()"
    );
}

#[test]
fn throughput_svg_plate_structural_and_self_contained_checks() {
    let root = manifest_dir();
    let svg = fs::read_to_string(root.join("docs/plates/ycsb_throughput_scaling.svg"))
        .expect("read docs/plates/ycsb_throughput_scaling.svg");

    let trimmed = svg.trim();
    assert!(
        trimmed.starts_with("<svg ") && trimmed.ends_with("</svg>"),
        "throughput SVG must be a standalone <svg>...</svg> document"
    );
    let ns_attr = "xmlns=\"http://www.w3.org/2000/svg\"";
    assert!(
        trimmed.contains(ns_attr),
        "throughput SVG must declare exact SVG namespace"
    );

    // Structural checks only (never assert on measured throughput numbers or regenerate-compare).
    for expected_label in [
        "ycsb-a",
        "ycsb-b",
        "ycsb-c",
        "ycsb-e",
        "Throughput (tx/s)",
        "Threads",
    ] {
        assert!(
            trimmed.contains(expected_label),
            "throughput SVG missing expected label {expected_label:?}"
        );
    }

    let stripped = trimmed.replace(ns_attr, "").to_ascii_lowercase();
    for forbidden in [
        "<script",
        "xlink:href",
        "href=",
        "http://",
        "https://",
        "data:",
    ] {
        assert!(
            !stripped.contains(forbidden),
            "throughput SVG contains forbidden external/script token {forbidden:?}"
        );
    }
}

#![forbid(unsafe_code)]

//! Public-release hygiene regression tests for tracked documentation, manifest metadata,
//! and source/test text.

use std::fs;
use std::path::{Path, PathBuf};

const FROZEN_FIXTURE_SHA256: &str =
    "3dba36908186ffaa87d8cda7e64c7c7ae38362f323d04da899dc411ce1b5d7a9";

fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("resolve current directory"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn collect_public_text_files(
    root: &Path,
    include_license: bool,
    include_self: bool,
) -> Vec<PathBuf> {
    let mut files = vec![root.join("README.md"), root.join("Cargo.toml")];
    if include_license {
        let license = root.join("LICENSE");
        if license.is_file() {
            files.push(license);
        }
    }
    collect_rs_files(&root.join("src"), &mut files);
    collect_rs_files(&root.join("tests"), &mut files);
    if !include_self {
        let self_path = root.join("tests").join("public_hygiene.rs");
        files.retain(|p| p != &self_path);
    }
    files
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[test]
fn no_unpublished_internal_ids_or_stale_figures_in_public_files() {
    let root = manifest_dir();
    let files = collect_public_text_files(&root, false, false);

    // Split sensitive patterns with concat! so this test does not embed the rejected tokens verbatim.
    let forbidden: &[(&str, &str)] = &[
        (
            "unpublished plan section citation",
            concat!("Plan ", "\u{00A7}", "4.1"),
        ),
        ("section-sign character", "\u{00A7}"),
        ("unpublished witness label", concat!("C", "E", "2")),
        ("unpublished review label", concat!("R", "1's")),
        ("unverified external cycle count", concat!("114 ", "cycles")),
        ("unverified external write count", concat!("9,405 ", "late")),
        (
            "undefined anomaly label",
            concat!("distinct-worker ", "P", "1"),
        ),
        (
            "unpublished review finding pair",
            concat!("R", "2 ", "F", "2"),
        ),
        ("unpublished earlier bound", concat!("(> old ", "330)")),
        ("unpublished acceptance label", concat!("A", "C", "-11")),
        ("unpublished acceptance fn prefix", concat!("a", "c", "11_")),
        (
            "unpublished finding pair label",
            concat!("F", "3 / ", "F", "4"),
        ),
        (
            "unpublished barrier finding label",
            concat!("F", "2 barrier"),
        ),
        ("unpublished codec finding label", concat!("F", "3:")),
        ("unpublished codec parenthetical", concat!("(", "F", "3 ")),
        (
            "unpublished barrier test fn prefix",
            concat!("fn ", "f", "2_"),
        ),
        (
            "unpublished codec test fn prefix",
            concat!("fn ", "f", "3_"),
        ),
    ];

    let mut hits = Vec::new();
    for path in files {
        let rel = display_rel(&root, &path);
        let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (line_idx, line) in content.lines().enumerate() {
            let line_no = line_idx + 1;
            for &(desc, needle) in forbidden {
                if line.contains(needle) {
                    hits.push(format!("{rel}:{line_no}: matched {desc}"));
                }
            }
        }
    }

    assert!(
        hits.is_empty(),
        "found {} unpublished internal reference(s):\n{}",
        hits.len(),
        hits.join("\n")
    );
}

#[test]
fn readme_documents_frozen_fixture_provenance_without_mutating_fixtures() {
    let root = manifest_dir();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains(FROZEN_FIXTURE_SHA256),
        "README.md must document the frozen fixture SHA-256 pin ({FROZEN_FIXTURE_SHA256})"
    );
    assert!(
        readme.contains("executed_against_implementation"),
        "README.md must explain the preserved executed_against_implementation provenance field"
    );
    assert!(
        readme.contains("fixtures/s1_traces.json") && readme.contains("tests/fixtures.json"),
        "README.md must name both frozen fixture paths"
    );

    let s1_fx =
        fs::read(root.join("fixtures/s1_traces.json")).expect("read fixtures/s1_traces.json");
    let tests_fx = fs::read(root.join("tests/fixtures.json")).expect("read tests/fixtures.json");
    assert!(
        !s1_fx.is_empty(),
        "fixtures/s1_traces.json must not be empty"
    );
    assert_eq!(
        s1_fx, tests_fx,
        "fixtures/s1_traces.json and tests/fixtures.json must remain byte-identical"
    );
}

#[test]
fn zero_github_dir_and_license_compatibility() {
    let root = manifest_dir();
    assert!(
        !root.join(".github").exists(),
        ".github directory must remain absent from the repository"
    );

    let license_path = root.join("LICENSE");
    assert!(license_path.is_file(), "root LICENSE file must exist");
    let license = fs::read_to_string(&license_path).expect("read LICENSE");
    assert!(
        license.contains("MIT License"),
        "LICENSE must contain the MIT License header"
    );
    assert!(
        license.contains("Copyright (c) 2026 pb-commits-it"),
        "LICENSE must name the repository copyright holder"
    );
    assert!(
        license.contains("Permission is hereby granted, free of charge"),
        "LICENSE must contain standard MIT grant language"
    );

    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        manifest.contains("license = \"MIT\""),
        "Cargo.toml must declare license = \"MIT\""
    );
    assert!(
        manifest.contains("repository = \"https://github.com/pb-commits-it/silo-occ-kernel\""),
        "Cargo.toml must declare the repository URL"
    );
    assert!(
        manifest.contains("publish = false"),
        "Cargo.toml must retain publish = false"
    );
}

#[test]
fn zero_bidi_controls_cr_nul_or_coauthor_trailers_in_public_files() {
    let root = manifest_dir();
    let files = collect_public_text_files(&root, true, true);
    let coauthor_header = concat!("co-authored", "-by:");

    let mut violations = Vec::new();
    for path in files {
        let rel = display_rel(&root, &path);
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        if bytes.contains(&0) {
            violations.push(format!("{rel}: contains NUL byte"));
        }
        if bytes.contains(&b'\r') {
            violations.push(format!("{rel}: contains CR (0x0D) byte"));
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s,
            Err(e) => {
                violations.push(format!("{rel}: invalid UTF-8: {e}"));
                continue;
            }
        };
        for (line_idx, line) in text.lines().enumerate() {
            let line_no = line_idx + 1;
            for ch in line.chars() {
                if matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
                    violations.push(format!(
                        "{rel}:{line_no}: contains Unicode bidi control U+{:04X}",
                        ch as u32
                    ));
                }
            }
            if line.to_ascii_lowercase().contains(coauthor_header) {
                violations.push(format!("{rel}:{line_no}: contains co-author trailer"));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found {} text hygiene violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

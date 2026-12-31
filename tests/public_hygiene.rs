#![forbid(unsafe_code)]

//! Public-release hygiene regression tests for tracked documentation, manifest metadata,
//! lockfile external-dependency invariance, and source/test text.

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

fn collect_public_text_files(root: &Path, include_license: bool) -> Vec<PathBuf> {
    let mut files = vec![root.join("README.md"), root.join("Cargo.toml")];
    if include_license {
        let license = root.join("LICENSE");
        if license.is_file() {
            files.push(license);
        }
    }
    collect_rs_files(&root.join("src"), &mut files);
    collect_rs_files(&root.join("tests"), &mut files);
    files
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[test]
fn cargo_lock_has_zero_external_packages() {
    let root = manifest_dir();
    let lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");

    let mut package_names: Vec<String> = Vec::new();
    let mut in_package = false;
    for raw_line in lock.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            in_package = false;
            continue;
        }
        if in_package {
            if let Some(rest) = line.strip_prefix("name = \"") {
                if let Some(name) = rest.strip_suffix('"') {
                    package_names.push(name.to_string());
                }
            }
        }
    }

    assert_eq!(
        package_names,
        vec!["silo-occ-kernel".to_string()],
        "Cargo.lock must contain solely the root crate with zero external packages"
    );

    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        manifest.contains("rust-version = \"1.85.0\""),
        "Cargo.toml must declare rust-version = \"1.85.0\""
    );
    let mut section = String::new();
    for raw_line in manifest.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        assert!(
            section != "[dependencies]"
                && section != "[dev-dependencies]"
                && section != "[build-dependencies]",
            "Cargo.toml must keep {section} empty, found entry: {line}"
        );
    }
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
    let files = collect_public_text_files(&root, true);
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

#[test]
fn scripts_and_svg_plates_are_clean_and_self_contained() {
    let root = manifest_dir();
    let coauthor_header = concat!("co-authored", "-by:");
    let svg_ns = "xmlns=\"http://www.w3.org/2000/svg\"";

    let verify_sh = root.join("scripts/verify.sh");
    assert!(verify_sh.is_file(), "scripts/verify.sh must exist");
    let sh_bytes = fs::read(&verify_sh).expect("read scripts/verify.sh");
    assert!(!sh_bytes.contains(&0), "scripts/verify.sh contains NUL");
    assert!(!sh_bytes.contains(&b'\r'), "scripts/verify.sh contains CR");
    let sh_text = std::str::from_utf8(&sh_bytes).expect("scripts/verify.sh valid UTF-8");
    assert!(
        sh_text.starts_with("#!/usr/bin/env bash\n") && sh_text.contains("set -euo pipefail"),
        "scripts/verify.sh must start with bash shebang and set -euo pipefail"
    );
    assert!(
        !sh_text.to_ascii_lowercase().contains(coauthor_header),
        "scripts/verify.sh contains co-author trailer"
    );

    for rel in [
        "docs/plates/silo_v02_architecture.svg",
        "docs/plates/ycsb_throughput_scaling.svg",
    ] {
        let p = root.join(rel);
        assert!(p.is_file(), "{rel} must exist");
        let bytes = fs::read(&p).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(!bytes.contains(&0), "{rel} contains NUL");
        assert!(!bytes.contains(&b'\r'), "{rel} contains CR");
        let txt = std::str::from_utf8(&bytes).unwrap_or_else(|e| panic!("{rel} UTF-8: {e}"));
        for ch in txt.chars() {
            assert!(
                !matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'),
                "{rel} contains bidi control U+{:04X}",
                ch as u32
            );
        }
        assert!(
            !txt.to_ascii_lowercase().contains(coauthor_header),
            "{rel} contains co-author trailer"
        );
        let trimmed = txt.trim();
        assert!(
            trimmed.starts_with("<svg ") && trimmed.ends_with("</svg>"),
            "{rel} must be a standalone <svg>...</svg>"
        );
        assert!(
            trimmed.contains(svg_ns),
            "{rel} must declare exact {svg_ns}"
        );
        let without_ns = trimmed.replace(svg_ns, "").to_ascii_lowercase();
        for bad in [
            "<script",
            "xlink:href",
            "href=",
            "http://",
            "https://",
            "data:",
        ] {
            assert!(
                !without_ns.contains(bad),
                "{rel} contains forbidden construct {bad:?}"
            );
        }
    }
}

#[test]
fn strict_top_level_tree_allowlist_when_enabled() {
    if std::env::var("SILO_STRICT_TREE").as_deref() != Ok("1") {
        return;
    }
    let root = manifest_dir();
    let allowlist = [
        ".gitignore",
        "Cargo.lock",
        "Cargo.toml",
        "LICENSE",
        "README.md",
        "docs",
        "fixtures",
        "scripts",
        "src",
        "tests",
    ];
    let mut unexpected = Vec::new();
    for entry in fs::read_dir(&root).expect("read_dir root") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || name == "target" {
            continue;
        }
        if !allowlist.contains(&name.as_str()) {
            unexpected.push(name);
        }
    }
    unexpected.sort();
    assert!(
        unexpected.is_empty(),
        "unexpected top-level tree entry(ies) under SILO_STRICT_TREE=1: {}",
        unexpected.join(", ")
    );
}

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/silo-verify.XXXXXX")"
trap 'rm -rf "$tmp_dir"' EXIT

echo "[1/7] Checking rustfmt..."
cargo fmt --check

echo "[2/7] Checking clippy (default + mutants)..."
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings

echo "[3/7] Running test suite (default + mutants)..."
cargo test --offline --locked
cargo test --offline --locked --features mutants

echo "[4/7] Checking MSRV 1.85.0..."
has_msrv=0
if command -v rustup >/dev/null 2>&1; then
  toolchains="$(rustup toolchain list)"
  case "$toolchains" in
    *1.85.0*) has_msrv=1 ;;
    *) has_msrv=0 ;;
  esac
fi

if [ "${VERIFY_REQUIRE_MSRV:-0}" = "1" ] && [ "$has_msrv" -ne 1 ]; then
  echo "FAIL: VERIFY_REQUIRE_MSRV=1 but rustup toolchain 1.85.0 is not installed" >&2
  exit 1
fi

if [ "$has_msrv" -eq 1 ]; then
  msrv_target="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/msrv-1.85.0"
  CARGO_TARGET_DIR="$msrv_target" cargo +1.85.0 clippy --offline --locked --all-targets -- -D warnings
  CARGO_TARGET_DIR="$msrv_target" cargo +1.85.0 clippy --offline --locked --all-targets --features mutants -- -D warnings
  CARGO_TARGET_DIR="$msrv_target" cargo +1.85.0 test --offline --locked
  CARGO_TARGET_DIR="$msrv_target" cargo +1.85.0 test --offline --locked --features mutants
fi

echo "[5/7] Running deterministic CLI verification..."
fx1="$tmp_dir/fx1.json"
fx2="$tmp_dir/fx2.json"
cargo run --offline --locked -- verify-fixture fixtures/s1_traces.json --format json > "$fx1"
cargo run --offline --locked -- verify-fixture fixtures/s1_traces.json --format json > "$fx2"
cmp -s "$fx1" "$fx2"

sc1="$tmp_dir/sc1.json"
sc2="$tmp_dir/sc2.json"
cargo run --offline --locked -- self-check --format json > "$sc1"
cargo run --offline --locked -- self-check --format json > "$sc2"
cmp -s "$sc1" "$sc2"

smoke_wal="$tmp_dir/smoke.wal"
smoke_out="$tmp_dir/smoke_replay.json"
python3 -I -B - "$smoke_wal" <<'PY'
import pathlib, struct, sys, zlib

wal_path = pathlib.Path(sys.argv[1])
salt = 0x1234_5678_9ABC_DEF1

def crc_salted(s: int, data: bytes) -> int:
    return zlib.crc32(data, zlib.crc32(struct.pack("<Q", s))) & 0xFFFFFFFF

# 1. WalHeader (44 bytes, base_epoch=0, unsalted CRC32)
hdr_body = b"SILOWAL2" + struct.pack("<HHIII", 1, 3, 0, 0, 16) + struct.pack("<IIQ", 0, 0, salt)
hdr_frame = hdr_body + struct.pack("<I", zlib.crc32(hdr_body) & 0xFFFFFFFF)

# 2. EpochBatch(epoch=1, 1 record: key="SMOKE", val="ok", tid=(1,1) latest=1)
tid_raw = (1 << 32) | (1 << 3) | 2
rec = struct.pack("<QII", tid_raw, 0, 1) + struct.pack("<I", 5) + b"SMOKE" + b"\x01" + struct.pack("<I", 2) + b"ok"
batch_body = b"SILOWAL2" + struct.pack("<HHIII", 1, 1, 1, 1, len(rec)) + rec
batch_crc = crc_salted(salt, batch_body)
batch_frame = batch_body + struct.pack("<I", batch_crc)

# 3. DurableEpochMarker(epoch=1)
combined_crc = crc_salted(salt, struct.pack("<I", batch_crc))
mk_body = b"SILOWAL2" + struct.pack("<HHIII", 1, 2, 1, 0, 16) + struct.pack("<IQI", 1, len(batch_frame), combined_crc)
mk_frame = mk_body + struct.pack("<I", crc_salted(salt, mk_body))

wal_path.write_bytes(hdr_frame + batch_frame + mk_frame)
PY

cargo run --offline --locked -- replay-wal "$smoke_wal" --strict-tail --format json > "$smoke_out"

bench_out="$tmp_dir/bench_smoke.json"
cargo run --offline --locked -- bench --workload ycsb-a --threads 2 --ops-per-thread 100 --format json > "$bench_out"

python3 -I -B - "$smoke_out" "$bench_out" <<'PY'
import json, pathlib, sys

replay = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if replay.get("verdict") != "ok" or replay.get("durable_epoch") != 1:
    raise SystemExit(f"FAIL: unexpected replay-wal smoke output: {replay!r}")
if replay.get("final_state", {}).get("SMOKE") != "ok":
    raise SystemExit(f"FAIL: replay-wal smoke did not recover SMOKE=ok: {replay!r}")

bench = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
results = bench.get("results", [])
if len(results) != 1 or results[0].get("workload") != "ycsb-a" or results[0].get("threads") != 2:
    raise SystemExit(f"FAIL: unexpected bench smoke output: {bench!r}")
if results[0].get("committed_txns", 0) < 1:
    raise SystemExit(f"FAIL: bench smoke reported 0 committed transactions: {bench!r}")
PY

echo "[6/7] Verifying Cargo.toml and Cargo.lock metadata..."
python3 -I -B - "$ROOT_DIR" <<'PY'
import pathlib, sys, tomllib

root = pathlib.Path(sys.argv[1])
manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest.get("package", {})

for dep_section in ("dependencies", "dev-dependencies", "build-dependencies"):
    deps = manifest.get(dep_section, {})
    if deps:
        raise SystemExit(f"FAIL: Cargo.toml [{dep_section}] must be empty, found {deps!r}")

if pkg.get("publish") is not False:
    raise SystemExit(f"FAIL: Cargo.toml publish must be false, got {pkg.get('publish')!r}")
if pkg.get("license") != "MIT":
    raise SystemExit(f"FAIL: Cargo.toml license must be MIT, got {pkg.get('license')!r}")
if pkg.get("rust-version") != "1.85.0":
    raise SystemExit(f"FAIL: Cargo.toml rust-version must be 1.85.0, got {pkg.get('rust-version')!r}")
if pkg.get("version") != "0.2.0":
    raise SystemExit(f"FAIL: Cargo.toml version must be 0.2.0, got {pkg.get('version')!r}")

lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
pkgs = lock.get("package", [])
if len(pkgs) != 1 or pkgs[0].get("name") != "silo-occ-kernel" or pkgs[0].get("version") != "0.2.0":
    raise SystemExit(f"FAIL: Cargo.lock must contain solely silo-occ-kernel 0.2.0, found {pkgs!r}")
PY

echo "[7/7] Verifying public hygiene, frozen fixtures, SVG plates, and optional strict tree..."
python3 -I -B - "$ROOT_DIR" "${VERIFY_STRICT_TREE:-0}" <<'PY'
import hashlib, pathlib, sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1])
strict_tree = sys.argv[2] == "1"
expected_fixture_sha = "3dba36908186ffaa87d8cda7e64c7c7ae38362f323d04da899dc411ce1b5d7a9"

if (root / ".github").exists():
    raise SystemExit("FAIL: .github directory must remain absent")

fx1 = (root / "fixtures" / "s1_traces.json").read_bytes()
fx2 = (root / "tests" / "fixtures.json").read_bytes()
if fx1 != fx2 or hashlib.sha256(fx1).hexdigest() != expected_fixture_sha:
    raise SystemExit("FAIL: frozen S1 fixtures mismatch or SHA-256 drift")

svg_ns_attr = 'xmlns="http://www.w3.org/2000/svg"'
svg_files = [
    root / "docs" / "plates" / "silo_v02_architecture.svg",
    root / "docs" / "plates" / "ycsb_throughput_scaling.svg",
]
for svg_path in svg_files:
    if not svg_path.is_file():
        raise SystemExit(f"FAIL: missing required SVG plate {svg_path}")
    text = svg_path.read_text(encoding="utf-8")
    elem = ET.fromstring(text)
    if elem.tag != "{http://www.w3.org/2000/svg}svg":
        raise SystemExit(f"FAIL: {svg_path.name} root tag is {elem.tag!r}, expected SVG namespace")
    if svg_ns_attr not in text:
        raise SystemExit(f"FAIL: {svg_path.name} missing exact {svg_ns_attr}")
    scrubbed = text.replace(svg_ns_attr, "").lower()
    for bad in ("<script", "xlink:href", "href=", "http://", "https://", "data:"):
        if bad in scrubbed:
            raise SystemExit(f"FAIL: {svg_path.name} contains forbidden construct {bad!r}")

text_files = [root / "README.md", root / "Cargo.toml", root / "LICENSE"]
for sub in ("src", "tests", "scripts", "docs"):
    sub_dir = root / sub
    if sub_dir.is_dir():
        for p in sorted(sub_dir.rglob("*")):
            if p.is_file() and p.suffix in (".rs", ".sh", ".svg", ".md"):
                text_files.append(p)

for p in text_files:
    raw = p.read_bytes()
    rel = p.relative_to(root).as_posix()
    if b"\x00" in raw or b"\r" in raw:
        raise SystemExit(f"FAIL: {rel} contains NUL or CR byte")
    txt = raw.decode("utf-8")
    for ch in txt:
        cp = ord(ch)
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069):
            raise SystemExit(f"FAIL: {rel} contains Unicode bidi control U+{cp:04X}")

if strict_tree:
    allowlist = {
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
    }
    present = {
        p.name for p in root.iterdir()
        if p.name not in (".git", "target")
    }
    extra = sorted(present - allowlist)
    missing = sorted(allowlist - present)
    if extra or missing:
        raise SystemExit(
            f"FAIL: strict top-level tree check failed (extra={extra}, missing={missing})"
        )

print("PASS: all offline verification checks succeeded.")
PY

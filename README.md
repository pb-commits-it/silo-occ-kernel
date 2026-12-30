# `silo-occ-kernel`

Deterministic, offline, stdlib-only Rust 2021 implementation of Silo's 3-phase Optimistic Concurrency Control (OCC) commit protocol (Tu et al., SOSP '13) with an exact 64-bit `TidWord`, step-interleaving trace driver, dual independent serializability oracles, and six controlled red/green defect discriminators (`D1`–`D6`).

## Scope & Safety Invariants

- **Zero external crates:** empty `[dependencies]` and `[dev-dependencies]`; builds and tests 100% offline (`--offline --locked`).
- **Memory safe:** `#![forbid(unsafe_code)]` at both `src/lib.rs` and `src/main.rs`.
- **Single-process deterministic S1 scope:** No multi-threaded atomics, no `loom` model checking, no Masstree range index, no epoch GC, no WAL/durability, and no throughput/YCSB scaling claims (deferred to S2+).

## Core Protocol & Verification Design

- **64-bit `TidWord` (`src/tid.rs`):** `epoch [63..32]`, `seq [31..3]` (`<= 0x1fff_ffff`), `ABSENT [2]`, `LATEST [1]`, `LOCK [0]`. Checked `TidVersion::checked_next_in_epoch` fails closed with `TidSeqOverflow` without carrying bit 31 into epoch bit 32.
- **3-Phase OCC + Epoch Continuity (`src/store.rs`):**
  1. **Phase 1:** Canonical ascending UTF-8 write-set locking (`BTreeMap` order) with clean rollback of all locks and insert placeholders on conflict or cap failure.
  2. **Phase 2:** Read-set validation strictly after all write locks are held (including unlocked-TID comparison on self-locked keys) and capture of `validated_epoch = global_epoch`.
  3. **Phase 3:** Epoch-continuity guard (`global_epoch == validated_epoch`) before `commit_tid` derivation or any mutation, atomic cross-epoch history capacity pre-check, write publish, and unlock.
     - Omitting the Phase 3 guard and publishing at `global_epoch` (`D6`) produces the 3-cycle `T1 --rw(X)--> T2 --wr(X)--> T_snap --rw(Y)--> T1`.
     - Design rationale against late-publish into `validated_epoch`: without a grace period, allowing a transaction validated in `validated_epoch` to publish into that already-sealed epoch after `AdvanceEpoch` and `BeginSnapshot(global_epoch - 1)` would admit the cycle `T1 --snap--> T_snap --rw(Y)--> T1` if `T_snap` reads `Y` before `T1` publishes.
- **Snapshot Seed-Epoch Lower Bound (`F1`):** `BeginSnapshot(S)` requires `max_seed_epoch <= S < global_epoch`, rejecting `S < max_seed_epoch` with `SnapshotBelowSeedEpoch` so `Oracle A acyclic => Oracle B verified` holds unconditionally.
- **Dual Independent Oracles (`src/oracle.rs`):**
  - **Oracle A:** Adya DSG (`wr`/`ww`/`rw` + `O(n + epochs)` Pre/Post `EpochIn`/`EpochOut` barrier chains with exact bounds `distinct_epochs <= committed_txns <= 1_024`, `<= 2_048` virtual nodes, `<= 4_094` barrier edges), Kahn min-`TxId` topological sort draining virtual barrier nodes before real pops, canonical shortest-cycle BFS with on-the-fly implicit `snap` neighbors, G1a/G1b checks, TID-order monotonicity checker, and Phase 1 potential wait-for (lock-order inversion) cycle detector.
  - **Oracle B:** Independent naive `BTreeMap` certificate replay (`O(V + E)`) plus bounded undo-log backtracking (`<= 10` committed transactions).
- **Compact Bounded JSON Codec (`src/codec.rs`):** Streaming `Read::take(262_145)` ingress, depth `<= 16`, value count `<= 65_536`, duplicate-key rejection, compact `Vec<(String, JsonValue)>` objects, and streaming canonical JSON output via `BufWriter`.

## Offline CLI Quickstart

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo run --offline --locked -- verify-fixture fixtures/s1_traces.json --format json
cargo run --offline --locked -- self-check --format json
cargo run --offline --locked -- run-trace <trace.json> [--defect <mode>] [--format json]
```

Exit codes: `0` (all oracles/fixtures passed), `1` (protocol or oracle verification failure), `2` (usage, I/O, parse, schema, seed, or hard-cap error).

> **Frozen fixtures note:** `fixtures/s1_traces.json` and `tests/fixtures.json` are identical, SHA-256-pinned (`3dba36908186ffaa87d8cda7e64c7c7ae38362f323d04da899dc411ce1b5d7a9`) pre-implementation test expectations verified at runtime by `verify-fixture` and `tests/cli_e2e.rs`; their top-level `"executed_against_implementation": false` and `"note"` provenance fields record their pre-implementation authoring stage and are intentionally preserved byte-for-byte.

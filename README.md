# `silo-occ-kernel`

Offline, stdlib-only, 100% safe-Rust (`#![forbid(unsafe_code)]`) implementation of Silo's 3-phase Optimistic Concurrency Control (OCC) engine (Tu et al., SOSP '13) featuring exact 64-bit `TidWord` locking, phantom-free B-tree leaf node-version range scans, Dekker-safe epoch watermarking and bounded MVCC history GC, two-barrier CRC32 group-commit redo WAL and crash-safe restart replay, contention-adaptive backoff with clock-free telemetry, dual independent serializability & strict-serializability oracles, a multi-threaded `ConcurrentStore`, and offline YCSB-like CPU benchmarks.

![silo-occ-kernel v0.2.0 architecture](docs/plates/silo_v02_architecture.svg)

## Scope & Safety Invariants

- **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are empty; `Cargo.lock` contains solely `silo-occ-kernel` (`0.2.0`); builds and verifies 100% offline (`--offline --locked`).
- **Memory safe:** `#![forbid(unsafe_code)]` across `src/lib.rs`, `src/main.rs`, and all new v0.2 integration tests. Multi-threaded concurrency uses only `std::sync::atomic` and strictly total-ordered `RwLock`/`Mutex` locks.
- **MSRV `1.85.0`:** Verified on both Rust `1.85.0` and stable Rust `1.100.1` with `clippy --all-targets -- -D warnings`, default tests, and `--features mutants`.
- **No CI lock-in or publishing:** `publish = false`, zero `.github/` directory, self-contained `./scripts/verify.sh`.

## Core Protocol & Verification Architecture (`v0.2.0`)

1. **64-bit `TidWord` (`src/tid.rs`):** `epoch [63..32]`, `seq [31..3]` (`<= 0x1fff_ffff`), `ABSENT [2]`, `LATEST [1]`, `LOCK [0]`. Checked `TidVersion::checked_next_in_epoch` fails closed with `TidSeqOverflow` without carrying bit 31 into epoch bit 32.
2. **Phantom-Free Range Scans (`src/range.rs`, `src/store.rs`):**
   - Half-open `[low, high)` scans over an ordered `RangeIndex` (`MAX_LEAF_KEYS = 8`) with split-before-insert versioning.
   - New-key insert placeholders enter `RangeIndex` and bump leaf versions in Phase 1 (after a pre-bump self-scan version check and exact Silo own-insert `node_set` adjustment), while scanned tombstones enter `read_set` so phase-interleaved inserts and tombstone resurrections abort cleanly before serialization.
   - Quiescent empty-leaf compaction (`prune_empty_leaves`) bounds leaf growth under aborted-insert churn.
3. **Epoch Watermarking & Bounded MVCC History GC (`src/epoch.rs`, `src/store.rs`):**
   - `EpochTracker` tracks active OCC worker epochs, pinned snapshot epochs, and `gc_floor_epoch` (initialized to `0`), computing `safe_snapshot_epoch = min(global_epoch, min_active_worker_epoch) - 1`.
   - `Store::gc_epochs` reclaims archived MVCC history entries strictly older than the newest version `<= cutoff` while keeping all record slots (including tombstones) intact for exact Oracle version attribution.
   - Snapshot seed-epoch lower bound: `BeginSnapshot(S)` requires `max(max_seed_epoch, gc_floor_epoch) <= S < global_epoch`.
4. **Group-Commit CRC32 Redo WAL & Crash-Safe Recovery (`src/wal.rs`, CLI `replay-wal`):**
   - Versioned binary framing (`SILOWAL2` / `SILOCKP2`) with pure-stdlib IEEE CRC32, a 44-byte `WalHeader` at byte 0 carrying `base_epoch` and an OS-seeded per-WAL 64-bit `crc_salt` mixed into every subsequent frame CRC32 (defeating embedded payload marker mimicry and enforcing checkpoint dependencies after reset).
   - Strict two-barrier flush (`EpochBatch` `sync_data` -> 44-byte `DurableEpochMarker` `sync_data`), parent-directory `fsync`, permanent writer poisoning on any I/O failure, safe `checkpoint_and_reset` allowed only when `checkpoint_epoch == durable_epoch` (with cursor seek to byte 0 before writing the new `WalHeader`), linear `O(file_size)` fixed-44-byte marker resync, and unique `create_new` forensic quarantine files prior to physical tail truncation on restart.
5. **Dual Independent Oracles & Strict-Serializability Checker (`src/oracle.rs`, `src/telemetry.rs`):**
   - **Oracle A:** Adya DSG (`wr`/`ww`/`rw` + per-scan range phantom edges + `O(n + epochs)` `EpochIn`/`EpochOut` barriers + `O(n log n)` `RtDone` real-time barrier chain with `<= n` virtual nodes and `<= 3n` edges), fail-closed `MissingRealTimeMetadata`, canonical shortest-cycle BFS, `ConflictGraphStats` (iterative Tarjan SCCs, DAG longest path, top conflict keys), G1 checks, TID-order monotonicity, and Phase 1 wait-for cycle detector.
   - **Oracle B:** Independent naive `BTreeMap` certificate replay (point reads + range scans) and bounded undo-log backtracking.
   - **Telemetry & Backoff:** 100% clock-free `TraceTelemetry` for byte-identical `run-trace` JSON; thread-safe `AtomicTelemetry`, integer-microsecond `BenchLatencySummary`, and `BackoffPolicy` (`None`, `Fixed`, `ExponentialJitter`, `ContentionAdaptive`) for concurrent runtime and benchmarks.
6. **Multi-Threaded Safe-Rust `ConcurrentStore` (`src/concurrent.rs`):**
   - `Send + Sync`, `#![forbid(unsafe_code)]`, strict global lock order (`active_snapshots` -> `records` -> `range_index` -> `slot.payload` -> `wal_writer` -> `worker_bufs[0..W]`), exclusive Dekker `SeqCst` worker epoch registration enforcing **at most one live `ConcurrentTx` per `worker_id`** (concurrent reuse fails closed with `ConcurrentAbortReason::WorkerBusy`), permanently detached rollback placeholders (preventing stale-handle commits), atomic `SlotPayload` (`head_tid` stored alongside value and history for abort-free snapshot reads), Phase 3 commit TIDs derived strictly from `validated_epoch`, per-worker WAL/history buffers, always-compiled inert-by-default `PhaseBarrierHooks`, and ownership-enforced `gc_quiescent_history(&mut self)`.

## Empirical YCSB CPU Benchmarks (`--release`)

![silo-occ-kernel v0.2.0 YCSB throughput scaling](docs/plates/ycsb_throughput_scaling.svg)

Measured offline on a 16-vCPU Linux x86_64 host with fresh `ConcurrentStore` cells per `(workload, threads)` point and an explicit epoch-advance cap of `<= 16` advances per cell (well below `max_history_per_key = 64`; `history_cap_exceeded = 0` on every cell):

```bash
cargo run --release --offline --locked -- \
  bench --workload all --threads 1,2,4,8 --ops-per-thread 20000 --keys 256 \
  --backoff adaptive --wal off --emit-plates docs/plates --format json
```

| Workload | Mix & Distribution | 1T (tx/s) | 2T (tx/s) | 4T (tx/s) | 8T (tx/s) | 8T Abort % | 8T p99 (us) |
|---|---|---:|---:|---:|---:|---:|---:|
| `ycsb-a` | 50% read / 50% update, Zipf `theta=0.99` | 2,914,177 | 2,769,315 | 4,000,600 | 4,460,800 | 2.0% | 54 |
| `ycsb-a-uniform` | 50% read / 50% update, Uniform `theta=0.0` | 2,929,973 | 4,272,591 | 5,912,786 | 6,861,357 | 0.4% | 1 |
| `ycsb-b` | 95% read / 5% update, Zipf `theta=0.99` | 3,913,128 | 5,277,044 | 6,876,987 | 9,650,763 | 0.4% | 1 |
| `ycsb-c` | 100% read-only safe-epoch snapshot | 4,503,490 | 4,891,769 | 4,660,103 | 3,808,345 | 0.0% | 8 |
| `ycsb-e` | 95% short range scan (1–10 keys) / 5% insert | 818,062 | 1,413,277 | 2,019,641 | 3,221,519 | 0.2% | 8 |

*(Note: `ycsb-c` maintains 0.0% aborts across all thread counts while reflecting single-key pin/unpin contention on the `active_snapshots` mutex at 4T–8T.)*

## Offline CLI & Verification Quickstart

```bash
./scripts/verify.sh
```

Individual commands:

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo run --offline --locked -- verify-fixture fixtures/s1_traces.json --format json
cargo run --offline --locked -- self-check --format json
cargo run --offline --locked -- run-trace <trace.json> [--defect <mode>] [--format json]
cargo run --offline --locked -- replay-wal <wal_path> [--checkpoint <ckpt_path>] [--strict-tail] [--format json]
cargo run --offline --locked -- bench [--workload ycsb-a|ycsb-a-uniform|ycsb-b|ycsb-c|ycsb-e|all] [--threads 1,2,4,8] [--ops-per-thread 1000] [--keys 256] [--backoff none|exp|adaptive] [--wal on|off] [--emit-plates <dir>] [--format json]
```

Exit codes: `0` (all oracles/fixtures/recovery passed), `1` (protocol, oracle, or WAL/checkpoint corruption failure), `2` (CLI usage, I/O, parse, schema, seed, or hard-cap error).

> **Frozen fixtures note:** `fixtures/s1_traces.json` and `tests/fixtures.json` are identical, SHA-256-pinned (`3dba36908186ffaa87d8cda7e64c7c7ae38362f323d04da899dc411ce1b5d7a9`) pre-implementation test expectations verified at runtime by `verify-fixture` and `tests/cli_e2e.rs`; their top-level `"executed_against_implementation": false` and `"note"` provenance fields record their pre-implementation authoring stage and are intentionally preserved byte-for-byte.

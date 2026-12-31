//! Offline stdlib-only YCSB-like CPU throughput benchmark harness and self-contained SVG
//! plate renderer for `silo-occ-kernel` v0.2.0.

use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use crate::concurrent::{ConcurrentSeedRecord, ConcurrentStore};
use crate::limits::{StoreLimits, HARD_MAX_KEYS, HARD_MAX_WORKERS};
use crate::store::ProtocolMode;
use crate::telemetry::{AbortCategory, BackoffPolicy, BenchLatencySummary};
use crate::tid::TidWord;
use crate::wal::WalWriter;

/// Maximum epoch advances performed inside any single benchmark cell so hot keys remain
/// well below `StoreLimits::max_history_per_key` (64).
pub const BENCH_MAX_EPOCH_ADVANCES_PER_CELL: u32 = 16;

static NEXT_BENCH_WAL_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchWorkload {
    YcsbA,
    YcsbAUniform,
    YcsbB,
    YcsbC,
    YcsbE,
}

impl BenchWorkload {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::YcsbA => "ycsb-a",
            Self::YcsbAUniform => "ycsb-a-uniform",
            Self::YcsbB => "ycsb-b",
            Self::YcsbC => "ycsb-c",
            Self::YcsbE => "ycsb-e",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::YcsbA => "YCSB-A (Zipf 0.99)",
            Self::YcsbAUniform => "YCSB-A (Uniform)",
            Self::YcsbB => "YCSB-B (95/5 Zipf)",
            Self::YcsbC => "YCSB-C (Safe Snap)",
            Self::YcsbE => "YCSB-E (95% Scan)",
        }
    }

    pub fn parse_selection(s: &str) -> Option<Vec<Self>> {
        match s {
            "ycsb-a" => Some(vec![Self::YcsbA]),
            "ycsb-a-uniform" => Some(vec![Self::YcsbAUniform]),
            "ycsb-b" => Some(vec![Self::YcsbB]),
            "ycsb-c" => Some(vec![Self::YcsbC]),
            "ycsb-e" => Some(vec![Self::YcsbE]),
            "all" => Some(vec![
                Self::YcsbA,
                Self::YcsbAUniform,
                Self::YcsbB,
                Self::YcsbC,
                Self::YcsbE,
            ]),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchBackoffKind {
    None,
    Exp,
    Adaptive,
}

impl BenchBackoffKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "exp" => Some(Self::Exp),
            "adaptive" => Some(Self::Adaptive),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Exp => "exp",
            Self::Adaptive => "adaptive",
        }
    }

    pub const fn to_policy(self) -> BackoffPolicy {
        match self {
            Self::None => BackoffPolicy::None,
            Self::Exp => BackoffPolicy::ExponentialJitter {
                base_us: 2,
                max_us: 200,
                max_retries: 32,
            },
            Self::Adaptive => BackoffPolicy::ContentionAdaptive {
                base_us: 2,
                max_us: 250,
                max_retries: 32,
                high_abort_permille: 150,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchConfig {
    pub workloads: Vec<BenchWorkload>,
    pub thread_counts: Vec<usize>,
    pub ops_per_thread: usize,
    pub keys: usize,
    pub backoff: BenchBackoffKind,
    pub wal_enabled: bool,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            workloads: vec![
                BenchWorkload::YcsbA,
                BenchWorkload::YcsbAUniform,
                BenchWorkload::YcsbB,
                BenchWorkload::YcsbC,
                BenchWorkload::YcsbE,
            ],
            thread_counts: vec![1, 2, 4, 8],
            ops_per_thread: 1_000,
            keys: 256,
            backoff: BenchBackoffKind::Adaptive,
            wal_enabled: false,
        }
    }
}

impl BenchConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.workloads.is_empty() {
            return Err("at least one workload is required".to_string());
        }
        if self.thread_counts.is_empty() {
            return Err("at least one thread count is required".to_string());
        }
        for &t in &self.thread_counts {
            if t == 0 || t > HARD_MAX_WORKERS {
                return Err(format!("thread count {t} not in 1..={HARD_MAX_WORKERS}"));
            }
        }
        if self.ops_per_thread == 0 || self.ops_per_thread > 50_000 {
            return Err(format!(
                "ops_per_thread {} not in 1..=50000",
                self.ops_per_thread
            ));
        }
        if self.keys < 16 || self.keys > HARD_MAX_KEYS {
            return Err(format!("keys {} not in 16..={HARD_MAX_KEYS}", self.keys));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BenchAbortBreakdown {
    pub client_or_trace_end: u64,
    pub epoch_boundary: u64,
    pub history_cap_exceeded: u64,
    pub range_phantom_conflict: u64,
    pub read_lock_conflict: u64,
    pub read_validation_conflict: u64,
    pub resource_limit: u64,
    pub write_lock_conflict: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchCellResult {
    pub workload: BenchWorkload,
    pub threads: usize,
    pub committed_txns: u64,
    pub aborted_txns: u64,
    pub abort_rate_permille: u32,
    pub elapsed_ms: u64,
    pub throughput_tx_per_sec: u64,
    pub epoch_advances_per_cell_cap: u32,
    pub latency_us: BenchLatencySummary,
    pub abort_breakdown: BenchAbortBreakdown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchReport {
    pub backoff: BenchBackoffKind,
    pub keys: usize,
    pub ops_per_thread: usize,
    pub wal_enabled: bool,
    pub results: Vec<BenchCellResult>,
}

struct XorShift64(u64);

impl XorShift64 {
    fn from_seed(seed: u64) -> Self {
        let mut s = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        s = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        s = (s ^ (s >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        s ^= s >> 31;
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
        Self(s)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Discrete Zipfian sampler over `0..n` using an exact integer CDF table (zero external crates).
struct ZipfTable {
    cdf: Vec<u64>,
    total: u64,
}

impl ZipfTable {
    fn new(n: usize, theta: f64) -> Self {
        let mut weights = Vec::with_capacity(n);
        let mut sum = 0.0f64;
        for rank in 1..=n {
            let w = 1.0 / (rank as f64).powf(theta);
            sum += w;
            weights.push(w);
        }
        const SCALE: f64 = 1_000_000_000.0;
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0.0f64;
        for w in weights {
            acc += w / sum;
            cdf.push((acc * SCALE).round().max(1.0) as u64);
        }
        let total = *cdf.last().unwrap_or(&1);
        Self { cdf, total }
    }

    fn sample(&self, rng: &mut XorShift64) -> usize {
        let target = (rng.next_u64() % self.total) + 1;
        let idx = self.cdf.partition_point(|&c| c < target);
        idx.min(self.cdf.len().saturating_sub(1))
    }
}

fn format_key(idx: usize) -> String {
    format!("K{idx:06}")
}

fn run_single_cell(
    workload: BenchWorkload,
    threads: usize,
    cfg: &BenchConfig,
) -> Result<BenchCellResult, String> {
    // Leave headroom for YCSB-E inserts within HARD_MAX_KEYS.
    let initial_key_count = if workload == BenchWorkload::YcsbE {
        cfg.keys.min(HARD_MAX_KEYS.saturating_sub(128)).max(16)
    } else {
        cfg.keys
    };

    let seeds: Vec<ConcurrentSeedRecord> = (0..initial_key_count)
        .map(|i| {
            ConcurrentSeedRecord::present(
                &format_key(i),
                &format!("init_{i:06}"),
                TidWord::GENESIS_PRESENT,
            )
        })
        .collect();

    let limits = StoreLimits {
        max_keys: HARD_MAX_KEYS,
        max_workers: HARD_MAX_WORKERS,
        ..StoreLimits::default()
    };

    let temp_wal_dir = if cfg.wal_enabled {
        let id = NEXT_BENCH_WAL_ID.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("silo-bench-wal-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).map_err(|e| format!("create bench wal dir: {e}"))?;
        Some(d)
    } else {
        None
    };

    let mut raw_store = ConcurrentStore::new(1, &seeds, limits, ProtocolMode::SiloStrict, false)
        .map_err(|e| format!("init bench store: {e}"))?;
    if let Some(ref dir) = temp_wal_dir {
        let wal = WalWriter::open(dir.join("bench.wal")).map_err(|e| format!("open wal: {e}"))?;
        raw_store = raw_store
            .with_wal(wal)
            .map_err(|e| format!("attach wal: {e}"))?;
    }

    // For YCSB-C (100% safe-epoch snapshots), advance once so epoch 1 is sealed immediately.
    if workload == BenchWorkload::YcsbC {
        raw_store
            .advance_epoch()
            .map_err(|e| format!("advance epoch: {e}"))?;
    }

    let store = Arc::new(raw_store);
    let zipf = Arc::new(ZipfTable::new(initial_key_count, 0.99));
    let start_barrier = Arc::new(Barrier::new(threads));
    let epoch_advances = Arc::new(AtomicU32::new(0));
    let next_insert_key = Arc::new(AtomicU64::new(initial_key_count as u64));
    let policy = cfg.backoff.to_policy();
    let ops = cfg.ops_per_thread;
    let wal_enabled = cfg.wal_enabled;
    let advance_every = (ops / (BENCH_MAX_EPOCH_ADVANCES_PER_CELL as usize)).max(16);

    let mut handles = Vec::with_capacity(threads);
    for w in 0..threads {
        let st = Arc::clone(&store);
        let zf = Arc::clone(&zipf);
        let bar = Arc::clone(&start_barrier);
        let ep_adv = Arc::clone(&epoch_advances);
        let ins_seq = Arc::clone(&next_insert_key);
        handles.push(thread::spawn(move || {
            let mut rng = XorShift64::from_seed(
                0x5110_BE4C_2026_0001u64
                    ^ (w as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ (threads as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9),
            );
            let mut latencies_us = Vec::with_capacity(ops);

            bar.wait();
            let thread_start = Instant::now();

            for i in 0..ops {
                let op_start = Instant::now();
                match workload {
                    BenchWorkload::YcsbA => {
                        let k_idx = zf.sample(&mut rng);
                        let key = format_key(k_idx);
                        let is_write = (rng.next_u64() & 1) == 0;
                        let val = format!("va_{w}_{i}");
                        let _ = st.execute_with_retry(w, policy, |tx| {
                            let _ = tx.read(&key)?;
                            if is_write {
                                tx.write(&key, &val)?;
                            }
                            Ok(())
                        });
                    }
                    BenchWorkload::YcsbAUniform => {
                        let k_idx = (rng.next_u64() as usize) % initial_key_count;
                        let key = format_key(k_idx);
                        let is_write = (rng.next_u64() & 1) == 0;
                        let val = format!("vu_{w}_{i}");
                        let _ = st.execute_with_retry(w, policy, |tx| {
                            let _ = tx.read(&key)?;
                            if is_write {
                                tx.write(&key, &val)?;
                            }
                            Ok(())
                        });
                    }
                    BenchWorkload::YcsbB => {
                        let k_idx = zf.sample(&mut rng);
                        let key = format_key(k_idx);
                        let is_write = (rng.next_u64() % 100) < 5;
                        let val = format!("vb_{w}_{i}");
                        let _ = st.execute_with_retry(w, policy, |tx| {
                            let _ = tx.read(&key)?;
                            if is_write {
                                tx.write(&key, &val)?;
                            }
                            Ok(())
                        });
                    }
                    BenchWorkload::YcsbC => {
                        let k_idx = zf.sample(&mut rng);
                        let key = format_key(k_idx);
                        if let Ok(mut snap) = st.begin_safe_snapshot() {
                            let _ = snap.read(&key);
                            snap.commit();
                        }
                    }
                    BenchWorkload::YcsbE => {
                        let is_insert = (rng.next_u64() % 100) < 5;
                        if is_insert {
                            let next_id = ins_seq.fetch_add(1, Ordering::Relaxed) as usize;
                            let target_idx = if next_id < HARD_MAX_KEYS {
                                next_id
                            } else {
                                (rng.next_u64() as usize) % initial_key_count
                            };
                            let key = format_key(target_idx);
                            let val = format!("ve_{w}_{i}");
                            let _ = st.execute_with_retry(w, policy, |tx| {
                                tx.write(&key, &val)?;
                                Ok(())
                            });
                        } else {
                            let scan_len = 1 + ((rng.next_u64() as usize) % 10);
                            let max_start = initial_key_count.saturating_sub(scan_len + 1).max(1);
                            let start_idx = (rng.next_u64() as usize) % max_start;
                            let lo = format_key(start_idx);
                            let hi = format_key(start_idx + scan_len);
                            let _ = st.execute_with_retry(w, policy, |tx| {
                                let _ = tx.scan(&lo, &hi)?;
                                Ok(())
                            });
                        }
                    }
                }
                latencies_us.push(op_start.elapsed().as_micros() as u64);

                // Bounded epoch advance cadence (<= BENCH_MAX_EPOCH_ADVANCES_PER_CELL per cell).
                if w == 0
                    && workload != BenchWorkload::YcsbC
                    && i > 0
                    && i % advance_every == 0
                    && ep_adv.load(Ordering::Relaxed) < BENCH_MAX_EPOCH_ADVANCES_PER_CELL
                {
                    let prev = ep_adv.fetch_add(1, Ordering::Relaxed);
                    if prev < BENCH_MAX_EPOCH_ADVANCES_PER_CELL {
                        let _ = st.advance_epoch();
                        if wal_enabled {
                            if let Some(safe_ep) = st.safe_snapshot_epoch() {
                                if safe_ep > st.durable_epoch() {
                                    let _ = st.flush_durable_epoch(safe_ep);
                                }
                            }
                        }
                    }
                }
            }
            (thread_start.elapsed(), latencies_us)
        }));
    }

    let mut all_samples = Vec::with_capacity(threads * ops);
    let mut max_elapsed = std::time::Duration::ZERO;
    for h in handles {
        let (dur, mut samples) = h
            .join()
            .map_err(|_| "benchmark worker panicked".to_string())?;
        if dur > max_elapsed {
            max_elapsed = dur;
        }
        all_samples.append(&mut samples);
    }

    // Final WAL flush when --wal on so durability cost is included.
    if cfg.wal_enabled && workload != BenchWorkload::YcsbC {
        let flush_start = Instant::now();
        if let Ok(ep) = store.advance_epoch() {
            let target = ep - 1;
            if target > store.durable_epoch() {
                let _ = store.flush_durable_epoch(target);
            }
        }
        max_elapsed += flush_start.elapsed();
    }

    let snap = store.telemetry_snapshot();
    let committed_txns =
        snap.committed_write_occ + snap.committed_read_only_occ + snap.committed_snapshots;
    let aborted_txns = snap.aborted_total;
    let abort_rate_permille = store.telemetry().abort_rate_permille();
    let elapsed_us = max_elapsed.as_micros().max(1) as u64;
    let elapsed_ms = (elapsed_us / 1_000).max(1);
    let throughput_tx_per_sec = committed_txns
        .saturating_mul(1_000_000)
        .checked_div(elapsed_us)
        .unwrap_or(0);

    let latency_us = BenchLatencySummary::from_samples(&mut all_samples);
    let abort_breakdown = BenchAbortBreakdown {
        client_or_trace_end: *snap
            .aborts_by_category
            .get(&AbortCategory::ClientOrTraceEnd)
            .unwrap_or(&0),
        epoch_boundary: *snap
            .aborts_by_category
            .get(&AbortCategory::EpochBoundary)
            .unwrap_or(&0),
        history_cap_exceeded: snap.history_cap_exceeded_aborts,
        range_phantom_conflict: *snap
            .aborts_by_category
            .get(&AbortCategory::RangePhantomConflict)
            .unwrap_or(&0),
        read_lock_conflict: *snap
            .aborts_by_category
            .get(&AbortCategory::ReadLockConflict)
            .unwrap_or(&0),
        read_validation_conflict: *snap
            .aborts_by_category
            .get(&AbortCategory::ReadValidationConflict)
            .unwrap_or(&0),
        resource_limit: *snap
            .aborts_by_category
            .get(&AbortCategory::ResourceLimit)
            .unwrap_or(&0),
        write_lock_conflict: *snap
            .aborts_by_category
            .get(&AbortCategory::WriteLockConflict)
            .unwrap_or(&0),
    };

    drop(store);
    if let Some(dir) = temp_wal_dir {
        let _ = fs::remove_dir_all(&dir);
    }

    Ok(BenchCellResult {
        workload,
        threads,
        committed_txns,
        aborted_txns,
        abort_rate_permille,
        elapsed_ms,
        throughput_tx_per_sec,
        epoch_advances_per_cell_cap: BENCH_MAX_EPOCH_ADVANCES_PER_CELL,
        latency_us,
        abort_breakdown,
    })
}

/// Runs all configured `(workload, threads)` cells on fresh [`ConcurrentStore`] instances.
pub fn run_benchmarks(cfg: &BenchConfig) -> Result<BenchReport, String> {
    cfg.validate()?;
    let mut results = Vec::with_capacity(cfg.workloads.len() * cfg.thread_counts.len());
    for &wl in &cfg.workloads {
        for &threads in &cfg.thread_counts {
            results.push(run_single_cell(wl, threads, cfg)?);
        }
    }
    Ok(BenchReport {
        backoff: cfg.backoff,
        keys: cfg.keys,
        ops_per_thread: cfg.ops_per_thread,
        wal_enabled: cfg.wal_enabled,
        results,
    })
}

/// Streams canonical sorted-key JSON for [`BenchReport`].
pub fn write_bench_report_json<W: Write>(report: &BenchReport, w: &mut W) -> io::Result<()> {
    write!(
        w,
        "{{\"backoff\":\"{}\",\"keys\":{},\"ops_per_thread\":{},\"results\":[",
        report.backoff.as_str(),
        report.keys,
        report.ops_per_thread
    )?;
    for (i, c) in report.results.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        let ab = &c.abort_breakdown;
        let lat = &c.latency_us;
        write!(
            w,
            "{{\"abort_breakdown\":{{\"client_or_trace_end\":{},\"epoch_boundary\":{},\"history_cap_exceeded\":{},\"range_phantom_conflict\":{},\"read_lock_conflict\":{},\"read_validation_conflict\":{},\"resource_limit\":{},\"write_lock_conflict\":{}}},\"abort_rate_permille\":{},\"aborted_txns\":{},\"committed_txns\":{},\"elapsed_ms\":{},\"epoch_advances_per_cell_cap\":{},\"latency_us\":{{\"count\":{},\"max\":{},\"min\":{},\"p50\":{},\"p95\":{},\"p99\":{}}},\"threads\":{},\"throughput_tx_per_sec\":{},\"workload\":\"{}\"}}",
            ab.client_or_trace_end,
            ab.epoch_boundary,
            ab.history_cap_exceeded,
            ab.range_phantom_conflict,
            ab.read_lock_conflict,
            ab.read_validation_conflict,
            ab.resource_limit,
            ab.write_lock_conflict,
            c.abort_rate_permille,
            c.aborted_txns,
            c.committed_txns,
            c.elapsed_ms,
            c.epoch_advances_per_cell_cap,
            lat.count,
            lat.max_us,
            lat.min_us,
            lat.p50_us,
            lat.p95_us,
            lat.p99_us,
            c.threads,
            c.throughput_tx_per_sec,
            c.workload.as_str()
        )?;
    }
    let wal_str = if report.wal_enabled { "on" } else { "off" };
    writeln!(w, "],\"wal\":\"{wal_str}\"}}")
}

/// Renders the pure static, byte-for-byte deterministic `silo-occ-kernel` v0.2.0 architecture SVG plate.
pub fn render_architecture_svg() -> String {
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 560" width="980" height="560">
  <defs>
    <style>
      .bg { fill: #0f172a; }
      .panel { fill: #1e293b; stroke: #334155; stroke-width: 1.5; rx: 8; }
      .accent-a { fill: #172554; stroke: #3b82f6; stroke-width: 1.8; rx: 8; }
      .accent-b { fill: #14532d; stroke: #22c55e; stroke-width: 1.8; rx: 8; }
      .accent-c { fill: #451a03; stroke: #f59e0b; stroke-width: 1.8; rx: 8; }
      .accent-d { fill: #3b0764; stroke: #a855f7; stroke-width: 1.8; rx: 8; }
      .title { fill: #f8fafc; font-family: monospace; font-size: 20px; font-weight: bold; }
      .subtitle { fill: #94a3b8; font-family: monospace; font-size: 12px; }
      .h2 { fill: #e2e8f0; font-family: monospace; font-size: 13px; font-weight: bold; }
      .body { fill: #cbd5e1; font-family: monospace; font-size: 11px; }
      .tag { fill: #38bdf8; font-family: monospace; font-size: 10px; font-weight: bold; }
      .arrow { stroke: #64748b; stroke-width: 2; fill: none; }
      .arrow-head { fill: #64748b; }
    </style>
  </defs>

  <rect class="bg" x="0" y="0" width="980" height="560"/>

  <text class="title" x="32" y="38">silo-occ-kernel v0.2.0 — Safe-Rust Silo 3-Phase OCC Architecture</text>
  <text class="subtitle" x="32" y="58">#![forbid(unsafe_code)] | Zero External Crates | MSRV 1.85.0 | Offline Verifiable</text>

  <!-- Row 1: Transaction Protocol & Multi-Threaded Engine -->
  <rect class="accent-a" x="32" y="80" width="590" height="150"/>
  <text class="h2" x="48" y="104">1. Multi-Threaded Silo OCC Engine (src/concurrent.rs, src/store.rs, src/tid.rs)</text>
  <text class="body" x="48" y="126">• 64-bit AtomicU64 TidWord: [epoch:32 | seq:29 | ABSENT | LATEST | LOCK]</text>
  <text class="body" x="48" y="146">• Phase 1: Sorted non-blocking CAS write locks + placeholder leaf insert (Release)</text>
  <text class="body" x="48" y="166">• Fence(SeqCst) -&gt; capture validated_epoch -&gt; Phase 2: read, tombstone &amp; leaf check</text>
  <text class="body" x="48" y="186">• Phase 3: TID derived strictly from validated_epoch -&gt; history pre-check -&gt; publish</text>
  <text class="body" x="48" y="206">• Atomic SlotPayload(head_tid, value, history) for abort-free MVCC snapshot reads</text>

  <!-- Row 1 Right: Range Index -->
  <rect class="accent-b" x="646" y="80" width="302" height="150"/>
  <text class="h2" x="662" y="104">2. Range Phantom Guard</text>
  <text class="tag" x="662" y="122">src/range.rs</text>
  <text class="body" x="662" y="144">• Half-open [low, high) leaves</text>
  <text class="body" x="662" y="164">• Split-before-insert versioning</text>
  <text class="body" x="662" y="184">• Scanned tombstones in read_set</text>
  <text class="body" x="662" y="204">• Quiescent empty-leaf compaction</text>

  <!-- Connectors -->
  <line class="arrow" x1="320" y1="230" x2="320" y2="258"/>
  <polygon class="arrow-head" points="315,254 325,254 320,264"/>
  <line class="arrow" x1="795" y1="230" x2="795" y2="258"/>
  <polygon class="arrow-head" points="790,254 800,254 795,264"/>

  <!-- Row 2 Left: Epoch Watermarking & Quiescent GC -->
  <rect class="accent-c" x="32" y="264" width="445" height="126"/>
  <text class="h2" x="48" y="288">3. Dekker Epoch Watermarks &amp; Bounded MVCC GC</text>
  <text class="tag" x="48" y="306">src/epoch.rs | src/concurrent.rs</text>
  <text class="body" x="48" y="328">• SeqCst Dekker worker_active_epoch registration</text>
  <text class="body" x="48" y="348">• safe_snapshot_epoch = min(global, active) - 1</text>
  <text class="body" x="48" y="368">• Ownership-enforced gc_quiescent_history(&amp;mut self)</text>

  <!-- Row 2 Right: Group-Commit Redo WAL -->
  <rect class="accent-c" x="503" y="264" width="445" height="126"/>
  <text class="h2" x="519" y="288">4. Two-Barrier CRC32 Redo WAL &amp; Checkpoints</text>
  <text class="tag" x="519" y="306">src/wal.rs | CLI: replay-wal</text>
  <text class="body" x="519" y="328">• WalHeader(base_epoch, OS-seeded crc_salt) at byte 0</text>
  <text class="body" x="519" y="348">• Ordered batch sync_data -&gt; 44B marker sync_data</text>
  <text class="body" x="519" y="368">• O(file_size) resync + unique forensic tail quarantine</text>

  <!-- Connectors -->
  <line class="arrow" x1="254" y1="390" x2="254" y2="418"/>
  <polygon class="arrow-head" points="249,414 259,414 254,424"/>
  <line class="arrow" x1="725" y1="390" x2="725" y2="418"/>
  <polygon class="arrow-head" points="720,414 730,414 725,424"/>

  <!-- Row 3 Left: Dual Verification Oracles & SSER -->
  <rect class="accent-d" x="32" y="424" width="520" height="106"/>
  <text class="h2" x="48" y="448">5. Independent Dual Oracles &amp; Strict-Serializability Checker</text>
  <text class="tag" x="48" y="466">src/oracle.rs | Zero locking imports from src/store.rs</text>
  <text class="body" x="48" y="488">• Oracle A: Adya DSG + O(n + E) EpochIn/Out + O(n log n) RtDone chains</text>
  <text class="body" x="48" y="508">• Oracle B: Naive BTreeMap serial certificate + range replay + ConflictGraphStats</text>

  <!-- Row 3 Right: Telemetry, Backoff & Benchmarks -->
  <rect class="panel" x="576" y="424" width="372" height="106"/>
  <text class="h2" x="592" y="448">6. Telemetry, Backoff &amp; Offline Verify</text>
  <text class="tag" x="592" y="466">src/telemetry.rs | src/bench.rs | scripts/verify.sh</text>
  <text class="body" x="592" y="488">• Clock-free TraceTelemetry + ContentionAdaptive</text>
  <text class="body" x="592" y="508">• YCSB-A/B/C/E CPU benches &amp; SVG plate renderer</text>
</svg>
"##
    .to_string()
}

/// Renders the empirical YCSB CPU throughput & abort-rate comparison SVG plate from measured [`BenchReport`].
pub fn render_throughput_svg(report: &BenchReport) -> String {
    let mut workloads: Vec<BenchWorkload> = Vec::new();
    let mut thread_counts: Vec<usize> = Vec::new();
    for c in &report.results {
        if !workloads.contains(&c.workload) {
            workloads.push(c.workload);
        }
        if !thread_counts.contains(&c.threads) {
            thread_counts.push(c.threads);
        }
    }
    thread_counts.sort_unstable();

    let max_tp = report
        .results
        .iter()
        .map(|r| r.throughput_tx_per_sec)
        .max()
        .unwrap_or(1)
        .max(1);
    let y_max = round_up_nice(max_tp);

    let colors = ["#38bdf8", "#a855f7", "#22c55e", "#f59e0b", "#f43f5e"];

    let width = 980usize;
    let height = 560usize;
    let plot_x = 84usize;
    let plot_y = 95usize;
    let plot_w = 540usize;
    let plot_h = 330usize;

    let mut s = String::with_capacity(8_192);
    let _ = writeln!(
        s,
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">"##
    );
    s.push_str(
        r##"  <defs>
    <style>
      .bg { fill: #0f172a; }
      .panel { fill: #1e293b; stroke: #334155; stroke-width: 1.2; rx: 6; }
      .grid { stroke: #334155; stroke-width: 1; stroke-dasharray: 4 4; }
      .axis { stroke: #94a3b8; stroke-width: 1.5; }
      .title { fill: #f8fafc; font-family: monospace; font-size: 19px; font-weight: bold; }
      .subtitle { fill: #94a3b8; font-family: monospace; font-size: 11px; }
      .label { fill: #cbd5e1; font-family: monospace; font-size: 11px; }
      .small { fill: #94a3b8; font-family: monospace; font-size: 10px; }
      .val { fill: #f8fafc; font-family: monospace; font-size: 10px; }
    </style>
  </defs>
"##,
    );
    let _ = writeln!(
        s,
        r#"  <rect class="bg" x="0" y="0" width="{width}" height="{height}"/>"#
    );
    let wal_str = if report.wal_enabled { "on" } else { "off" };
    let _ = writeln!(
        s,
        r#"  <text class="title" x="32" y="38">silo-occ-kernel v0.2.0 — Empirical YCSB CPU Throughput Scaling</text>"#
    );
    let _ = writeln!(
        s,
        r#"  <text class="subtitle" x="32" y="58">Rendered offline via silo-occ-kernel bench | keys={} | ops/thread={} | backoff={} | wal={}</text>"#,
        report.keys,
        report.ops_per_thread,
        report.backoff.as_str(),
        wal_str
    );

    // Main plot background
    let _ = writeln!(
        s,
        r#"  <rect class="panel" x="{plot_x}" y="{plot_y}" width="{plot_w}" height="{plot_h}"/>"#
    );

    // Horizontal grid lines & Y-axis ticks (tx/s)
    for step in 0..=4usize {
        let y = plot_y + plot_h - (plot_h * step) / 4;
        let tick_val = (y_max * (step as u64)) / 4;
        let _ = writeln!(
            s,
            r#"  <line class="grid" x1="{plot_x}" y1="{y}" x2="{}" y2="{y}"/>"#,
            plot_x + plot_w
        );
        let _ = writeln!(
            s,
            r#"  <text class="small" x="{}" y="{}" text-anchor="end">{}</text>"#,
            plot_x - 8,
            y + 4,
            format_k(tick_val)
        );
    }
    let _ = writeln!(
        s,
        r#"  <line class="axis" x1="{plot_x}" y1="{plot_y}" x2="{plot_x}" y2="{}"/>"#,
        plot_y + plot_h
    );
    let _ = writeln!(
        s,
        r#"  <line class="axis" x1="{plot_x}" y1="{}" x2="{}" y2="{}"/>"#,
        plot_y + plot_h,
        plot_x + plot_w,
        plot_y + plot_h
    );
    let _ = writeln!(
        s,
        r#"  <text class="label" x="20" y="{}" transform="rotate(-90 20 {})" text-anchor="middle">Throughput (tx/s)</text>"#,
        plot_y + plot_h / 2,
        plot_y + plot_h / 2
    );
    let _ = writeln!(
        s,
        r#"  <text class="label" x="{}" y="{}" text-anchor="middle">Threads</text>"#,
        plot_x + plot_w / 2,
        plot_y + plot_h + 40
    );

    // X-axis thread ticks
    let num_t = thread_counts.len().max(1);
    let x_for_idx = |idx: usize| -> usize {
        if num_t == 1 {
            plot_x + plot_w / 2
        } else {
            plot_x + 36 + ((plot_w - 72) * idx) / (num_t - 1)
        }
    };
    for (ti, &t) in thread_counts.iter().enumerate() {
        let x = x_for_idx(ti);
        let _ = writeln!(
            s,
            r#"  <line class="axis" x1="{x}" y1="{}" x2="{x}" y2="{}"/>"#,
            plot_y + plot_h,
            plot_y + plot_h + 6
        );
        let _ = writeln!(
            s,
            r#"  <text class="label" x="{x}" y="{}" text-anchor="middle">{t}</text>"#,
            plot_y + plot_h + 22
        );
    }

    // Plot polylines & markers per workload
    for (wi, &wl) in workloads.iter().enumerate() {
        let color = colors[wi % colors.len()];
        let mut pts = String::new();
        for (ti, &t) in thread_counts.iter().enumerate() {
            if let Some(cell) = report
                .results
                .iter()
                .find(|r| r.workload == wl && r.threads == t)
            {
                let x = x_for_idx(ti);
                let h_px = ((cell.throughput_tx_per_sec.saturating_mul(plot_h as u64)) / y_max)
                    .min(plot_h as u64) as usize;
                let y = plot_y + plot_h - h_px;
                if !pts.is_empty() {
                    pts.push(' ');
                }
                let _ = write!(pts, "{x},{y}");
            }
        }
        if !pts.is_empty() {
            let _ = writeln!(
                s,
                r#"  <polyline fill="none" stroke="{color}" stroke-width="2.5" points="{pts}"/>"#
            );
        }
        for (ti, &t) in thread_counts.iter().enumerate() {
            if let Some(cell) = report
                .results
                .iter()
                .find(|r| r.workload == wl && r.threads == t)
            {
                let x = x_for_idx(ti);
                let h_px = ((cell.throughput_tx_per_sec.saturating_mul(plot_h as u64)) / y_max)
                    .min(plot_h as u64) as usize;
                let y = plot_y + plot_h - h_px;
                let _ = writeln!(
                    s,
                    r##"  <circle cx="{x}" cy="{y}" r="4.5" fill="{color}" stroke="#0f172a" stroke-width="1.2"/>"##
                );
            }
        }
    }

    // Right panel: Legend + Max-Thread Empirical Summary Table (Throughput + Abort Rate + p99)
    let panel_x = 648usize;
    let panel_w = 300usize;
    let _ = writeln!(
        s,
        r#"  <rect class="panel" x="{panel_x}" y="{plot_y}" width="{panel_w}" height="{plot_h}"/>"#
    );
    let _ = writeln!(
        s,
        r#"  <text class="label" x="{}" y="{}" font-weight="bold">Workload Legend &amp; Peak Summary</text>"#,
        panel_x + 14,
        plot_y + 24
    );
    let max_t = *thread_counts.last().unwrap_or(&1);
    for (wi, &wl) in workloads.iter().enumerate() {
        let color = colors[wi % colors.len()];
        let row_y = plot_y + 52 + wi * 54;
        let _ = writeln!(
            s,
            r#"  <rect x="{}" y="{}" width="12" height="12" fill="{color}" rx="2"/>"#,
            panel_x + 14,
            row_y - 10
        );
        let _ = writeln!(
            s,
            r#"  <text class="label" x="{}" y="{}" font-weight="bold">{} ({})</text>"#,
            panel_x + 34,
            row_y,
            wl.display_label(),
            wl.as_str()
        );
        if let Some(cell) = report
            .results
            .iter()
            .find(|r| r.workload == wl && r.threads == max_t)
        {
            let abort_pct_tenths = cell.abort_rate_permille;
            let _ = writeln!(
                s,
                r#"  <text class="small" x="{}" y="{}">{max_t}T: {} tx/s | abort {}.{}% | p99 {} us</text>"#,
                panel_x + 34,
                row_y + 18,
                format_k(cell.throughput_tx_per_sec),
                abort_pct_tenths / 10,
                abort_pct_tenths % 10,
                cell.latency_us.p99_us
            );
        }
    }

    // Footer provenance note
    let _ = writeln!(
        s,
        r#"  <text class="small" x="32" y="535">Empirical CPU measurements on fresh ConcurrentStore cells (epoch advance cap &lt;= {} per cell; zero fabricated data).</text>"#,
        BENCH_MAX_EPOCH_ADVANCES_PER_CELL
    );
    s.push_str("</svg>\n");
    s
}

/// Emits both `silo_v02_architecture.svg` and `ycsb_throughput_scaling.svg` into `dir`.
pub fn emit_svg_plates(dir: &Path, report: &BenchReport) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("silo_v02_architecture.svg"),
        render_architecture_svg(),
    )?;
    fs::write(
        dir.join("ycsb_throughput_scaling.svg"),
        render_throughput_svg(report),
    )?;
    Ok(())
}

fn round_up_nice(v: u64) -> u64 {
    let mut base = 1_000u64;
    while base.saturating_mul(10) < v {
        base = base.saturating_mul(10);
    }
    let step = (base / 2).max(1);
    ((v.saturating_add(step - 1)) / step)
        .saturating_mul(step)
        .max(1_000)
}

fn format_k(v: u64) -> String {
    if v >= 1_000_000 {
        format!("{}.{}M", v / 1_000_000, (v % 1_000_000) / 100_000)
    } else if v >= 1_000 {
        format!("{}.{}k", v / 1_000, (v % 1_000) / 100)
    } else {
        format!("{v}")
    }
}

//! Independent verification oracles (Oracle A: Adya DSG + O(n + epochs) Pre/Post epoch
//! barrier chains, TID-order monotonicity, potential wait-for detector; Oracle B: naive
//! `BTreeMap` serial-equivalence verifier).
//!
//! Imports ZERO locking or validation logic from `crate::store`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound;
use std::rc::Rc;

use crate::limits::{
    HARD_MAX_BARRIER_EDGES, HARD_MAX_BARRIER_EPOCHS, HARD_MAX_BARRIER_VIRTUAL_NODES,
    HARD_MAX_TOTAL_TXS,
};
use crate::tid::{TidVersion, TidWord};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TxId(pub u32);

impl TxId {
    pub const GENESIS: Self = Self(0);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadObservation {
    pub key: Rc<str>,
    pub observed_tid: TidWord,
    pub value: Option<Rc<str>>,
    pub source_tx: TxId,
    pub version_idx: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteRecord {
    pub key: Rc<str>,
    pub value: Option<Rc<str>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeReadObservation {
    pub low: Rc<str>,
    pub high: Rc<str>,
    pub external_present: Vec<(Rc<str>, Rc<str>)>,
    pub observed_keys: BTreeSet<Rc<str>>,
    pub self_written_at_scan: BTreeSet<Rc<str>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealTimeInterval {
    pub invoke_seq: u64,
    pub complete_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedTxRecord {
    pub id: TxId,
    pub label: Rc<str>,
    pub worker_id: Option<u32>,
    pub snapshot_epoch: Option<u32>,
    pub commit_tid: Option<TidWord>,
    pub delete_only: bool,
    pub reads: Vec<ReadObservation>,
    pub range_reads: Vec<RangeReadObservation>,
    pub writes: Vec<WriteRecord>,
    pub real_time: Option<RealTimeInterval>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortedTxRecord {
    pub id: TxId,
    pub label: Rc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedVersion {
    pub writer_tx: TxId,
    pub tid: TidWord,
    pub value: Option<Rc<str>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitForEntry {
    pub id: TxId,
    pub label: Rc<str>,
    pub held: Vec<Rc<str>>,
    pub remaining: Vec<Rc<str>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitForSnapshot {
    pub participants: Vec<WaitForEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionHistory {
    pub initial_state: BTreeMap<Rc<str>, Rc<str>>,
    pub final_state: BTreeMap<Rc<str>, Rc<str>>,
    pub committed_txs: Vec<CommittedTxRecord>,
    pub aborted_txs: Vec<AbortedTxRecord>,
    pub version_order: BTreeMap<Rc<str>, Vec<CommittedVersion>>,
    pub wait_for_snapshots: Vec<WaitForSnapshot>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsgVerdict {
    Acyclic,
    Cycle,
}

impl DsgVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acyclic => "acyclic",
            Self::Cycle => "cycle",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialEquivVerdict {
    Verified,
    CertificateMismatch,
    NonSerializable,
    ValueSerializableButDsgCyclic,
    SkippedExceedsPermCap,
}

impl SerialEquivVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::CertificateMismatch => "certificate_mismatch",
            Self::NonSerializable => "non_serializable",
            Self::ValueSerializableButDsgCyclic => "value_serializable_but_dsg_cyclic",
            Self::SkippedExceedsPermCap => "skipped_exceeds_perm_cap",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TidOrderVerdict {
    Pass,
    Violation,
}

impl TidOrderVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Violation => "violation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TidViolation {
    pub edge: String,
    pub from_tid: TidWord,
    pub to_tid: TidWord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarrierStats {
    pub distinct_epochs: usize,
    pub virtual_nodes: usize,
    pub barrier_edges: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OccStrictSerialVerdict {
    Pass,
    Cycle,
    MissingRealTimeMetadata,
}

impl OccStrictSerialVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Cycle => "cycle",
            Self::MissingRealTimeMetadata => "missing_real_time_metadata",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrictSerialReport {
    pub verdict: OccStrictSerialVerdict,
    pub cycle: Option<Vec<String>>,
    pub topo_order: Vec<Rc<str>>,
    pub rt_virtual_nodes: usize,
    pub rt_barrier_edges: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConflictGraphStats {
    pub wr_edges: usize,
    pub ww_edges: usize,
    pub rw_edges: usize,
    pub snap_barrier_edges: usize,
    pub rt_barrier_edges: usize,
    pub longest_dag_path: usize,
    pub strongly_connected_components: usize,
    pub top_conflict_keys: Vec<(String, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReport {
    pub dsg_verdict: DsgVerdict,
    pub dsg_cycle: Option<Vec<String>>,
    pub topo_order: Vec<Rc<str>>,
    pub barrier_stats: BarrierStats,
    pub strict_serial_verdict: OccStrictSerialVerdict,
    pub strict_serial_cycle: Option<Vec<String>>,
    pub conflict_graph_stats: ConflictGraphStats,
    pub g1_violation: bool,
    pub snapshot_epoch_leak: bool,
    pub serial_equiv_verdict: SerialEquivVerdict,
    pub valid_serial_orders: Vec<Vec<Rc<str>>>,
    pub tid_order_verdict: TidOrderVerdict,
    pub tid_violation: Option<TidViolation>,
    pub deadlock_detected: bool,
    pub wait_for_cycles: usize,
    pub wait_for_cycle: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeKind {
    Wr = 0,
    Ww = 1,
    Rw = 2,
    Snap = 3,
    Rt = 4,
}

impl EdgeKind {
    const fn rank(self) -> u8 {
        self as u8
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Wr => "wr",
            Self::Ww => "ww",
            Self::Rw => "rw",
            Self::Snap => "snap",
            Self::Rt => "rt",
        }
    }
}

struct RealNode<'a> {
    label: Rc<str>,
    write_epoch: Option<u32>,
    snapshot_epoch: Option<u32>,
    real_time: Option<RealTimeInterval>,
    rec: Option<&'a CommittedTxRecord>,
}

type BaseEdgeMap = BTreeMap<(usize, usize), (EdgeKind, Rc<str>)>;
type BaseAdj = Vec<Vec<(usize, EdgeKind, Rc<str>)>>;
type ParentEdge = (usize, EdgeKind, Option<Rc<str>>);
type BfsCandidate = (usize, EdgeKind, Option<Rc<str>>, usize);
type CandidateMap = BTreeMap<usize, BfsCandidate>;
type OrderedCandidate = (usize, usize, EdgeKind, Option<Rc<str>>, usize);
type MaterializedEdgeMap = BTreeMap<(usize, usize), (EdgeKind, Option<Rc<str>>)>;

fn insert_base_edge(edges: &mut BaseEdgeMap, u: usize, v: usize, kind: EdgeKind, key: &Rc<str>) {
    if u == v {
        return;
    }
    match edges.get_mut(&(u, v)) {
        Some((ek, ekey)) => {
            if (kind.rank(), key.as_ref()) < (ek.rank(), ekey.as_ref()) {
                *ek = kind;
                *ekey = Rc::clone(key);
            }
        }
        None => {
            edges.insert((u, v), (kind, Rc::clone(key)));
        }
    }
}

fn build_real_nodes_and_base_edges(
    history: &ExecutionHistory,
) -> (Vec<RealNode<'_>>, BTreeMap<TxId, usize>, BaseEdgeMap) {
    let mut sorted_committed: Vec<&CommittedTxRecord> = history.committed_txs.iter().collect();
    sorted_committed.sort_by_key(|c| c.id);

    let mut nodes = Vec::with_capacity(sorted_committed.len() + 1);
    let mut id_to_idx = BTreeMap::new();
    nodes.push(RealNode {
        label: Rc::from("T0"),
        write_epoch: None,
        snapshot_epoch: None,
        real_time: None,
        rec: None,
    });
    id_to_idx.insert(TxId::GENESIS, 0usize);

    for rec in sorted_committed {
        let idx = nodes.len();
        id_to_idx.insert(rec.id, idx);
        nodes.push(RealNode {
            label: Rc::clone(&rec.label),
            write_epoch: rec.commit_tid.map(|t| t.epoch()),
            snapshot_epoch: rec.snapshot_epoch,
            real_time: if rec.snapshot_epoch.is_none() {
                rec.real_time
            } else {
                None
            },
            rec: Some(rec),
        });
    }

    let mut base_edges = BaseEdgeMap::new();

    // wr and rw edges from read observations
    for (j_idx, node) in nodes.iter().enumerate().skip(1) {
        let Some(rec) = node.rec else {
            continue;
        };
        for obs in &rec.reads {
            if let Some(&i_idx) = id_to_idx.get(&obs.source_tx) {
                insert_base_edge(&mut base_edges, i_idx, j_idx, EdgeKind::Wr, &obs.key);
            }
            if let Some(versions) = history.version_order.get(&obs.key) {
                if let Some(next_v) = versions.get(obs.version_idx + 1) {
                    if let Some(&m_idx) = id_to_idx.get(&next_v.writer_tx) {
                        insert_base_edge(&mut base_edges, j_idx, m_idx, EdgeKind::Rw, &obs.key);
                    }
                }
            }
        }
        // Range-scan phantom antidependency edges keyed strictly per scan observation.
        for rr in &rec.range_reads {
            if rr.low.as_ref() >= rr.high.as_ref() {
                continue;
            }
            for (key, versions) in history.version_order.range::<str, _>((
                Bound::Included(rr.low.as_ref()),
                Bound::Excluded(rr.high.as_ref()),
            )) {
                if rr.self_written_at_scan.contains(key) || rr.observed_keys.contains(key) {
                    continue;
                }
                if let Some(first_created) = versions.get(1) {
                    if let Some(&m_idx) = id_to_idx.get(&first_created.writer_tx) {
                        insert_base_edge(&mut base_edges, j_idx, m_idx, EdgeKind::Rw, key);
                    }
                }
            }
        }
    }

    // ww edges from consecutive versions in per-key version_order
    for (key, versions) in &history.version_order {
        for pair in versions.windows(2) {
            if let (Some(&i_idx), Some(&j_idx)) = (
                id_to_idx.get(&pair[0].writer_tx),
                id_to_idx.get(&pair[1].writer_tx),
            ) {
                insert_base_edge(&mut base_edges, i_idx, j_idx, EdgeKind::Ww, key);
            }
        }
    }

    (nodes, id_to_idx, base_edges)
}

fn build_base_adj(num_real: usize, base_edges: &BaseEdgeMap) -> BaseAdj {
    let mut adj: BaseAdj = vec![Vec::new(); num_real];
    for (&(u, v), (kind, key)) in base_edges {
        adj[u].push((v, *kind, Rc::clone(key)));
    }
    adj
}

fn format_dsg_edge(from: &str, to: &str, kind: EdgeKind, key: Option<&str>) -> String {
    match kind {
        EdgeKind::Snap => format!("{from} --snap--> {to}"),
        EdgeKind::Rt => format!("{from} --rt--> {to}"),
        _ => format!("{from} --{}({})--> {to}", kind.as_str(), key.unwrap_or("")),
    }
}

/// Canonical shortest-cycle BFS over residual real nodes `residual`, using stored `base_adj`
/// plus on-the-fly implicit `snap` (and optionally `rt`) edges (zero O(n^2) allocation).
/// Every minimum-length cycle is rotated to start at its lowest-TxId node and tie-broken
/// lexicographically by `(node_tx_id, edge_kind_rank, key)`.
fn canonical_shortest_dsg_cycle(
    nodes: &[RealNode<'_>],
    base_adj: &BaseAdj,
    residual: &[usize],
    omit_epoch_out: bool,
    include_rt: bool,
) -> Option<Vec<String>> {
    let num_real = nodes.len();
    let mut in_res = vec![false; num_real];
    let mut res_writers: Vec<(usize, u32)> = Vec::new();
    let mut res_snaps: Vec<(usize, u32)> = Vec::new();
    let mut res_rt_invokes: Vec<(usize, u64)> = Vec::new();
    for &idx in residual {
        in_res[idx] = true;
        if let Some(ep) = nodes[idx].write_epoch {
            res_writers.push((idx, ep));
        }
        if let Some(sp) = nodes[idx].snapshot_epoch {
            res_snaps.push((idx, sp));
        }
        if include_rt {
            if let Some(rt) = nodes[idx].real_time {
                res_rt_invokes.push((idx, rt.invoke_seq));
            }
        }
    }

    let mut best_len = usize::MAX;
    let mut best_cycle: Option<Vec<String>> = None;

    for &s in residual {
        // Any cycle starting at s' > s cannot beat an existing cycle of length <= best_len
        // unless its length is strictly shorter (< best_len).
        let max_allowed_len = if best_cycle.is_some() {
            best_len.saturating_sub(1)
        } else {
            residual.len()
        };
        if max_allowed_len < 2 {
            break;
        }

        let mut visited = vec![false; num_real];
        let mut parent: Vec<Option<ParentEdge>> = vec![None; num_real];
        let mut lex_rank = vec![0usize; num_real];

        visited[s] = true;
        let mut frontier: Vec<usize> = vec![s];

        for depth in 0..max_allowed_len {
            let mut best_closing: Option<BfsCandidate> = None;
            // v -> (u_rank, kind, key, u)
            let mut next_candidates: CandidateMap = BTreeMap::new();

            let consider_edge =
                |u: usize,
                 u_rank: usize,
                 v: usize,
                 kind: EdgeKind,
                 key: Option<Rc<str>>,
                 best_closing: &mut Option<BfsCandidate>,
                 next_candidates: &mut CandidateMap| {
                    if !in_res[v] || v < s {
                        return;
                    }
                    if v == s {
                        let better = match best_closing {
                            None => true,
                            Some((br, bk, bkey, _)) => {
                                (u_rank, kind.rank(), key.as_deref())
                                    < (*br, bk.rank(), bkey.as_deref())
                            }
                        };
                        if better {
                            *best_closing = Some((u_rank, kind, key, u));
                        }
                    } else if !visited[v] && depth + 1 < max_allowed_len {
                        match next_candidates.get_mut(&v) {
                            None => {
                                next_candidates.insert(v, (u_rank, kind, key, u));
                            }
                            Some((br, bk, bkey, bu)) => {
                                if (u_rank, kind.rank(), key.as_deref())
                                    < (*br, bk.rank(), bkey.as_deref())
                                {
                                    *br = u_rank;
                                    *bk = kind;
                                    *bkey = key;
                                    *bu = u;
                                }
                            }
                        }
                    }
                };

            for &u in &frontier {
                let u_rank = lex_rank[u];
                for &(v, kind, ref key) in &base_adj[u] {
                    consider_edge(
                        u,
                        u_rank,
                        v,
                        kind,
                        Some(Rc::clone(key)),
                        &mut best_closing,
                        &mut next_candidates,
                    );
                }
                // On-the-fly implicit snap neighbors not already linked by a base edge
                if let Some(w_ep) = nodes[u].write_epoch {
                    for &(v, s_ep) in &res_snaps {
                        if v >= s
                            && s_ep >= w_ep
                            && base_adj[u].binary_search_by_key(&v, |e| e.0).is_err()
                        {
                            consider_edge(
                                u,
                                u_rank,
                                v,
                                EdgeKind::Snap,
                                None,
                                &mut best_closing,
                                &mut next_candidates,
                            );
                        }
                    }
                }
                if !omit_epoch_out {
                    if let Some(s_ep) = nodes[u].snapshot_epoch {
                        for &(v, w_ep) in &res_writers {
                            if v >= s
                                && w_ep > s_ep
                                && base_adj[u].binary_search_by_key(&v, |e| e.0).is_err()
                            {
                                consider_edge(
                                    u,
                                    u_rank,
                                    v,
                                    EdgeKind::Snap,
                                    None,
                                    &mut best_closing,
                                    &mut next_candidates,
                                );
                            }
                        }
                    }
                }
                if include_rt {
                    if let Some(rt_u) = nodes[u].real_time {
                        for &(v, invoke_v) in &res_rt_invokes {
                            if v >= s
                                && v != u
                                && rt_u.complete_seq < invoke_v
                                && base_adj[u].binary_search_by_key(&v, |e| e.0).is_err()
                            {
                                consider_edge(
                                    u,
                                    u_rank,
                                    v,
                                    EdgeKind::Rt,
                                    None,
                                    &mut best_closing,
                                    &mut next_candidates,
                                );
                            }
                        }
                    }
                }
            }

            if let Some((_, close_kind, close_key, last_u)) = best_closing {
                let mut edges_rev: Vec<(usize, usize, EdgeKind, Option<Rc<str>>)> =
                    Vec::with_capacity(depth + 1);
                edges_rev.push((last_u, s, close_kind, close_key));
                let mut cur = last_u;
                while cur != s {
                    let (prev_u, pk, pkey) = parent[cur].as_ref().expect("parent must exist");
                    edges_rev.push((*prev_u, cur, *pk, pkey.clone()));
                    cur = *prev_u;
                }
                edges_rev.reverse();
                let formatted = edges_rev
                    .into_iter()
                    .map(|(u, v, k, key)| {
                        format_dsg_edge(&nodes[u].label, &nodes[v].label, k, key.as_deref())
                    })
                    .collect::<Vec<_>>();
                best_len = depth + 1;
                best_cycle = Some(formatted);
                break;
            }

            if next_candidates.is_empty() {
                break;
            }

            let mut ordered: Vec<OrderedCandidate> = next_candidates
                .into_iter()
                .map(|(v, (ur, k, key, u))| (ur, v, k, key, u))
                .collect();
            ordered.sort_by(|a, b| {
                (a.0, a.2.rank(), a.3.as_deref(), a.1).cmp(&(b.0, b.2.rank(), b.3.as_deref(), b.1))
            });

            let mut next_frontier = Vec::with_capacity(ordered.len());
            for (rank, (_, v, k, key, u)) in ordered.into_iter().enumerate() {
                visited[v] = true;
                parent[v] = Some((u, k, key));
                lex_rank[v] = rank;
                next_frontier.push(v);
            }
            frontier = next_frontier;
        }
    }

    best_cycle
}

fn check_dsg_barriers(
    nodes: &[RealNode<'_>],
    base_edges: &BaseEdgeMap,
    omit_epoch_out: bool,
) -> (DsgVerdict, Vec<Rc<str>>, Option<Vec<String>>, BarrierStats) {
    let num_real = nodes.len();
    let base_adj = build_base_adj(num_real, base_edges);

    let mut sorted_epochs: Vec<u32> = Vec::new();
    for node in nodes.iter().skip(1) {
        if let Some(ep) = node.write_epoch {
            sorted_epochs.push(ep);
        }
        if let Some(sp) = node.snapshot_epoch {
            sorted_epochs.push(sp);
        }
    }
    sorted_epochs.sort_unstable();
    sorted_epochs.dedup();

    let k = sorted_epochs.len();
    let virtual_nodes = 2 * k;
    let total_nodes = num_real + virtual_nodes;

    let epoch_in = |idx: usize| -> usize { num_real + idx };
    let epoch_out = |idx: usize| -> usize { num_real + k + idx };

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); total_nodes];
    let mut in_deg: Vec<usize> = vec![0; total_nodes];

    // Base edges
    for &(u, v) in base_edges.keys() {
        adj[u].push(v);
        in_deg[v] += 1;
    }

    // Barrier edges
    let mut barrier_edges = 0usize;
    if k > 1 {
        for i in 0..(k - 1) {
            adj[epoch_in(i)].push(epoch_in(i + 1));
            in_deg[epoch_in(i + 1)] += 1;
            barrier_edges += 1;

            if !omit_epoch_out {
                adj[epoch_out(i)].push(epoch_out(i + 1));
                in_deg[epoch_out(i + 1)] += 1;
                barrier_edges += 1;
            }
        }
    }

    for (r_idx, node) in nodes.iter().enumerate().skip(1) {
        if let Some(w_ep) = node.write_epoch {
            let idx = sorted_epochs
                .binary_search(&w_ep)
                .expect("write epoch in sorted_epochs");
            adj[r_idx].push(epoch_in(idx));
            in_deg[epoch_in(idx)] += 1;
            barrier_edges += 1;

            if idx > 0 && !omit_epoch_out {
                adj[epoch_out(idx - 1)].push(r_idx);
                in_deg[r_idx] += 1;
                barrier_edges += 1;
            }
        }
        if let Some(s_ep) = node.snapshot_epoch {
            let idx = sorted_epochs
                .binary_search(&s_ep)
                .expect("snapshot epoch in sorted_epochs");
            adj[epoch_in(idx)].push(r_idx);
            in_deg[r_idx] += 1;
            barrier_edges += 1;

            if !omit_epoch_out {
                adj[r_idx].push(epoch_out(idx));
                in_deg[epoch_out(idx)] += 1;
                barrier_edges += 1;
            }
        }
    }

    // Enforce exact epoch-barrier bounds when within hard total-tx cap
    let committed_count = num_real.saturating_sub(1);
    if committed_count <= HARD_MAX_TOTAL_TXS {
        debug_assert!(k <= HARD_MAX_BARRIER_EPOCHS);
        debug_assert!(virtual_nodes <= HARD_MAX_BARRIER_VIRTUAL_NODES);
        debug_assert!(barrier_edges <= HARD_MAX_BARRIER_EDGES);
    }

    let stats = BarrierStats {
        distinct_epochs: k,
        virtual_nodes,
        barrier_edges,
    };

    // Deterministic Kahn topological sort: drain all ready virtual barrier nodes before each real pop.
    let mut real_ready: BTreeSet<usize> = BTreeSet::new();
    let mut virt_ready: VecDeque<usize> = VecDeque::new();
    for (idx, &deg) in in_deg.iter().enumerate() {
        if deg == 0 {
            if idx < num_real {
                real_ready.insert(idx);
            } else {
                virt_ready.push_back(idx);
            }
        }
    }

    let mut topo_real: Vec<usize> = Vec::with_capacity(num_real);
    loop {
        while let Some(v) = virt_ready.pop_front() {
            for &nxt in &adj[v] {
                in_deg[nxt] -= 1;
                if in_deg[nxt] == 0 {
                    if nxt < num_real {
                        real_ready.insert(nxt);
                    } else {
                        virt_ready.push_back(nxt);
                    }
                }
            }
        }
        let Some(r) = real_ready.pop_first() else {
            break;
        };
        topo_real.push(r);
        for &nxt in &adj[r] {
            in_deg[nxt] -= 1;
            if in_deg[nxt] == 0 {
                if nxt < num_real {
                    real_ready.insert(nxt);
                } else {
                    virt_ready.push_back(nxt);
                }
            }
        }
    }

    if topo_real.len() == num_real {
        let topo_labels = topo_real
            .into_iter()
            .filter(|&i| i != 0)
            .map(|i| Rc::clone(&nodes[i].label))
            .collect();
        (DsgVerdict::Acyclic, topo_labels, None, stats)
    } else {
        let residual: Vec<usize> = (0..num_real).filter(|&i| in_deg[i] > 0).collect();
        let cycle =
            canonical_shortest_dsg_cycle(nodes, &base_adj, &residual, omit_epoch_out, false);
        (DsgVerdict::Cycle, Vec::new(), cycle, stats)
    }
}

/// Checks OCC strict serializability (`DSG ∪ rt`) in `O(n log n + |E_base|)` time using
/// the `RtDone` barrier chain (`<= n` virtual nodes, `<= 3n` edges) alongside `EpochIn`/`EpochOut`.
///
/// Fails closed with [`OccStrictSerialVerdict::MissingRealTimeMetadata`] whenever any committed
/// non-snapshot OCC record lacks a valid `RealTimeInterval`.
pub fn verify_strict_serializability(history: &ExecutionHistory) -> StrictSerialReport {
    let (nodes, _, base_edges) = build_real_nodes_and_base_edges(history);
    verify_strict_serializability_from_nodes(&nodes, &base_edges, false).0
}

fn verify_strict_serializability_from_nodes(
    nodes: &[RealNode<'_>],
    base_edges: &BaseEdgeMap,
    omit_epoch_out: bool,
) -> (StrictSerialReport, usize, usize) {
    let num_real = nodes.len();

    // Fail-closed metadata check for every committed non-snapshot OCC transaction.
    for node in nodes.iter().skip(1) {
        if node.snapshot_epoch.is_none() {
            match node.real_time {
                Some(rt) if rt.invoke_seq <= rt.complete_seq => {}
                _ => {
                    return (
                        StrictSerialReport {
                            verdict: OccStrictSerialVerdict::MissingRealTimeMetadata,
                            cycle: None,
                            topo_order: Vec::new(),
                            rt_virtual_nodes: 0,
                            rt_barrier_edges: 0,
                        },
                        0,
                        0,
                    );
                }
            }
        }
    }

    let base_adj = build_base_adj(num_real, base_edges);

    let mut sorted_epochs: Vec<u32> = Vec::new();
    let mut sorted_completes: Vec<u64> = Vec::new();
    for node in nodes.iter().skip(1) {
        if let Some(ep) = node.write_epoch {
            sorted_epochs.push(ep);
        }
        if let Some(sp) = node.snapshot_epoch {
            sorted_epochs.push(sp);
        }
        if let Some(rt) = node.real_time {
            sorted_completes.push(rt.complete_seq);
        }
    }
    sorted_epochs.sort_unstable();
    sorted_epochs.dedup();
    sorted_completes.sort_unstable();
    sorted_completes.dedup();

    let k = sorted_epochs.len();
    let m = sorted_completes.len();
    let total_nodes = num_real + 2 * k + m;

    let epoch_in = |idx: usize| -> usize { num_real + idx };
    let epoch_out = |idx: usize| -> usize { num_real + k + idx };
    let rt_done = |idx: usize| -> usize { num_real + 2 * k + idx };

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); total_nodes];
    let mut in_deg: Vec<usize> = vec![0; total_nodes];

    for &(u, v) in base_edges.keys() {
        adj[u].push(v);
        in_deg[v] += 1;
    }

    if k > 1 {
        for i in 0..(k - 1) {
            adj[epoch_in(i)].push(epoch_in(i + 1));
            in_deg[epoch_in(i + 1)] += 1;
            if !omit_epoch_out {
                adj[epoch_out(i)].push(epoch_out(i + 1));
                in_deg[epoch_out(i + 1)] += 1;
            }
        }
    }
    for (r_idx, node) in nodes.iter().enumerate().skip(1) {
        if let Some(w_ep) = node.write_epoch {
            let idx = sorted_epochs.binary_search(&w_ep).unwrap();
            adj[r_idx].push(epoch_in(idx));
            in_deg[epoch_in(idx)] += 1;
            if idx > 0 && !omit_epoch_out {
                adj[epoch_out(idx - 1)].push(r_idx);
                in_deg[r_idx] += 1;
            }
        }
        if let Some(s_ep) = node.snapshot_epoch {
            let idx = sorted_epochs.binary_search(&s_ep).unwrap();
            adj[epoch_in(idx)].push(r_idx);
            in_deg[r_idx] += 1;
            if !omit_epoch_out {
                adj[r_idx].push(epoch_out(idx));
                in_deg[epoch_out(idx)] += 1;
            }
        }
    }

    let mut rt_barrier_edges = 0usize;
    if m > 1 {
        for i in 0..(m - 1) {
            adj[rt_done(i)].push(rt_done(i + 1));
            in_deg[rt_done(i + 1)] += 1;
            rt_barrier_edges += 1;
        }
    }
    for (r_idx, node) in nodes.iter().enumerate().skip(1) {
        if let Some(rt) = node.real_time {
            let comp_idx = sorted_completes.binary_search(&rt.complete_seq).unwrap();
            adj[r_idx].push(rt_done(comp_idx));
            in_deg[rt_done(comp_idx)] += 1;
            rt_barrier_edges += 1;

            let pred_count = sorted_completes.partition_point(|&c| c < rt.invoke_seq);
            if pred_count > 0 {
                adj[rt_done(pred_count - 1)].push(r_idx);
                in_deg[r_idx] += 1;
                rt_barrier_edges += 1;
            }
        }
    }

    let scc_count = count_real_sccs(num_real, &adj);

    let mut real_ready: BTreeSet<usize> = BTreeSet::new();
    let mut virt_ready: VecDeque<usize> = VecDeque::new();
    for (idx, &deg) in in_deg.iter().enumerate() {
        if deg == 0 {
            if idx < num_real {
                real_ready.insert(idx);
            } else {
                virt_ready.push_back(idx);
            }
        }
    }

    let mut topo_all: Vec<usize> = Vec::with_capacity(total_nodes);
    let mut topo_real: Vec<usize> = Vec::with_capacity(num_real);
    loop {
        while let Some(v) = virt_ready.pop_front() {
            topo_all.push(v);
            for &nxt in &adj[v] {
                in_deg[nxt] -= 1;
                if in_deg[nxt] == 0 {
                    if nxt < num_real {
                        real_ready.insert(nxt);
                    } else {
                        virt_ready.push_back(nxt);
                    }
                }
            }
        }
        let Some(r) = real_ready.pop_first() else {
            break;
        };
        topo_all.push(r);
        topo_real.push(r);
        for &nxt in &adj[r] {
            in_deg[nxt] -= 1;
            if in_deg[nxt] == 0 {
                if nxt < num_real {
                    real_ready.insert(nxt);
                } else {
                    virt_ready.push_back(nxt);
                }
            }
        }
    }

    if topo_real.len() == num_real {
        // Compute longest logical path across committed real nodes (1..num_real) in O(V + E).
        let mut dp: Vec<Option<usize>> = vec![None; total_nodes];
        for slot in dp.iter_mut().take(num_real).skip(1) {
            *slot = Some(0);
        }
        let mut longest = 0usize;
        for &u in &topo_all {
            let Some(du) = dp[u] else {
                continue;
            };
            let u_is_real = u < num_real;
            for &v in &adj[u] {
                let step = if u_is_real { 1 } else { 0 };
                let cand = du + step;
                let update = match dp[v] {
                    None => true,
                    Some(cur) => cand > cur,
                };
                if update {
                    dp[v] = Some(cand);
                }
                if v > 0 && v < num_real && cand > longest {
                    longest = cand;
                }
            }
        }

        let topo_labels = topo_real
            .into_iter()
            .filter(|&i| i != 0)
            .map(|i| Rc::clone(&nodes[i].label))
            .collect();
        (
            StrictSerialReport {
                verdict: OccStrictSerialVerdict::Pass,
                cycle: None,
                topo_order: topo_labels,
                rt_virtual_nodes: m,
                rt_barrier_edges,
            },
            longest,
            scc_count,
        )
    } else {
        let residual: Vec<usize> = (0..num_real).filter(|&i| in_deg[i] > 0).collect();
        let cycle = canonical_shortest_dsg_cycle(nodes, &base_adj, &residual, omit_epoch_out, true);
        (
            StrictSerialReport {
                verdict: OccStrictSerialVerdict::Cycle,
                cycle,
                topo_order: Vec::new(),
                rt_virtual_nodes: m,
                rt_barrier_edges,
            },
            0,
            scc_count,
        )
    }
}

/// Iterative Tarjan SCC counter over `adj`, returning the count of SCCs that contain
/// at least one committed transaction node (`1..num_real`).
fn count_real_sccs(num_real: usize, adj: &[Vec<usize>]) -> usize {
    let total = adj.len();
    if num_real <= 1 {
        return 0;
    }
    let mut index = vec![usize::MAX; total];
    let mut lowlink = vec![0usize; total];
    let mut on_stack = vec![false; total];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut next_index = 0usize;
    let mut real_sccs = 0usize;

    for start in 1..num_real {
        if index[start] != usize::MAX {
            continue;
        }
        index[start] = next_index;
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((u, edge_i)) = call_stack.last_mut() {
            let u_node = *u;
            if *edge_i < adj[u_node].len() {
                let v = adj[u_node][*edge_i];
                *edge_i += 1;
                if index[v] == usize::MAX {
                    index[v] = next_index;
                    lowlink[v] = next_index;
                    next_index += 1;
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push((v, 0));
                } else if on_stack[v] && index[v] < lowlink[u_node] {
                    lowlink[u_node] = index[v];
                }
            } else {
                call_stack.pop();
                if lowlink[u_node] == index[u_node] {
                    let mut has_real = false;
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        if w > 0 && w < num_real {
                            has_real = true;
                        }
                        if w == u_node {
                            break;
                        }
                    }
                    if has_real {
                        real_sccs += 1;
                    }
                }
                if let Some((parent, _)) = call_stack.last() {
                    let p = *parent;
                    if lowlink[u_node] < lowlink[p] {
                        lowlink[p] = lowlink[u_node];
                    }
                }
            }
        }
    }

    real_sccs
}

fn compute_conflict_graph_stats(
    base_edges: &BaseEdgeMap,
    snap_barrier_edges: usize,
    rt_barrier_edges: usize,
    longest_dag_path: usize,
    strongly_connected_components: usize,
) -> ConflictGraphStats {
    let mut wr_edges = 0usize;
    let mut ww_edges = 0usize;
    let mut rw_edges = 0usize;
    let mut key_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (kind, key) in base_edges.values() {
        match kind {
            EdgeKind::Wr => wr_edges += 1,
            EdgeKind::Ww => ww_edges += 1,
            EdgeKind::Rw => rw_edges += 1,
            EdgeKind::Snap | EdgeKind::Rt => {}
        }
        *key_counts.entry(key.to_string()).or_insert(0) += 1;
    }
    let mut top_conflict_keys: Vec<(String, usize)> = key_counts.into_iter().collect();
    top_conflict_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_conflict_keys.truncate(8);

    ConflictGraphStats {
        wr_edges,
        ww_edges,
        rw_edges,
        snap_barrier_edges,
        rt_barrier_edges,
        longest_dag_path,
        strongly_connected_components,
        top_conflict_keys,
    }
}

/// Computes an auxiliary `O(V + E)` conflict-graph summary over `history`.
pub fn analyze_conflict_graph(history: &ExecutionHistory) -> ConflictGraphStats {
    let (nodes, _, base_edges) = build_real_nodes_and_base_edges(history);
    let (_, _, _, barrier_stats) = check_dsg_barriers(&nodes, &base_edges, false);
    let (sser, longest_dag_path, sccs) =
        verify_strict_serializability_from_nodes(&nodes, &base_edges, false);
    compute_conflict_graph_stats(
        &base_edges,
        barrier_stats.barrier_edges,
        sser.rt_barrier_edges,
        longest_dag_path,
        sccs,
    )
}

/// Reference `O(n^2)` materialized `DSG ∪ snap ∪ rt` strict-serializability verifier for
/// differential testing against the `O(n log n)` `RtDone` barrier-chain implementation.
pub fn verify_strict_serializability_materialized_reference(
    history: &ExecutionHistory,
) -> StrictSerialReport {
    let (nodes, _, base_edges) = build_real_nodes_and_base_edges(history);
    let num_real = nodes.len();

    for node in nodes.iter().skip(1) {
        if node.snapshot_epoch.is_none() {
            match node.real_time {
                Some(rt) if rt.invoke_seq <= rt.complete_seq => {}
                _ => {
                    return StrictSerialReport {
                        verdict: OccStrictSerialVerdict::MissingRealTimeMetadata,
                        cycle: None,
                        topo_order: Vec::new(),
                        rt_virtual_nodes: 0,
                        rt_barrier_edges: 0,
                    };
                }
            }
        }
    }

    let base_adj = build_base_adj(num_real, &base_edges);
    let mut all_edges: MaterializedEdgeMap = base_edges
        .iter()
        .map(|(&(u, v), (k, key))| ((u, v), (*k, Some(Rc::clone(key)))))
        .collect();

    for (i, node_i) in nodes.iter().enumerate().skip(1) {
        if let Some(w_ep) = node_i.write_epoch {
            for (j, node_j) in nodes.iter().enumerate().skip(1) {
                if i == j {
                    continue;
                }
                if let Some(s_ep) = node_j.snapshot_epoch {
                    if w_ep <= s_ep {
                        all_edges.entry((i, j)).or_insert((EdgeKind::Snap, None));
                    } else {
                        all_edges.entry((j, i)).or_insert((EdgeKind::Snap, None));
                    }
                }
            }
        }
        if let Some(rt_i) = node_i.real_time {
            for (j, node_j) in nodes.iter().enumerate().skip(1) {
                if i == j {
                    continue;
                }
                if let Some(rt_j) = node_j.real_time {
                    if rt_i.complete_seq < rt_j.invoke_seq {
                        all_edges.entry((i, j)).or_insert((EdgeKind::Rt, None));
                    }
                }
            }
        }
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_real];
    let mut in_deg: Vec<usize> = vec![0; num_real];
    for &(u, v) in all_edges.keys() {
        adj[u].push(v);
        in_deg[v] += 1;
    }

    let mut ready: BTreeSet<usize> = (0..num_real).filter(|&i| in_deg[i] == 0).collect();
    let mut topo_real: Vec<usize> = Vec::with_capacity(num_real);
    while let Some(u) = ready.pop_first() {
        topo_real.push(u);
        for &v in &adj[u] {
            in_deg[v] -= 1;
            if in_deg[v] == 0 {
                ready.insert(v);
            }
        }
    }

    if topo_real.len() == num_real {
        let labels = topo_real
            .into_iter()
            .filter(|&i| i != 0)
            .map(|i| Rc::clone(&nodes[i].label))
            .collect();
        StrictSerialReport {
            verdict: OccStrictSerialVerdict::Pass,
            cycle: None,
            topo_order: labels,
            rt_virtual_nodes: 0,
            rt_barrier_edges: 0,
        }
    } else {
        let residual: Vec<usize> = (0..num_real).filter(|&i| in_deg[i] > 0).collect();
        let cycle = canonical_shortest_dsg_cycle(&nodes, &base_adj, &residual, false, true);
        StrictSerialReport {
            verdict: OccStrictSerialVerdict::Cycle,
            cycle,
            topo_order: Vec::new(),
            rt_virtual_nodes: 0,
            rt_barrier_edges: 0,
        }
    }
}

fn check_g1_and_snapshot_leak(history: &ExecutionHistory) -> (bool, bool) {
    let mut committed_ids: BTreeSet<TxId> = BTreeSet::new();
    committed_ids.insert(TxId::GENESIS);
    for c in &history.committed_txs {
        committed_ids.insert(c.id);
    }

    let mut g1_violation = false;
    let mut snapshot_epoch_leak = false;

    for c in &history.committed_txs {
        for obs in &c.reads {
            if !committed_ids.contains(&obs.source_tx) {
                g1_violation = true;
            }
            match history
                .version_order
                .get(&obs.key)
                .and_then(|vs| vs.get(obs.version_idx))
            {
                Some(cv) => {
                    if cv.writer_tx != obs.source_tx || cv.value != obs.value {
                        g1_violation = true;
                    }
                }
                None => {
                    g1_violation = true;
                }
            }
            if let Some(snap_ep) = c.snapshot_epoch {
                if obs.observed_tid.epoch() > snap_ep {
                    snapshot_epoch_leak = true;
                }
            }
        }
    }

    (g1_violation, snapshot_epoch_leak)
}

fn check_tid_order(
    history: &ExecutionHistory,
    nodes: &[RealNode<'_>],
    id_to_idx: &BTreeMap<TxId, usize>,
) -> (TidOrderVerdict, Option<TidViolation>) {
    // 1. wr edges between write transactions
    for j_node in nodes.iter().skip(1) {
        let Some(j_rec) = j_node.rec else {
            continue;
        };
        let Some(to_tid) = j_rec.commit_tid else {
            continue;
        };
        for obs in &j_rec.reads {
            if obs.source_tx == TxId::GENESIS || obs.source_tx == j_rec.id {
                continue;
            }
            if let Some(&i_idx) = id_to_idx.get(&obs.source_tx) {
                if let Some(i_rec) = nodes[i_idx].rec {
                    if let Some(from_tid) = i_rec.commit_tid {
                        if from_tid.version() >= to_tid.version() {
                            return (
                                TidOrderVerdict::Violation,
                                Some(TidViolation {
                                    edge: format!(
                                        "{} --wr({})--> {}",
                                        i_rec.label, obs.key, j_rec.label
                                    ),
                                    from_tid,
                                    to_tid,
                                }),
                            );
                        }
                    }
                }
            }
        }
    }

    // 2. ww edges between write transactions
    for (key, versions) in &history.version_order {
        for pair in versions.windows(2) {
            if pair[0].writer_tx == TxId::GENESIS || pair[0].writer_tx == pair[1].writer_tx {
                continue;
            }
            if let (Some(&i_idx), Some(&j_idx)) = (
                id_to_idx.get(&pair[0].writer_tx),
                id_to_idx.get(&pair[1].writer_tx),
            ) {
                if let (Some(i_rec), Some(j_rec)) = (nodes[i_idx].rec, nodes[j_idx].rec) {
                    if let (Some(from_tid), Some(to_tid)) = (i_rec.commit_tid, j_rec.commit_tid) {
                        if from_tid.version() >= to_tid.version() {
                            return (
                                TidOrderVerdict::Violation,
                                Some(TidViolation {
                                    edge: format!(
                                        "{} --ww({})--> {}",
                                        i_rec.label, key, j_rec.label
                                    ),
                                    from_tid,
                                    to_tid,
                                }),
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Consecutive commits on the same worker_id
    let mut last_by_worker: BTreeMap<u32, (&Rc<str>, TidWord)> = BTreeMap::new();
    for rec in &history.committed_txs {
        if let (Some(w), Some(tid)) = (rec.worker_id, rec.commit_tid) {
            if let Some((prev_lbl, prev_tid)) = last_by_worker.get(&w) {
                if prev_tid.version() >= tid.version() {
                    return (
                        TidOrderVerdict::Violation,
                        Some(TidViolation {
                            edge: format!("{prev_lbl} --worker({w})--> {}", rec.label),
                            from_tid: *prev_tid,
                            to_tid: tid,
                        }),
                    );
                }
            }
            last_by_worker.insert(w, (&rec.label, tid));
        }
    }

    // 4. Epoch floor check for every committed write tx
    for rec in &history.committed_txs {
        if let Some(tid) = rec.commit_tid {
            let floor = TidVersion::epoch_floor(tid.epoch());
            if tid.version() <= floor {
                let floor_word =
                    TidWord::try_new(floor, false, true, false).unwrap_or(TidWord::from_raw(0));
                return (
                    TidOrderVerdict::Violation,
                    Some(TidViolation {
                        edge: format!("epoch_floor({}) --floor--> {}", tid.epoch(), rec.label),
                        from_tid: floor_word,
                        to_tid: tid,
                    }),
                );
            }
        }
    }

    (TidOrderVerdict::Pass, None)
}

fn find_wait_for_cycle(snapshot: &WaitForSnapshot) -> Option<Vec<String>> {
    let mut entries: Vec<&WaitForEntry> = snapshot.participants.iter().collect();
    entries.sort_by_key(|e| e.id);
    let n = entries.len();
    if n < 2 {
        return None;
    }

    let mut holder_by_key: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        for k in &entry.held {
            holder_by_key.insert(k.as_ref(), idx);
        }
    }

    // Deduplicate parallel edges keeping smallest UTF-8 key
    let mut edge_map: BTreeMap<(usize, usize), Rc<str>> = BTreeMap::new();
    for (a_idx, entry) in entries.iter().enumerate() {
        for k in &entry.remaining {
            if let Some(&b_idx) = holder_by_key.get(k.as_ref()) {
                if a_idx != b_idx {
                    match edge_map.get_mut(&(a_idx, b_idx)) {
                        Some(existing) if k.as_ref() < existing.as_ref() => {
                            *existing = Rc::clone(k);
                        }
                        None => {
                            edge_map.insert((a_idx, b_idx), Rc::clone(k));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let mut adj: Vec<Vec<(usize, Rc<str>)>> = vec![Vec::new(); n];
    for ((u, v), k) in edge_map {
        adj[u].push((v, k));
    }

    let mut best_len = usize::MAX;
    let mut best_cycle: Option<Vec<String>> = None;

    for s in 0..n {
        let max_allowed_len = if best_cycle.is_some() {
            best_len.saturating_sub(1)
        } else {
            n
        };
        if max_allowed_len < 2 {
            break;
        }

        let mut visited = vec![false; n];
        let mut parent: Vec<Option<(usize, Rc<str>)>> = vec![None; n];
        let mut lex_rank = vec![0usize; n];
        visited[s] = true;
        let mut frontier = vec![s];

        for depth in 0..max_allowed_len {
            let mut best_closing: Option<(usize, Rc<str>, usize)> = None;
            let mut next_candidates: BTreeMap<usize, (usize, Rc<str>, usize)> = BTreeMap::new();

            for &u in &frontier {
                let ur = lex_rank[u];
                for (v, key) in &adj[u] {
                    let v = *v;
                    if v < s {
                        continue;
                    }
                    if v == s {
                        let better = match &best_closing {
                            None => true,
                            Some((br, bkey, _)) => (ur, key.as_ref()) < (*br, bkey.as_ref()),
                        };
                        if better {
                            best_closing = Some((ur, Rc::clone(key), u));
                        }
                    } else if !visited[v] && depth + 1 < max_allowed_len {
                        match next_candidates.get_mut(&v) {
                            None => {
                                next_candidates.insert(v, (ur, Rc::clone(key), u));
                            }
                            Some((br, bkey, bu)) => {
                                if (ur, key.as_ref()) < (*br, bkey.as_ref()) {
                                    *br = ur;
                                    *bkey = Rc::clone(key);
                                    *bu = u;
                                }
                            }
                        }
                    }
                }
            }

            if let Some((_, close_key, last_u)) = best_closing {
                let mut edges_rev: Vec<(usize, usize, Rc<str>)> = Vec::with_capacity(depth + 1);
                edges_rev.push((last_u, s, close_key));
                let mut cur = last_u;
                while cur != s {
                    let (pu, pkey) = parent[cur].as_ref().unwrap();
                    edges_rev.push((*pu, cur, Rc::clone(pkey)));
                    cur = *pu;
                }
                edges_rev.reverse();
                let formatted = edges_rev
                    .into_iter()
                    .map(|(u, v, k)| {
                        format!("{} --needs({k})--> {}", entries[u].label, entries[v].label)
                    })
                    .collect();
                best_len = depth + 1;
                best_cycle = Some(formatted);
                break;
            }

            if next_candidates.is_empty() {
                break;
            }

            let mut ordered: Vec<(usize, usize, Rc<str>, usize)> = next_candidates
                .into_iter()
                .map(|(v, (ur, k, u))| (ur, v, k, u))
                .collect();
            ordered.sort_by(|a, b| (a.0, a.2.as_ref(), a.1).cmp(&(b.0, b.2.as_ref(), b.1)));

            let mut next_frontier = Vec::with_capacity(ordered.len());
            for (rank, (_, v, k, u)) in ordered.into_iter().enumerate() {
                visited[v] = true;
                parent[v] = Some((u, k));
                lex_rank[v] = rank;
                next_frontier.push(v);
            }
            frontier = next_frontier;
        }
    }

    best_cycle
}

struct NaiveTxIo<'a> {
    label: Rc<str>,
    reads: Vec<(Rc<str>, Option<Rc<str>>)>,
    range_reads: &'a [RangeReadObservation],
    writes: Vec<(Rc<str>, Option<Rc<str>>)>,
}

fn reads_match(
    state: &BTreeMap<Rc<str>, Rc<str>>,
    reads: &[(Rc<str>, Option<Rc<str>>)],
    range_reads: &[RangeReadObservation],
) -> bool {
    for (k, expected) in reads {
        if state.get(k) != expected.as_ref() {
            return false;
        }
    }
    for rr in range_reads {
        if rr.low.as_ref() >= rr.high.as_ref() {
            return false;
        }
        let mut iter = state
            .range::<str, _>((
                Bound::Included(rr.low.as_ref()),
                Bound::Excluded(rr.high.as_ref()),
            ))
            .filter(|(k, _)| !rr.self_written_at_scan.contains(*k));
        for (exp_k, exp_v) in &rr.external_present {
            match iter.next() {
                Some((act_k, act_v)) if act_k == exp_k && act_v == exp_v => {}
                _ => return false,
            }
        }
        if iter.next().is_some() {
            return false;
        }
    }
    true
}

fn apply_writes_with_undo(
    state: &mut BTreeMap<Rc<str>, Rc<str>>,
    writes: &[(Rc<str>, Option<Rc<str>>)],
    undo: &mut Vec<(Rc<str>, Option<Rc<str>>)>,
) {
    for (k, val) in writes {
        let prev = match val {
            Some(v) => state.insert(Rc::clone(k), Rc::clone(v)),
            None => state.remove(k),
        };
        undo.push((Rc::clone(k), prev));
    }
}

fn rollback_undo(
    state: &mut BTreeMap<Rc<str>, Rc<str>>,
    undo: &mut Vec<(Rc<str>, Option<Rc<str>>)>,
    mark: usize,
) {
    while undo.len() > mark {
        if let Some((k, prev)) = undo.pop() {
            match prev {
                Some(v) => {
                    state.insert(k, v);
                }
                None => {
                    state.remove(&k);
                }
            }
        }
    }
}

fn oracle_b_dfs(
    txs: &[NaiveTxIo<'_>],
    final_state: &BTreeMap<Rc<str>, Rc<str>>,
    state: &mut BTreeMap<Rc<str>, Rc<str>>,
    used: &mut [bool],
    order: &mut Vec<usize>,
    undo: &mut Vec<(Rc<str>, Option<Rc<str>>)>,
) -> bool {
    if order.len() == txs.len() {
        return state == final_state;
    }
    for i in 0..txs.len() {
        if used[i] {
            continue;
        }
        if !reads_match(state, &txs[i].reads, txs[i].range_reads) {
            continue;
        }
        let mark = undo.len();
        apply_writes_with_undo(state, &txs[i].writes, undo);
        used[i] = true;
        order.push(i);
        if oracle_b_dfs(txs, final_state, state, used, order, undo) {
            return true;
        }
        order.pop();
        used[i] = false;
        rollback_undo(state, undo, mark);
    }
    false
}

fn run_oracle_b(
    history: &ExecutionHistory,
    dsg_verdict: DsgVerdict,
    topo_order: &[Rc<str>],
    max_oracle_perm_txs: usize,
) -> (SerialEquivVerdict, Vec<Vec<Rc<str>>>) {
    let mut sorted_committed: Vec<&CommittedTxRecord> = history.committed_txs.iter().collect();
    sorted_committed.sort_by_key(|c| c.id);

    let txs: Vec<NaiveTxIo<'_>> = sorted_committed
        .iter()
        .map(|c| NaiveTxIo {
            label: Rc::clone(&c.label),
            reads: c
                .reads
                .iter()
                .map(|r| (Rc::clone(&r.key), r.value.clone()))
                .collect(),
            range_reads: &c.range_reads,
            writes: c
                .writes
                .iter()
                .map(|w| (Rc::clone(&w.key), w.value.clone()))
                .collect(),
        })
        .collect();

    if dsg_verdict == DsgVerdict::Acyclic {
        let by_label: BTreeMap<&str, &NaiveTxIo<'_>> =
            txs.iter().map(|t| (t.label.as_ref(), t)).collect();
        let mut state = history.initial_state.clone();
        let mut ok = topo_order.len() == txs.len();
        if ok {
            for lbl in topo_order {
                let Some(tx) = by_label.get(lbl.as_ref()) else {
                    ok = false;
                    break;
                };
                if !reads_match(&state, &tx.reads, tx.range_reads) {
                    ok = false;
                    break;
                }
                for (k, val) in &tx.writes {
                    match val {
                        Some(v) => {
                            state.insert(Rc::clone(k), Rc::clone(v));
                        }
                        None => {
                            state.remove(k);
                        }
                    }
                }
            }
        }
        if ok && state == history.final_state {
            (SerialEquivVerdict::Verified, vec![topo_order.to_vec()])
        } else {
            (SerialEquivVerdict::CertificateMismatch, Vec::new())
        }
    } else if txs.len() <= max_oracle_perm_txs {
        let mut state = history.initial_state.clone();
        let mut used = vec![false; txs.len()];
        let mut order = Vec::with_capacity(txs.len());
        let mut undo = Vec::new();
        if oracle_b_dfs(
            &txs,
            &history.final_state,
            &mut state,
            &mut used,
            &mut order,
            &mut undo,
        ) {
            let labels = order
                .into_iter()
                .map(|i| Rc::clone(&txs[i].label))
                .collect();
            (
                SerialEquivVerdict::ValueSerializableButDsgCyclic,
                vec![labels],
            )
        } else {
            (SerialEquivVerdict::NonSerializable, Vec::new())
        }
    } else {
        (SerialEquivVerdict::SkippedExceedsPermCap, Vec::new())
    }
}

pub(crate) fn verify_history_internal(
    history: &ExecutionHistory,
    max_oracle_perm_txs: usize,
    omit_epoch_out: bool,
) -> OracleReport {
    let (nodes, id_to_idx, base_edges) = build_real_nodes_and_base_edges(history);
    let (dsg_verdict, topo_order, dsg_cycle, barrier_stats) =
        check_dsg_barriers(&nodes, &base_edges, omit_epoch_out);
    let (sser, longest_dag_path, sccs) =
        verify_strict_serializability_from_nodes(&nodes, &base_edges, omit_epoch_out);
    let conflict_graph_stats = compute_conflict_graph_stats(
        &base_edges,
        barrier_stats.barrier_edges,
        sser.rt_barrier_edges,
        longest_dag_path,
        sccs,
    );
    let (g1_violation, snapshot_epoch_leak) = check_g1_and_snapshot_leak(history);
    let (tid_order_verdict, tid_violation) = check_tid_order(history, &nodes, &id_to_idx);

    let mut wait_for_cycles = 0usize;
    let mut wait_for_cycle = None;
    for snap in &history.wait_for_snapshots {
        if let Some(cycle) = find_wait_for_cycle(snap) {
            wait_for_cycles += 1;
            if wait_for_cycle.is_none() {
                wait_for_cycle = Some(cycle);
            }
        }
    }
    let deadlock_detected = wait_for_cycles > 0;

    let (serial_equiv_verdict, valid_serial_orders) =
        run_oracle_b(history, dsg_verdict, &topo_order, max_oracle_perm_txs);

    OracleReport {
        dsg_verdict,
        dsg_cycle,
        topo_order,
        barrier_stats,
        strict_serial_verdict: sser.verdict,
        strict_serial_cycle: sser.cycle,
        conflict_graph_stats,
        g1_violation,
        snapshot_epoch_leak,
        serial_equiv_verdict,
        valid_serial_orders,
        tid_order_verdict,
        tid_violation,
        deadlock_detected,
        wait_for_cycles,
        wait_for_cycle,
    }
}

pub fn verify_history(history: &ExecutionHistory, max_oracle_perm_txs: usize) -> OracleReport {
    verify_history_internal(history, max_oracle_perm_txs, false)
}

/// Reference materialized-`snap`-edge DSG verifier for differential testing against the
/// production O(n + epochs) Pre/Post barrier-chain implementation.
pub fn verify_dsg_materialized_reference(
    history: &ExecutionHistory,
) -> (DsgVerdict, Vec<Rc<str>>, Option<Vec<String>>) {
    let (nodes, _, base_edges) = build_real_nodes_and_base_edges(history);
    let num_real = nodes.len();
    let base_adj = build_base_adj(num_real, &base_edges);

    let mut all_edges: MaterializedEdgeMap = base_edges
        .iter()
        .map(|(&(u, v), (k, key))| ((u, v), (*k, Some(Rc::clone(key)))))
        .collect();

    for (i, node_i) in nodes.iter().enumerate().skip(1) {
        if let Some(w_ep) = node_i.write_epoch {
            for (j, node_j) in nodes.iter().enumerate().skip(1) {
                if i == j {
                    continue;
                }
                if let Some(s_ep) = node_j.snapshot_epoch {
                    if w_ep <= s_ep {
                        all_edges.entry((i, j)).or_insert((EdgeKind::Snap, None));
                    } else {
                        all_edges.entry((j, i)).or_insert((EdgeKind::Snap, None));
                    }
                }
            }
        }
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_real];
    let mut in_deg: Vec<usize> = vec![0; num_real];
    for &(u, v) in all_edges.keys() {
        adj[u].push(v);
        in_deg[v] += 1;
    }

    let mut ready: BTreeSet<usize> = (0..num_real).filter(|&i| in_deg[i] == 0).collect();
    let mut topo_real: Vec<usize> = Vec::with_capacity(num_real);
    while let Some(u) = ready.pop_first() {
        topo_real.push(u);
        for &v in &adj[u] {
            in_deg[v] -= 1;
            if in_deg[v] == 0 {
                ready.insert(v);
            }
        }
    }

    if topo_real.len() == num_real {
        let labels = topo_real
            .into_iter()
            .filter(|&i| i != 0)
            .map(|i| Rc::clone(&nodes[i].label))
            .collect();
        (DsgVerdict::Acyclic, labels, None)
    } else {
        let residual: Vec<usize> = (0..num_real).filter(|&i| in_deg[i] > 0).collect();
        let cycle = canonical_shortest_dsg_cycle(&nodes, &base_adj, &residual, false, false);
        (DsgVerdict::Cycle, Vec::new(), cycle)
    }
}

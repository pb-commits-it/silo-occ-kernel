//! Controlled code-level mutants enabled solely under `--features mutants` to verify
//! anti-tautology red-on-mutation coverage of internal kernel and oracle invariants.

use crate::oracle::{verify_history_internal, ExecutionHistory, OracleReport};
use crate::store::{Store, StoreError, StoreMutantFlags};
use crate::tid::{TidVersion, TidWord, SEQ_SHIFT};
use crate::trace::{execute_commands_and_verify, TraceReport, TraceSpec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeMutant {
    /// M1: Unchecked TID sequence increment allowing SEQ_MAX to carry into epoch + 1.
    UncheckedTidSeqCarry,
    /// M2: Disables F1 lower bound (allows BeginSnapshot below max_seed_epoch).
    AllowSnapshotBelowSeedEpoch,
    /// M3: Omits Phase 3 history capacity pre-check (partial publish before failing).
    NonAtomicPhase3HistoryCheck,
    /// M4: Allocates a store slot on negative read of an absent key.
    NegativeReadAllocatesSlot,
    /// M5: Omits EpochOut barrier edges in Oracle A DSG.
    OmitEpochOutBarriers,
    /// M6: Skips left-leaf version bump during pre-insert split in RangeIndex.
    SkipSplitNodeVersionBump,
    /// M7: Computes MVCC history GC cutoff ignoring active snapshot pinned epochs.
    GcIgnoresActiveSnapshots,
}

pub fn run_trace_with_mutant(
    spec: &TraceSpec,
    mutant: CodeMutant,
) -> Result<TraceReport, StoreError> {
    let limits = spec.limits.validated().map_err(StoreError::Limit)?;
    let mut store = Store::new(
        spec.initial_epoch,
        &spec.initial_records,
        limits.store,
        spec.protocol_mode,
    )?;

    let mut flags = StoreMutantFlags::default();
    let mut omit_epoch_out = false;
    match mutant {
        CodeMutant::UncheckedTidSeqCarry => {}
        CodeMutant::AllowSnapshotBelowSeedEpoch => flags.allow_snapshot_below_seed_epoch = true,
        CodeMutant::NonAtomicPhase3HistoryCheck => flags.non_atomic_phase3_history_check = true,
        CodeMutant::NegativeReadAllocatesSlot => flags.negative_read_allocates_slot = true,
        CodeMutant::OmitEpochOutBarriers => omit_epoch_out = true,
        CodeMutant::SkipSplitNodeVersionBump => flags.skip_split_node_version_bump = true,
        CodeMutant::GcIgnoresActiveSnapshots => flags.gc_ignores_active_snapshots = true,
    }
    store.set_mutant_flags(flags);
    Ok(execute_commands_and_verify(
        spec,
        &mut store,
        omit_epoch_out,
    ))
}

/// M1 diagnostic mutant: unchecked `raw + (1 << SEQ_SHIFT)` carry into epoch bit 32.
pub fn checked_next_in_epoch_unchecked_carry(
    read_max: Option<TidVersion>,
    write_max: Option<TidVersion>,
    worker_last: Option<TidVersion>,
    global_epoch: u32,
) -> TidVersion {
    let mut base = TidVersion::epoch_floor(global_epoch);
    for v in [read_max, write_max, worker_last].into_iter().flatten() {
        if v > base {
            base = v;
        }
    }
    let word = TidWord::try_new(base, false, false, false).expect("valid base");
    let carried = TidWord::from_raw(word.raw().wrapping_add(1u64 << SEQ_SHIFT));
    carried.version()
}

/// M5 diagnostic mutant: Oracle A without `EpochOut` barrier edges.
pub fn verify_history_without_epoch_out(
    history: &ExecutionHistory,
    max_oracle_perm_txs: usize,
) -> OracleReport {
    verify_history_internal(history, max_oracle_perm_txs, true)
}

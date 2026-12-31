//! Group-commit CRC32 redo WAL, epoch-consistent MVCC checkpoints, and crash-safe restart replay.
//!
//! Wire format (little-endian, versioned, self-delimiting):
//! - WAL frame header (24 bytes): `magic ("SILOWAL2") | version (u16=1) | kind (u16) | epoch (u32)
//!   | record_count (u32) | payload_len (u32)`, followed by `payload` and trailing IEEE `crc32` (u32).
//! - `kind = 3` (`WalHeader`, 44 bytes total at offset 0): carries `base_epoch` (0 or checkpoint epoch)
//!   and a per-WAL OS-seeded random 64-bit `crc_salt` mixed into every subsequent frame's CRC32.
//! - `kind = 1` (`EpochBatch`): packed committed write records for `epoch`.
//! - `kind = 2` (`DurableEpochMarker`, fixed 44 bytes total): binds `(batch_count, total_batch_bytes,
//!   combined_batch_crc32)` across all preceding batch frames for `epoch`.
//! - Checkpoint file (`"SILOCKP2"`, version 1): sorted epoch-consistent MVCC entries with trailing CRC32.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::limits::{
    HARD_MAX_CHECKPOINT_BYTES, HARD_MAX_KEYS, HARD_MAX_KEY_BYTES, HARD_MAX_VALUE_BYTES,
    HARD_MAX_WAL_FILE_BYTES, HARD_MAX_WAL_FRAME_BYTES, HARD_MAX_WAL_RECORDS_PER_BATCH,
    HARD_MAX_WRITE_SET,
};
use crate::tid::{TidVersion, TidWord, SEQ_MAX};

pub const WAL_MAGIC: [u8; 8] = *b"SILOWAL2";
pub const CHECKPOINT_MAGIC: [u8; 8] = *b"SILOCKP2";
pub const WAL_VERSION: u16 = 1;
pub const CHECKPOINT_VERSION: u16 = 1;

pub const FRAME_KIND_EPOCH_BATCH: u16 = 1;
pub const FRAME_KIND_DURABLE_MARKER: u16 = 2;
pub const FRAME_KIND_WAL_HEADER: u16 = 3;

pub const WAL_FRAME_HEADER_BYTES: usize = 24;
pub const WAL_FRAME_CRC_BYTES: usize = 4;
pub const WAL_HEADER_PAYLOAD_BYTES: usize = 16;
pub const WAL_HEADER_FRAME_BYTES: usize =
    WAL_FRAME_HEADER_BYTES + WAL_HEADER_PAYLOAD_BYTES + WAL_FRAME_CRC_BYTES;
pub const WAL_MARKER_PAYLOAD_BYTES: usize = 16;
pub const WAL_MARKER_FRAME_BYTES: usize =
    WAL_FRAME_HEADER_BYTES + WAL_MARKER_PAYLOAD_BYTES + WAL_FRAME_CRC_BYTES;

/// Fixed 12-byte prefix (`magic + version=1 + kind=2`) scanned during linear-time tail classification.
const WAL_MARKER_PREFIX: [u8; 12] = *b"SILOWAL2\x01\x00\x02\x00";
const MAX_QUARANTINE_SEQ: u32 = 1_024;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    crc
}

/// Pure-stdlib IEEE 802.3 CRC32 (reflected polynomial `0xEDB8_8320`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    !crc32_update(!0u32, bytes)
}

/// Salted IEEE CRC32 mixing a per-WAL random 64-bit salt prior to frame bytes.
pub fn crc32_salted(salt: u64, bytes: &[u8]) -> u32 {
    let state = crc32_update(!0u32, &salt.to_le_bytes());
    !crc32_update(state, bytes)
}

fn generate_wal_salt() -> u64 {
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(0x5110_7A1E_2026_0001);
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(0x5110_7A1E_2026_0002);
    let mut s = h1.finish() ^ h2.finish().rotate_left(31);
    // SplitMix64 finalizer with guaranteed non-zero output.
    s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    s = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    s = (s ^ (s >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    s ^= s >> 31;
    if s == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        s
    }
}

/// A single key write or delete inside a [`WalRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalWriteEntry {
    pub key: String,
    pub value: Option<String>,
}

/// A committed write transaction record queued for group-commit durability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalRecord {
    pub commit_tid: TidWord,
    pub worker_id: u32,
    pub writes: Vec<WalWriteEntry>,
}

/// Summary returned by [`WalWriter::flush_epoch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalFlushStats {
    pub epoch: u32,
    pub record_count: usize,
    pub batch_count: usize,
    pub bytes_written: u64,
    pub total_file_bytes: u64,
}

/// A single sorted key-state entry inside an epoch-consistent [`CheckpointSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEntry {
    pub key: String,
    pub tid: TidWord,
    pub value: Option<String>,
}

/// Epoch-consistent MVCC checkpoint snapshot pinned at `checkpoint_epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSnapshot {
    pub checkpoint_epoch: u32,
    pub entries: Vec<CheckpointEntry>,
}

/// Summary returned by [`WalWriter::checkpoint_and_reset`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointStats {
    pub checkpoint_epoch: u32,
    pub entry_count: usize,
    pub checkpoint_bytes: u64,
}

/// Result of deterministic WAL + optional checkpoint recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredState {
    pub checkpoint_epoch: u32,
    pub wal_base_epoch: u32,
    pub wal_crc_salt: Option<u64>,
    pub durable_epoch: u32,
    pub max_observed_epoch: u32,
    pub recovered_records: usize,
    pub last_durable_end_offset: u64,
    pub truncated_tail_bytes: u64,
    pub quarantined_tail_path: Option<PathBuf>,
    pub final_state: BTreeMap<String, String>,
    pub final_head_tids: BTreeMap<String, TidWord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalError {
    Io(String),
    FileTooLarge {
        limit: usize,
    },
    WalFileCapExceeded {
        current_bytes: u64,
        needed_bytes: u64,
        limit: usize,
    },
    FrameOversize {
        field: &'static str,
        value: usize,
        limit: usize,
    },
    ChecksumMismatch {
        offset: u64,
        expected: u32,
        actual: u32,
    },
    CorruptFrame {
        offset: u64,
        detail: String,
    },
    CorruptCheckpoint {
        detail: String,
    },
    TruncatedTail {
        last_durable_end_offset: u64,
        file_len: u64,
    },
    NonMonotonicEpoch {
        requested: u32,
        durable_epoch: u32,
    },
    WriterPoisoned,
    NoWalAttached,
    NoSealedEpochToFlush {
        global_epoch: u32,
        durable_epoch: u32,
    },
    CheckpointNotAtDurableEpoch {
        checkpoint_epoch: u32,
        durable_epoch: u32,
    },
    MissingRequiredCheckpoint {
        base_epoch: u32,
    },
    CheckpointBaseMismatch {
        base_epoch: u32,
        checkpoint_epoch: u32,
    },
    InvalidCheckpointEpoch {
        requested: u32,
        global_epoch: u32,
        min_allowed: u32,
    },
    MaxKeysExceeded {
        limit: usize,
    },
    QuarantineFileExists {
        path: String,
    },
}

impl WalError {
    /// Exit-code classification for `replay-wal`:
    /// - `1` for WAL or checkpoint corruption / structural validation failures,
    /// - `2` for I/O errors or files exceeding hard size caps.
    pub const fn replay_cli_exit_code(&self) -> u8 {
        match self {
            Self::Io(_) | Self::FileTooLarge { .. } => 2,
            _ => 1,
        }
    }
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "WAL I/O error: {msg}"),
            Self::FileTooLarge { limit } => {
                write!(f, "WAL or checkpoint file exceeds hard limit ({limit} bytes)")
            }
            Self::WalFileCapExceeded {
                current_bytes,
                needed_bytes,
                limit,
            } => write!(
                f,
                "WAL write of {needed_bytes} bytes at size {current_bytes} exceeds cap {limit}"
            ),
            Self::FrameOversize {
                field,
                value,
                limit,
            } => write!(f, "WAL frame {field}={value} exceeds hard limit {limit}"),
            Self::ChecksumMismatch {
                offset,
                expected,
                actual,
            } => write!(
                f,
                "CRC32 mismatch at byte offset {offset}: expected 0x{expected:08x}, got 0x{actual:08x}"
            ),
            Self::CorruptFrame { offset, detail } => {
                write!(f, "corrupt WAL frame at byte offset {offset}: {detail}")
            }
            Self::CorruptCheckpoint { detail } => {
                write!(f, "corrupt checkpoint file: {detail}")
            }
            Self::TruncatedTail {
                last_durable_end_offset,
                file_len,
            } => write!(
                f,
                "unacknowledged or truncated WAL tail ({} trailing bytes after offset {last_durable_end_offset})",
                file_len.saturating_sub(*last_durable_end_offset)
            ),
            Self::NonMonotonicEpoch {
                requested,
                durable_epoch,
            } => write!(
                f,
                "non-monotonic WAL epoch {requested} (durable floor {durable_epoch})"
            ),
            Self::WriterPoisoned => {
                write!(f, "WAL writer is poisoned after a prior I/O or sync failure")
            }
            Self::NoWalAttached => write!(f, "no WAL writer is attached to this store"),
            Self::NoSealedEpochToFlush {
                global_epoch,
                durable_epoch,
            } => write!(
                f,
                "no sealed epoch above durable_epoch {durable_epoch} (global_epoch={global_epoch})"
            ),
            Self::CheckpointNotAtDurableEpoch {
                checkpoint_epoch,
                durable_epoch,
            } => write!(
                f,
                "checkpoint_epoch {checkpoint_epoch} does not equal durable_epoch {durable_epoch}; refusing to truncate WAL"
            ),
            Self::MissingRequiredCheckpoint { base_epoch } => write!(
                f,
                "WAL header depends on checkpoint at base_epoch {base_epoch}, but no checkpoint was provided"
            ),
            Self::CheckpointBaseMismatch {
                base_epoch,
                checkpoint_epoch,
            } => write!(
                f,
                "checkpoint epoch {checkpoint_epoch} does not satisfy WAL base_epoch {base_epoch}"
            ),
            Self::InvalidCheckpointEpoch {
                requested,
                global_epoch,
                min_allowed,
            } => write!(
                f,
                "invalid checkpoint epoch {requested} (must be in {min_allowed}..{global_epoch})"
            ),
            Self::MaxKeysExceeded { limit } => {
                write!(f, "recovered key count exceeds HARD_MAX_KEYS ({limit})")
            }
            Self::QuarantineFileExists { path } => {
                write!(f, "forensic quarantine file already exists: {path}")
            }
        }
    }
}

impl std::error::Error for WalError {}

fn fsync_parent_dir(path: &Path) -> Result<(), WalError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = File::open(parent).map_err(|e| WalError::Io(e.to_string()))?;
    dir.sync_all().map_err(|e| WalError::Io(e.to_string()))
}

fn validate_tid_word(
    tid: TidWord,
    expected_epoch: Option<u32>,
    max_epoch: Option<u32>,
) -> Result<(), String> {
    if tid.is_locked() {
        return Err("TID LOCK_BIT must be 0".to_string());
    }
    if !tid.is_latest() {
        return Err("TID LATEST_BIT must be 1".to_string());
    }
    if tid.seq() > SEQ_MAX {
        return Err(format!("TID seq {} exceeds SEQ_MAX", tid.seq()));
    }
    if tid.version() <= TidVersion::ZERO {
        return Err("TID version must be > (0, 0)".to_string());
    }
    if let Some(exp) = expected_epoch {
        if tid.epoch() != exp {
            return Err(format!(
                "TID epoch {} does not match frame epoch {exp}",
                tid.epoch()
            ));
        }
    }
    if let Some(max_ep) = max_epoch {
        if tid.epoch() > max_ep {
            return Err(format!(
                "checkpoint entry TID epoch {} exceeds checkpoint_epoch {max_ep}",
                tid.epoch()
            ));
        }
    }
    Ok(())
}

fn validate_wal_record(rec: &WalRecord, expected_epoch: u32) -> Result<(), String> {
    validate_tid_word(rec.commit_tid, Some(expected_epoch), None)?;
    if rec.writes.is_empty() || rec.writes.len() > HARD_MAX_WRITE_SET {
        return Err(format!(
            "write_count {} not in 1..={HARD_MAX_WRITE_SET}",
            rec.writes.len()
        ));
    }
    for w in &rec.writes {
        if w.key.is_empty() || w.key.len() > HARD_MAX_KEY_BYTES {
            return Err(format!(
                "key length {} not in 1..={HARD_MAX_KEY_BYTES}",
                w.key.len()
            ));
        }
        if let Some(ref v) = w.value {
            if v.len() > HARD_MAX_VALUE_BYTES {
                return Err(format!(
                    "value length {} exceeds HARD_MAX_VALUE_BYTES ({HARD_MAX_VALUE_BYTES})",
                    v.len()
                ));
            }
        }
    }
    Ok(())
}

fn encoded_record_len(rec: &WalRecord) -> usize {
    // commit_tid(8) + worker_id(4) + write_count(4) + writes
    let mut len = 16usize;
    for w in &rec.writes {
        // key_len(4) + key + present_flag(1) + val_len(4) + val
        len += 9 + w.key.len() + w.value.as_ref().map_or(0, String::len);
    }
    len
}

fn encode_record(rec: &WalRecord, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&rec.commit_tid.raw().to_le_bytes());
    buf.extend_from_slice(&rec.worker_id.to_le_bytes());
    buf.extend_from_slice(&(rec.writes.len() as u32).to_le_bytes());
    for w in &rec.writes {
        buf.extend_from_slice(&(w.key.len() as u32).to_le_bytes());
        buf.extend_from_slice(w.key.as_bytes());
        match &w.value {
            Some(v) => {
                buf.push(1u8);
                buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                buf.extend_from_slice(v.as_bytes());
            }
            None => {
                buf.push(0u8);
                buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }
    }
}

fn encode_wal_header_frame(base_epoch: u32, crc_salt: u64) -> [u8; WAL_HEADER_FRAME_BYTES] {
    let mut frame = [0u8; WAL_HEADER_FRAME_BYTES];
    frame[0..8].copy_from_slice(&WAL_MAGIC);
    frame[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
    frame[10..12].copy_from_slice(&FRAME_KIND_WAL_HEADER.to_le_bytes());
    frame[12..16].copy_from_slice(&base_epoch.to_le_bytes());
    frame[16..20].copy_from_slice(&0u32.to_le_bytes());
    frame[20..24].copy_from_slice(&(WAL_HEADER_PAYLOAD_BYTES as u32).to_le_bytes());
    frame[24..28].copy_from_slice(&base_epoch.to_le_bytes());
    frame[28..32].copy_from_slice(&0u32.to_le_bytes());
    frame[32..40].copy_from_slice(&crc_salt.to_le_bytes());
    let crc = crc32_ieee(&frame[0..40]);
    frame[40..44].copy_from_slice(&crc.to_le_bytes());
    frame
}

fn decode_wal_header_frame(bytes: &[u8]) -> Result<(u32, u64), WalError> {
    if bytes.len() < WAL_HEADER_FRAME_BYTES {
        return Err(WalError::CorruptFrame {
            offset: 0,
            detail: format!(
                "truncated WAL header ({} < {WAL_HEADER_FRAME_BYTES} bytes)",
                bytes.len()
            ),
        });
    }
    if bytes[0..8] != WAL_MAGIC {
        return Err(WalError::CorruptFrame {
            offset: 0,
            detail: "invalid WAL header magic".to_string(),
        });
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    let kind = u16::from_le_bytes([bytes[10], bytes[11]]);
    let hdr_epoch = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let rec_count = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let payload_len = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if version != WAL_VERSION
        || kind != FRAME_KIND_WAL_HEADER
        || rec_count != 0
        || payload_len as usize != WAL_HEADER_PAYLOAD_BYTES
    {
        return Err(WalError::CorruptFrame {
            offset: 0,
            detail: format!(
                "invalid WAL header fields (version={version}, kind={kind}, rec_count={rec_count}, payload_len={payload_len})"
            ),
        });
    }
    let stored_crc = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    let actual_crc = crc32_ieee(&bytes[0..40]);
    if stored_crc != actual_crc {
        return Err(WalError::ChecksumMismatch {
            offset: 0,
            expected: stored_crc,
            actual: actual_crc,
        });
    }
    let base_epoch = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let reserved = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
    let crc_salt = u64::from_le_bytes([
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]);
    if base_epoch != hdr_epoch || reserved != 0 || crc_salt == 0 {
        return Err(WalError::CorruptFrame {
            offset: 0,
            detail: "invalid WAL header payload fields".to_string(),
        });
    }
    Ok((base_epoch, crc_salt))
}

fn encode_epoch_batch_frame(
    epoch: u32,
    records: &[WalRecord],
    crc_salt: u64,
) -> Result<(Vec<u8>, u32), WalError> {
    if records.is_empty() || records.len() > HARD_MAX_WAL_RECORDS_PER_BATCH {
        return Err(WalError::FrameOversize {
            field: "record_count",
            value: records.len(),
            limit: HARD_MAX_WAL_RECORDS_PER_BATCH,
        });
    }
    let payload_len: usize = records.iter().map(encoded_record_len).sum();
    if payload_len > HARD_MAX_WAL_FRAME_BYTES {
        return Err(WalError::FrameOversize {
            field: "payload_len",
            value: payload_len,
            limit: HARD_MAX_WAL_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(WAL_FRAME_HEADER_BYTES + payload_len + WAL_FRAME_CRC_BYTES);
    frame.extend_from_slice(&WAL_MAGIC);
    frame.extend_from_slice(&WAL_VERSION.to_le_bytes());
    frame.extend_from_slice(&FRAME_KIND_EPOCH_BATCH.to_le_bytes());
    frame.extend_from_slice(&epoch.to_le_bytes());
    frame.extend_from_slice(&(records.len() as u32).to_le_bytes());
    frame.extend_from_slice(&(payload_len as u32).to_le_bytes());
    for rec in records {
        encode_record(rec, &mut frame);
    }
    let crc = crc32_salted(crc_salt, &frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    Ok((frame, crc))
}

fn encode_durable_marker_frame(
    epoch: u32,
    batch_count: u32,
    total_batch_bytes: u64,
    combined_batch_crc32: u32,
    crc_salt: u64,
) -> [u8; WAL_MARKER_FRAME_BYTES] {
    let mut frame = [0u8; WAL_MARKER_FRAME_BYTES];
    frame[0..8].copy_from_slice(&WAL_MAGIC);
    frame[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
    frame[10..12].copy_from_slice(&FRAME_KIND_DURABLE_MARKER.to_le_bytes());
    frame[12..16].copy_from_slice(&epoch.to_le_bytes());
    frame[16..20].copy_from_slice(&0u32.to_le_bytes());
    frame[20..24].copy_from_slice(&(WAL_MARKER_PAYLOAD_BYTES as u32).to_le_bytes());
    frame[24..28].copy_from_slice(&batch_count.to_le_bytes());
    frame[28..36].copy_from_slice(&total_batch_bytes.to_le_bytes());
    frame[36..40].copy_from_slice(&combined_batch_crc32.to_le_bytes());
    let crc = crc32_salted(crc_salt, &frame[0..40]);
    frame[40..44].copy_from_slice(&crc.to_le_bytes());
    frame
}

fn read_u32_le(buf: &[u8], pos: &mut usize, offset: u64) -> Result<u32, WalError> {
    if *pos + 4 > buf.len() {
        return Err(WalError::CorruptFrame {
            offset,
            detail: "unexpected end of frame payload reading u32".to_string(),
        });
    }
    let val = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(val)
}

fn read_u64_le(buf: &[u8], pos: &mut usize, offset: u64) -> Result<u64, WalError> {
    if *pos + 8 > buf.len() {
        return Err(WalError::CorruptFrame {
            offset,
            detail: "unexpected end of frame payload reading u64".to_string(),
        });
    }
    let val = u64::from_le_bytes([
        buf[*pos],
        buf[*pos + 1],
        buf[*pos + 2],
        buf[*pos + 3],
        buf[*pos + 4],
        buf[*pos + 5],
        buf[*pos + 6],
        buf[*pos + 7],
    ]);
    *pos += 8;
    Ok(val)
}

fn decode_batch_payload(
    payload: &[u8],
    expected_record_count: u32,
    frame_epoch: u32,
    frame_offset: u64,
) -> Result<Vec<WalRecord>, WalError> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(expected_record_count as usize);

    for _ in 0..expected_record_count {
        let raw_tid = read_u64_le(payload, &mut pos, frame_offset)?;
        let commit_tid = TidWord::from_raw(raw_tid);
        validate_tid_word(commit_tid, Some(frame_epoch), None).map_err(|detail| {
            WalError::CorruptFrame {
                offset: frame_offset,
                detail,
            }
        })?;
        let worker_id = read_u32_le(payload, &mut pos, frame_offset)?;
        let write_count = read_u32_le(payload, &mut pos, frame_offset)? as usize;
        if write_count == 0 || write_count > HARD_MAX_WRITE_SET {
            return Err(WalError::CorruptFrame {
                offset: frame_offset,
                detail: format!("write_count {write_count} not in 1..={HARD_MAX_WRITE_SET}"),
            });
        }
        let mut writes = Vec::with_capacity(write_count);
        for _ in 0..write_count {
            let key_len = read_u32_le(payload, &mut pos, frame_offset)? as usize;
            if key_len == 0 || key_len > HARD_MAX_KEY_BYTES {
                return Err(WalError::CorruptFrame {
                    offset: frame_offset,
                    detail: format!("key_len {key_len} not in 1..={HARD_MAX_KEY_BYTES}"),
                });
            }
            if pos + key_len > payload.len() {
                return Err(WalError::CorruptFrame {
                    offset: frame_offset,
                    detail: "truncated key bytes in WAL record".to_string(),
                });
            }
            let key = std::str::from_utf8(&payload[pos..pos + key_len])
                .map_err(|_| WalError::CorruptFrame {
                    offset: frame_offset,
                    detail: "non-UTF-8 key in WAL record".to_string(),
                })?
                .to_owned();
            pos += key_len;

            if pos >= payload.len() {
                return Err(WalError::CorruptFrame {
                    offset: frame_offset,
                    detail: "truncated present_flag in WAL record".to_string(),
                });
            }
            let present_flag = payload[pos];
            pos += 1;
            let val_len = read_u32_le(payload, &mut pos, frame_offset)? as usize;
            let value = match present_flag {
                0 => {
                    if val_len != 0 {
                        return Err(WalError::CorruptFrame {
                            offset: frame_offset,
                            detail: format!("absent write has non-zero val_len {val_len}"),
                        });
                    }
                    None
                }
                1 => {
                    if val_len > HARD_MAX_VALUE_BYTES {
                        return Err(WalError::CorruptFrame {
                            offset: frame_offset,
                            detail: format!(
                                "val_len {val_len} exceeds HARD_MAX_VALUE_BYTES ({HARD_MAX_VALUE_BYTES})"
                            ),
                        });
                    }
                    if pos + val_len > payload.len() {
                        return Err(WalError::CorruptFrame {
                            offset: frame_offset,
                            detail: "truncated value bytes in WAL record".to_string(),
                        });
                    }
                    let v = std::str::from_utf8(&payload[pos..pos + val_len])
                        .map_err(|_| WalError::CorruptFrame {
                            offset: frame_offset,
                            detail: "non-UTF-8 value in WAL record".to_string(),
                        })?
                        .to_owned();
                    pos += val_len;
                    Some(v)
                }
                other => {
                    return Err(WalError::CorruptFrame {
                        offset: frame_offset,
                        detail: format!("invalid present_flag {other} (expected 0 or 1)"),
                    });
                }
            };
            writes.push(WalWriteEntry { key, value });
        }
        out.push(WalRecord {
            commit_tid,
            worker_id,
            writes,
        });
    }

    if pos != payload.len() {
        return Err(WalError::CorruptFrame {
            offset: frame_offset,
            detail: format!(
                "{} trailing unread bytes inside batch payload",
                payload.len() - pos
            ),
        });
    }

    Ok(out)
}

/// Encodes and validates a [`CheckpointSnapshot`] into canonical binary `SILOCKP2` format.
pub fn encode_checkpoint(snapshot: &CheckpointSnapshot) -> Result<Vec<u8>, WalError> {
    if snapshot.entries.len() > HARD_MAX_KEYS {
        return Err(WalError::FrameOversize {
            field: "entry_count",
            value: snapshot.entries.len(),
            limit: HARD_MAX_KEYS,
        });
    }
    let mut payload = Vec::new();
    let mut prev_key: Option<&str> = None;
    for entry in &snapshot.entries {
        if entry.key.is_empty() || entry.key.len() > HARD_MAX_KEY_BYTES {
            return Err(WalError::CorruptCheckpoint {
                detail: format!(
                    "checkpoint key length {} not in 1..={HARD_MAX_KEY_BYTES}",
                    entry.key.len()
                ),
            });
        }
        if let Some(prev) = prev_key {
            if entry.key.as_str() <= prev {
                return Err(WalError::CorruptCheckpoint {
                    detail: "checkpoint entries must be strictly sorted with unique keys"
                        .to_string(),
                });
            }
        }
        prev_key = Some(entry.key.as_str());
        validate_tid_word(entry.tid, None, Some(snapshot.checkpoint_epoch))
            .map_err(|detail| WalError::CorruptCheckpoint { detail })?;
        if entry.tid.is_absent() != entry.value.is_none() {
            return Err(WalError::CorruptCheckpoint {
                detail: format!("ABSENT_BIT/value mismatch for key {:?}", entry.key),
            });
        }
        payload.extend_from_slice(&(entry.key.len() as u32).to_le_bytes());
        payload.extend_from_slice(entry.key.as_bytes());
        payload.extend_from_slice(&entry.tid.raw().to_le_bytes());
        match &entry.value {
            Some(v) => {
                if v.len() > HARD_MAX_VALUE_BYTES {
                    return Err(WalError::CorruptCheckpoint {
                        detail: format!(
                            "checkpoint value length {} exceeds HARD_MAX_VALUE_BYTES",
                            v.len()
                        ),
                    });
                }
                payload.push(1u8);
                payload.extend_from_slice(&(v.len() as u32).to_le_bytes());
                payload.extend_from_slice(v.as_bytes());
            }
            None => {
                payload.push(0u8);
                payload.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        if payload.len() > HARD_MAX_CHECKPOINT_BYTES {
            return Err(WalError::FrameOversize {
                field: "checkpoint_payload_len",
                value: payload.len(),
                limit: HARD_MAX_CHECKPOINT_BYTES,
            });
        }
    }

    let mut out = Vec::with_capacity(24 + payload.len() + 4);
    out.extend_from_slice(&CHECKPOINT_MAGIC);
    out.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&snapshot.checkpoint_epoch.to_le_bytes());
    out.extend_from_slice(&(snapshot.entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    let crc = crc32_ieee(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Decodes and strictly validates a binary `SILOCKP2` checkpoint file.
pub fn decode_checkpoint(raw: &[u8]) -> Result<CheckpointSnapshot, WalError> {
    if raw.len() < 28 {
        return Err(WalError::CorruptCheckpoint {
            detail: format!("checkpoint truncated ({} < 28 bytes)", raw.len()),
        });
    }
    if raw[0..8] != CHECKPOINT_MAGIC {
        return Err(WalError::CorruptCheckpoint {
            detail: "invalid checkpoint magic".to_string(),
        });
    }
    let version = u16::from_le_bytes([raw[8], raw[9]]);
    let reserved = u16::from_le_bytes([raw[10], raw[11]]);
    if version != CHECKPOINT_VERSION || reserved != 0 {
        return Err(WalError::CorruptCheckpoint {
            detail: format!("unsupported checkpoint version={version} reserved={reserved}"),
        });
    }
    let checkpoint_epoch = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let entry_count = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
    let payload_len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;

    if entry_count > HARD_MAX_KEYS {
        return Err(WalError::FrameOversize {
            field: "entry_count",
            value: entry_count,
            limit: HARD_MAX_KEYS,
        });
    }
    if payload_len > HARD_MAX_CHECKPOINT_BYTES {
        return Err(WalError::FrameOversize {
            field: "checkpoint_payload_len",
            value: payload_len,
            limit: HARD_MAX_CHECKPOINT_BYTES,
        });
    }
    let expected_total = 24usize
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| WalError::CorruptCheckpoint {
            detail: "checkpoint length arithmetic overflow".to_string(),
        })?;
    if raw.len() != expected_total {
        return Err(WalError::CorruptCheckpoint {
            detail: format!(
                "checkpoint length {} does not match header-declared {expected_total}",
                raw.len()
            ),
        });
    }
    let stored_crc = u32::from_le_bytes([
        raw[expected_total - 4],
        raw[expected_total - 3],
        raw[expected_total - 2],
        raw[expected_total - 1],
    ]);
    let actual_crc = crc32_ieee(&raw[0..expected_total - 4]);
    if stored_crc != actual_crc {
        return Err(WalError::ChecksumMismatch {
            offset: 0,
            expected: stored_crc,
            actual: actual_crc,
        });
    }

    let payload = &raw[24..24 + payload_len];
    let mut pos = 0usize;
    let mut entries = Vec::with_capacity(entry_count);
    let mut prev_key: Option<String> = None;

    for _ in 0..entry_count {
        let key_len =
            read_u32_le(payload, &mut pos, 24).map_err(|_| WalError::CorruptCheckpoint {
                detail: "truncated checkpoint key_len".to_string(),
            })? as usize;
        if key_len == 0 || key_len > HARD_MAX_KEY_BYTES || pos + key_len > payload.len() {
            return Err(WalError::CorruptCheckpoint {
                detail: format!("invalid checkpoint key_len {key_len}"),
            });
        }
        let key = std::str::from_utf8(&payload[pos..pos + key_len])
            .map_err(|_| WalError::CorruptCheckpoint {
                detail: "non-UTF-8 checkpoint key".to_string(),
            })?
            .to_owned();
        pos += key_len;

        if let Some(ref prev) = prev_key {
            if key <= *prev {
                return Err(WalError::CorruptCheckpoint {
                    detail: "checkpoint keys are not strictly ascending".to_string(),
                });
            }
        }
        prev_key = Some(key.clone());

        let tid_raw =
            read_u64_le(payload, &mut pos, 24).map_err(|_| WalError::CorruptCheckpoint {
                detail: "truncated checkpoint tid".to_string(),
            })?;
        let tid = TidWord::from_raw(tid_raw);
        validate_tid_word(tid, None, Some(checkpoint_epoch))
            .map_err(|detail| WalError::CorruptCheckpoint { detail })?;

        if pos >= payload.len() {
            return Err(WalError::CorruptCheckpoint {
                detail: "truncated checkpoint present_flag".to_string(),
            });
        }
        let present_flag = payload[pos];
        pos += 1;
        let val_len =
            read_u32_le(payload, &mut pos, 24).map_err(|_| WalError::CorruptCheckpoint {
                detail: "truncated checkpoint val_len".to_string(),
            })? as usize;
        let value = match present_flag {
            0 => {
                if !tid.is_absent() || val_len != 0 {
                    return Err(WalError::CorruptCheckpoint {
                        detail: "absent checkpoint entry must have ABSENT_BIT=1 and val_len=0"
                            .to_string(),
                    });
                }
                None
            }
            1 => {
                if tid.is_absent()
                    || val_len > HARD_MAX_VALUE_BYTES
                    || pos + val_len > payload.len()
                {
                    return Err(WalError::CorruptCheckpoint {
                        detail: "invalid present checkpoint entry".to_string(),
                    });
                }
                let v = std::str::from_utf8(&payload[pos..pos + val_len])
                    .map_err(|_| WalError::CorruptCheckpoint {
                        detail: "non-UTF-8 checkpoint value".to_string(),
                    })?
                    .to_owned();
                pos += val_len;
                Some(v)
            }
            other => {
                return Err(WalError::CorruptCheckpoint {
                    detail: format!("invalid checkpoint present_flag {other}"),
                });
            }
        };
        entries.push(CheckpointEntry { key, tid, value });
    }

    if pos != payload.len() {
        return Err(WalError::CorruptCheckpoint {
            detail: format!(
                "{} trailing unread bytes in checkpoint",
                payload.len() - pos
            ),
        });
    }

    Ok(CheckpointSnapshot {
        checkpoint_epoch,
        entries,
    })
}

/// Atomically writes a checkpoint file (`<path>.tmp` -> `sync_data` -> `rename` -> `fsync_parent_dir`).
pub fn write_checkpoint_atomic(
    path: impl AsRef<Path>,
    snapshot: &CheckpointSnapshot,
) -> Result<CheckpointStats, WalError> {
    let path = path.as_ref();
    let encoded = encode_checkpoint(snapshot)?;
    let tmp_path = {
        let mut s = path.as_os_str().to_os_string();
        s.push(".tmp");
        PathBuf::from(s)
    };
    {
        let mut f = File::create(&tmp_path).map_err(|e| WalError::Io(e.to_string()))?;
        f.write_all(&encoded)
            .map_err(|e| WalError::Io(e.to_string()))?;
        f.sync_data().map_err(|e| WalError::Io(e.to_string()))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| WalError::Io(e.to_string()))?;
    fsync_parent_dir(path)?;
    Ok(CheckpointStats {
        checkpoint_epoch: snapshot.checkpoint_epoch,
        entry_count: snapshot.entries.len(),
        checkpoint_bytes: encoded.len() as u64,
    })
}

/// Fail-closed, `Send`-safe group-commit WAL writer.
pub struct WalWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    base_epoch: u32,
    durable_epoch: u32,
    crc_salt: u64,
    file_bytes: u64,
    pending_by_epoch: BTreeMap<u32, Vec<WalRecord>>,
    poisoned: bool,
    inject_io_error_once: bool,
}

impl WalWriter {
    /// Opens or creates a WAL file at `path`.
    ///
    /// On a newly created / empty file, writes a 44-byte `WalHeader(base_epoch=0, salt)`,
    /// syncs the file, and fsyncs the parent directory. On an existing non-empty file,
    /// validates strict integrity before positioning at EOF; to recover from a crash tail
    /// use [`WalReader::recover_and_prepare_append`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        let meta_len = file
            .metadata()
            .map_err(|e| WalError::Io(e.to_string()))?
            .len();

        if meta_len == 0 {
            let crc_salt = generate_wal_salt();
            let hdr = encode_wal_header_frame(0, crc_salt);
            let mut writer = BufWriter::new(file);
            writer
                .write_all(&hdr)
                .map_err(|e| WalError::Io(e.to_string()))?;
            writer.flush().map_err(|e| WalError::Io(e.to_string()))?;
            writer
                .get_ref()
                .sync_all()
                .map_err(|e| WalError::Io(e.to_string()))?;
            fsync_parent_dir(&path)?;
            return Ok(Self {
                path,
                writer,
                base_epoch: 0,
                durable_epoch: 0,
                crc_salt,
                file_bytes: WAL_HEADER_FRAME_BYTES as u64,
                pending_by_epoch: BTreeMap::new(),
                poisoned: false,
                inject_io_error_once: false,
            });
        }

        drop(file);
        let recovered = WalReader::recover(&path, None, true)?;
        let crc_salt = recovered
            .wal_crc_salt
            .ok_or_else(|| WalError::CorruptFrame {
                offset: 0,
                detail: "missing WAL header salt".to_string(),
            })?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| WalError::Io(e.to_string()))?;
        file.seek(SeekFrom::Start(recovered.last_durable_end_offset))
            .map_err(|e| WalError::Io(e.to_string()))?;
        Ok(Self {
            path,
            writer: BufWriter::new(file),
            base_epoch: recovered.wal_base_epoch,
            durable_epoch: recovered.durable_epoch,
            crc_salt,
            file_bytes: recovered.last_durable_end_offset,
            pending_by_epoch: BTreeMap::new(),
            poisoned: false,
            inject_io_error_once: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn base_epoch(&self) -> u32 {
        self.base_epoch
    }

    pub fn durable_epoch(&self) -> u32 {
        self.durable_epoch
    }

    pub fn crc_salt(&self) -> u64 {
        self.crc_salt
    }

    pub fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Arms a one-shot simulated I/O error on the next `flush_epoch` to test fail-closed poisoning.
    pub fn arm_simulated_io_error_once(&mut self) {
        self.inject_io_error_once = true;
    }

    /// Buffers a committed transaction record for its `commit_tid.epoch()`.
    pub fn append_commit(&mut self, record: WalRecord) -> Result<(), WalError> {
        if self.poisoned {
            return Err(WalError::WriterPoisoned);
        }
        let epoch = record.commit_tid.epoch();
        if epoch <= self.durable_epoch {
            return Err(WalError::NonMonotonicEpoch {
                requested: epoch,
                durable_epoch: self.durable_epoch,
            });
        }
        validate_wal_record(&record, epoch).map_err(|detail| WalError::CorruptFrame {
            offset: self.file_bytes,
            detail,
        })?;
        self.pending_by_epoch.entry(epoch).or_default().push(record);
        Ok(())
    }

    /// Flushes all buffered records for `epoch` with strict two-barrier durability:
    /// 1. Write all `EpochBatch` frames -> flush -> `sync_data()`,
    /// 2. Write `DurableEpochMarker` -> flush -> `sync_data()`,
    /// 3. Advance `self.durable_epoch = epoch` ONLY after step 2 succeeds.
    pub fn flush_epoch(&mut self, epoch: u32) -> Result<WalFlushStats, WalError> {
        if self.poisoned {
            return Err(WalError::WriterPoisoned);
        }
        if epoch <= self.durable_epoch {
            return Err(WalError::NonMonotonicEpoch {
                requested: epoch,
                durable_epoch: self.durable_epoch,
            });
        }
        if let Some(&earliest) = self.pending_by_epoch.keys().next() {
            if earliest < epoch {
                return Err(WalError::NonMonotonicEpoch {
                    requested: epoch,
                    durable_epoch: earliest,
                });
            }
        }

        let records = self.pending_by_epoch.remove(&epoch).unwrap_or_default();
        let total_records = records.len();

        // Partition records into bounded EpochBatch frames (<= 4,096 records and <= 4 MiB payload each).
        let mut batch_frames: Vec<Vec<u8>> = Vec::new();
        let mut batch_crcs_le: Vec<u8> = Vec::new();
        let mut total_batch_bytes = 0u64;

        let mut chunk: Vec<WalRecord> = Vec::new();
        let mut chunk_payload_bytes = 0usize;
        for rec in &records {
            let rec_len = encoded_record_len(rec);
            if rec_len > HARD_MAX_WAL_FRAME_BYTES {
                self.pending_by_epoch.insert(epoch, records);
                return Err(WalError::FrameOversize {
                    field: "payload_len",
                    value: rec_len,
                    limit: HARD_MAX_WAL_FRAME_BYTES,
                });
            }
            if !chunk.is_empty()
                && (chunk.len() >= HARD_MAX_WAL_RECORDS_PER_BATCH
                    || chunk_payload_bytes + rec_len > HARD_MAX_WAL_FRAME_BYTES)
            {
                let (frame, crc) = encode_epoch_batch_frame(epoch, &chunk, self.crc_salt)?;
                total_batch_bytes += frame.len() as u64;
                batch_crcs_le.extend_from_slice(&crc.to_le_bytes());
                batch_frames.push(frame);
                chunk.clear();
                chunk_payload_bytes = 0;
            }
            chunk_payload_bytes += rec_len;
            chunk.push(rec.clone());
        }
        if !chunk.is_empty() {
            let (frame, crc) = encode_epoch_batch_frame(epoch, &chunk, self.crc_salt)?;
            total_batch_bytes += frame.len() as u64;
            batch_crcs_le.extend_from_slice(&crc.to_le_bytes());
            batch_frames.push(frame);
        }

        let batch_count = batch_frames.len();
        let combined_batch_crc32 = if batch_count == 0 {
            0
        } else {
            crc32_salted(self.crc_salt, &batch_crcs_le)
        };
        let marker = encode_durable_marker_frame(
            epoch,
            batch_count as u32,
            total_batch_bytes,
            combined_batch_crc32,
            self.crc_salt,
        );

        let needed_bytes = total_batch_bytes.saturating_add(WAL_MARKER_FRAME_BYTES as u64);
        if self.file_bytes.saturating_add(needed_bytes) > HARD_MAX_WAL_FILE_BYTES as u64 {
            if !records.is_empty() {
                self.pending_by_epoch.insert(epoch, records);
            }
            return Err(WalError::WalFileCapExceeded {
                current_bytes: self.file_bytes,
                needed_bytes,
                limit: HARD_MAX_WAL_FILE_BYTES,
            });
        }

        if self.inject_io_error_once {
            self.inject_io_error_once = false;
            self.poisoned = true;
            return Err(WalError::Io("simulated WAL flush I/O failure".to_string()));
        }

        // Barrier 1: persist all EpochBatch frames before writing the marker.
        if !batch_frames.is_empty() {
            for frame in &batch_frames {
                if let Err(e) = self.writer.write_all(frame) {
                    self.poisoned = true;
                    return Err(WalError::Io(e.to_string()));
                }
            }
            if let Err(e) = self.writer.flush() {
                self.poisoned = true;
                return Err(WalError::Io(e.to_string()));
            }
            if let Err(e) = self.writer.get_ref().sync_data() {
                self.poisoned = true;
                return Err(WalError::Io(e.to_string()));
            }
        }

        // Barrier 2: persist the DurableEpochMarker frame.
        if let Err(e) = self.writer.write_all(&marker) {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.flush() {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.get_ref().sync_data() {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }

        self.file_bytes += needed_bytes;
        self.durable_epoch = epoch;

        Ok(WalFlushStats {
            epoch,
            record_count: total_records,
            batch_count,
            bytes_written: needed_bytes,
            total_file_bytes: self.file_bytes,
        })
    }

    /// Atomically writes `snapshot` to `ckpt_path` and resets the live WAL file ONLY when
    /// `snapshot.checkpoint_epoch == self.durable_epoch`.
    ///
    /// After truncating the live WAL to byte 0 via `set_len(0)`, immediately seeks the file
    /// cursor back to byte `0` and writes a fresh `WalHeader(base_epoch = checkpoint_epoch, salt)`
    /// so subsequent epochs never land after zero-filled hole bytes and recovery always requires
    /// the corresponding checkpoint.
    pub fn checkpoint_and_reset(
        &mut self,
        ckpt_path: impl AsRef<Path>,
        snapshot: &CheckpointSnapshot,
    ) -> Result<CheckpointStats, WalError> {
        if self.poisoned {
            return Err(WalError::WriterPoisoned);
        }
        if snapshot.checkpoint_epoch != self.durable_epoch {
            return Err(WalError::CheckpointNotAtDurableEpoch {
                checkpoint_epoch: snapshot.checkpoint_epoch,
                durable_epoch: self.durable_epoch,
            });
        }

        let stats = write_checkpoint_atomic(ckpt_path, snapshot)?;

        // Flush buffer, truncate live WAL to 0, seek cursor back to byte 0, and write new WalHeader.
        if let Err(e) = self.writer.flush() {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.get_ref().set_len(0) {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.seek(SeekFrom::Start(0)) {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }

        let new_salt = generate_wal_salt();
        let hdr = encode_wal_header_frame(snapshot.checkpoint_epoch, new_salt);
        if let Err(e) = self.writer.write_all(&hdr) {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.flush() {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = self.writer.get_ref().sync_all() {
            self.poisoned = true;
            return Err(WalError::Io(e.to_string()));
        }
        if let Err(e) = fsync_parent_dir(&self.path) {
            self.poisoned = true;
            return Err(e);
        }

        self.base_epoch = snapshot.checkpoint_epoch;
        self.crc_salt = new_salt;
        self.file_bytes = WAL_HEADER_FRAME_BYTES as u64;
        self.pending_by_epoch
            .retain(|&ep, _| ep > snapshot.checkpoint_epoch);

        Ok(stats)
    }
}

/// Deterministic crash-safe WAL reader and restart preparation helper.
pub struct WalReader;

fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WalError> {
    let f = File::open(path).map_err(|e| WalError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    f.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| WalError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(WalError::FileTooLarge { limit: max_bytes });
    }
    Ok(buf)
}

/// Strictly linear `O(file_size)` forward scan searching ONLY for a valid 44-byte salted
/// `DurableEpochMarker` frame after `start_offset`.
fn has_valid_marker_after(raw: &[u8], start_offset: usize, crc_salt: u64) -> bool {
    if raw.len() < WAL_MARKER_FRAME_BYTES || start_offset + WAL_MARKER_FRAME_BYTES > raw.len() {
        return false;
    }
    let last_pos = raw.len() - WAL_MARKER_FRAME_BYTES;
    let mut pos = start_offset;
    while pos <= last_pos {
        if raw[pos..pos + 12] == WAL_MARKER_PREFIX {
            let rec_count =
                u32::from_le_bytes([raw[pos + 16], raw[pos + 17], raw[pos + 18], raw[pos + 19]]);
            let payload_len =
                u32::from_le_bytes([raw[pos + 20], raw[pos + 21], raw[pos + 22], raw[pos + 23]]);
            if rec_count == 0 && payload_len as usize == WAL_MARKER_PAYLOAD_BYTES {
                let stored_crc = u32::from_le_bytes([
                    raw[pos + 40],
                    raw[pos + 41],
                    raw[pos + 42],
                    raw[pos + 43],
                ]);
                let actual_crc = crc32_salted(crc_salt, &raw[pos..pos + 40]);
                if stored_crc == actual_crc {
                    return true;
                }
            }
        }
        pos += 1;
    }
    false
}

fn write_unique_quarantine_file(
    wal_path: &Path,
    durable_epoch: u32,
    truncation_offset: u64,
    tail_bytes: &[u8],
) -> Result<PathBuf, WalError> {
    let base = wal_path.as_os_str();
    for seq in 0..MAX_QUARANTINE_SEQ {
        let mut candidate = base.to_os_string();
        candidate.push(format!(
            ".truncated.{durable_epoch}.off{truncation_offset}.seq{seq}.bin"
        ));
        let candidate_path = PathBuf::from(candidate);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate_path)
        {
            Ok(mut f) => {
                f.write_all(tail_bytes)
                    .map_err(|e| WalError::Io(e.to_string()))?;
                f.sync_data().map_err(|e| WalError::Io(e.to_string()))?;
                fsync_parent_dir(&candidate_path)?;
                return Ok(candidate_path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(WalError::Io(e.to_string())),
        }
    }
    Err(WalError::QuarantineFileExists {
        path: format!(
            "{}.truncated.{durable_epoch}.off{truncation_offset}.seq*.bin",
            wal_path.display()
        ),
    })
}

impl WalReader {
    /// Recovers committed durable state from `wal_path` and optional `checkpoint_path`.
    ///
    /// When `strict_tail == false` (default crash-recovery mode), an incomplete/corrupt/orphaned
    /// tail after the last valid `DurableEpochMarker` is classified as `truncated_tail_bytes`
    /// only if no later valid 44-byte salted `DurableEpochMarker` exists in the file.
    pub fn recover(
        wal_path: impl AsRef<Path>,
        checkpoint_path: Option<&Path>,
        strict_tail: bool,
    ) -> Result<RecoveredState, WalError> {
        let wal_path = wal_path.as_ref();
        let mut merged: BTreeMap<String, (TidWord, Option<String>)> = BTreeMap::new();
        let mut ckpt_epoch = 0u32;

        if let Some(cp) = checkpoint_path {
            let ckpt_bytes = read_bounded_bytes(cp, HARD_MAX_CHECKPOINT_BYTES + 28)?;
            let ckpt = decode_checkpoint(&ckpt_bytes)?;
            ckpt_epoch = ckpt.checkpoint_epoch;
            for entry in ckpt.entries {
                merged.insert(entry.key, (entry.tid, entry.value));
            }
        }

        let raw = read_bounded_bytes(wal_path, HARD_MAX_WAL_FILE_BYTES)?;
        if raw.is_empty() {
            let durable_epoch = ckpt_epoch;
            return Ok(build_recovered_state(
                ckpt_epoch,
                0,
                None,
                durable_epoch,
                durable_epoch,
                0,
                0,
                0,
                merged,
            ));
        }

        let (base_epoch, crc_salt) = decode_wal_header_frame(&raw)?;
        if base_epoch > 0 {
            if checkpoint_path.is_none() {
                return Err(WalError::MissingRequiredCheckpoint { base_epoch });
            }
            if ckpt_epoch < base_epoch {
                return Err(WalError::CheckpointBaseMismatch {
                    base_epoch,
                    checkpoint_epoch: ckpt_epoch,
                });
            }
        }

        let mut offset = WAL_HEADER_FRAME_BYTES;
        let mut last_durable_end_offset = WAL_HEADER_FRAME_BYTES as u64;
        let mut wal_durable_epoch = base_epoch;
        let mut wal_max_observed_epoch = base_epoch;
        let mut prev_frame_epoch = base_epoch;
        let mut recovered_records = 0usize;

        let mut staged_epoch: Option<u32> = None;
        let mut staged_records: Vec<WalRecord> = Vec::new();
        let mut staged_batch_count = 0u32;
        let mut staged_batch_bytes = 0u64;
        let mut staged_batch_crcs: Vec<u8> = Vec::new();

        let mut stopped_early_err: Option<WalError> = None;

        while offset < raw.len() {
            let frame_off = offset as u64;
            if raw.len() - offset < WAL_FRAME_HEADER_BYTES {
                stopped_early_err = Some(WalError::CorruptFrame {
                    offset: frame_off,
                    detail: "truncated WAL frame header".to_string(),
                });
                break;
            }
            if raw[offset..offset + 8] != WAL_MAGIC {
                stopped_early_err = Some(WalError::CorruptFrame {
                    offset: frame_off,
                    detail: "invalid WAL frame magic".to_string(),
                });
                break;
            }
            let version = u16::from_le_bytes([raw[offset + 8], raw[offset + 9]]);
            let kind = u16::from_le_bytes([raw[offset + 10], raw[offset + 11]]);
            if version != WAL_VERSION
                || (kind != FRAME_KIND_EPOCH_BATCH && kind != FRAME_KIND_DURABLE_MARKER)
            {
                stopped_early_err = Some(WalError::CorruptFrame {
                    offset: frame_off,
                    detail: format!("invalid WAL frame version={version} kind={kind}"),
                });
                break;
            }

            let epoch = u32::from_le_bytes([
                raw[offset + 12],
                raw[offset + 13],
                raw[offset + 14],
                raw[offset + 15],
            ]);
            let record_count = u32::from_le_bytes([
                raw[offset + 16],
                raw[offset + 17],
                raw[offset + 18],
                raw[offset + 19],
            ]);
            let payload_len = u32::from_le_bytes([
                raw[offset + 20],
                raw[offset + 21],
                raw[offset + 22],
                raw[offset + 23],
            ]) as usize;

            // Fail closed BEFORE allocating or slicing on oversize header fields.
            if kind == FRAME_KIND_EPOCH_BATCH {
                if payload_len > HARD_MAX_WAL_FRAME_BYTES {
                    return Err(WalError::FrameOversize {
                        field: "payload_len",
                        value: payload_len,
                        limit: HARD_MAX_WAL_FRAME_BYTES,
                    });
                }
                if record_count == 0 || (record_count as usize) > HARD_MAX_WAL_RECORDS_PER_BATCH {
                    return Err(WalError::FrameOversize {
                        field: "record_count",
                        value: record_count as usize,
                        limit: HARD_MAX_WAL_RECORDS_PER_BATCH,
                    });
                }
            } else if record_count != 0 || payload_len != WAL_MARKER_PAYLOAD_BYTES {
                return Err(WalError::CorruptFrame {
                    offset: frame_off,
                    detail: format!(
                        "invalid DurableEpochMarker dimensions (record_count={record_count}, payload_len={payload_len})"
                    ),
                });
            }

            let Some(frame_end) = offset
                .checked_add(WAL_FRAME_HEADER_BYTES)
                .and_then(|v| v.checked_add(payload_len))
                .and_then(|v| v.checked_add(WAL_FRAME_CRC_BYTES))
            else {
                return Err(WalError::FrameOversize {
                    field: "payload_len",
                    value: payload_len,
                    limit: HARD_MAX_WAL_FRAME_BYTES,
                });
            };

            if frame_end > raw.len() {
                stopped_early_err = Some(WalError::CorruptFrame {
                    offset: frame_off,
                    detail: "truncated WAL frame payload/CRC".to_string(),
                });
                break;
            }

            let stored_crc = u32::from_le_bytes([
                raw[frame_end - 4],
                raw[frame_end - 3],
                raw[frame_end - 2],
                raw[frame_end - 1],
            ]);
            let actual_crc = crc32_salted(crc_salt, &raw[offset..frame_end - 4]);
            if stored_crc != actual_crc {
                stopped_early_err = Some(WalError::ChecksumMismatch {
                    offset: frame_off,
                    expected: stored_crc,
                    actual: actual_crc,
                });
                break;
            }

            if epoch < prev_frame_epoch || epoch <= wal_durable_epoch {
                return Err(WalError::NonMonotonicEpoch {
                    requested: epoch,
                    durable_epoch: wal_durable_epoch.max(prev_frame_epoch),
                });
            }
            prev_frame_epoch = epoch;
            wal_max_observed_epoch = wal_max_observed_epoch.max(epoch);

            let payload = &raw[offset + WAL_FRAME_HEADER_BYTES..frame_end - WAL_FRAME_CRC_BYTES];
            if kind == FRAME_KIND_EPOCH_BATCH {
                if let Some(se) = staged_epoch {
                    if se != epoch {
                        return Err(WalError::CorruptFrame {
                            offset: frame_off,
                            detail: format!(
                                "orphaned EpochBatch({se}) followed by EpochBatch({epoch}) without marker"
                            ),
                        });
                    }
                } else {
                    staged_epoch = Some(epoch);
                }
                let recs = decode_batch_payload(payload, record_count, epoch, frame_off)?;
                staged_records.extend(recs);
                staged_batch_count =
                    staged_batch_count
                        .checked_add(1)
                        .ok_or_else(|| WalError::CorruptFrame {
                            offset: frame_off,
                            detail: "batch_count overflow".to_string(),
                        })?;
                staged_batch_bytes += (frame_end - offset) as u64;
                staged_batch_crcs.extend_from_slice(&stored_crc.to_le_bytes());
            } else {
                let marker_batch_count =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let marker_total_bytes = u64::from_le_bytes([
                    payload[4],
                    payload[5],
                    payload[6],
                    payload[7],
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                ]);
                let marker_combined_crc =
                    u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
                let expected_combined = if staged_batch_count == 0 {
                    0
                } else {
                    crc32_salted(crc_salt, &staged_batch_crcs)
                };
                let epoch_matches = match staged_epoch {
                    None => marker_batch_count == 0,
                    Some(se) => se == epoch,
                };
                if !epoch_matches
                    || marker_batch_count != staged_batch_count
                    || marker_total_bytes != staged_batch_bytes
                    || marker_combined_crc != expected_combined
                {
                    return Err(WalError::CorruptFrame {
                        offset: frame_off,
                        detail: "DurableEpochMarker does not match preceding EpochBatch frames"
                            .to_string(),
                    });
                }

                // Apply epoch records idempotently by strictly highest TidWord::version().
                if epoch > ckpt_epoch {
                    for rec in staged_records.drain(..) {
                        for w in rec.writes {
                            let write_tid = TidWord::try_new(
                                rec.commit_tid.version(),
                                w.value.is_none(),
                                true,
                                false,
                            )
                            .map_err(|_| WalError::CorruptFrame {
                                offset: frame_off,
                                detail: "invalid write TID".to_string(),
                            })?;
                            match merged.get_mut(&w.key) {
                                Some((existing_tid, existing_val)) => {
                                    if write_tid.version() > existing_tid.version() {
                                        *existing_tid = write_tid;
                                        *existing_val = w.value;
                                    }
                                }
                                None => {
                                    if merged.len() >= HARD_MAX_KEYS {
                                        return Err(WalError::MaxKeysExceeded {
                                            limit: HARD_MAX_KEYS,
                                        });
                                    }
                                    merged.insert(w.key, (write_tid, w.value));
                                }
                            }
                        }
                        recovered_records += 1;
                    }
                } else {
                    staged_records.clear();
                }
                staged_epoch = None;
                staged_batch_count = 0;
                staged_batch_bytes = 0;
                staged_batch_crcs.clear();
                wal_durable_epoch = epoch;
                last_durable_end_offset = frame_end as u64;
            }

            offset = frame_end;
        }

        // Tail vs mid-log corruption classification.
        if let Some(err) = stopped_early_err {
            if strict_tail || has_valid_marker_after(&raw, offset.saturating_add(1), crc_salt) {
                return Err(err);
            }
        } else if last_durable_end_offset < raw.len() as u64 && strict_tail {
            return Err(WalError::TruncatedTail {
                last_durable_end_offset,
                file_len: raw.len() as u64,
            });
        }

        if checkpoint_path.is_some() && ckpt_epoch > base_epoch && wal_durable_epoch < ckpt_epoch {
            return Err(WalError::CheckpointBaseMismatch {
                base_epoch,
                checkpoint_epoch: ckpt_epoch,
            });
        }

        let truncated_tail_bytes = (raw.len() as u64).saturating_sub(last_durable_end_offset);
        let durable_epoch = ckpt_epoch.max(wal_durable_epoch);
        let max_observed_epoch = durable_epoch.max(wal_max_observed_epoch);

        Ok(build_recovered_state(
            ckpt_epoch,
            base_epoch,
            Some(crc_salt),
            durable_epoch,
            max_observed_epoch,
            recovered_records,
            last_durable_end_offset,
            truncated_tail_bytes,
            merged,
        ))
    }

    /// Crash-safe restart protocol:
    /// 1. Recovers durable state (`strict_tail = false`),
    /// 2. If `truncated_tail_bytes > 0`, copies excised bytes into a unique forensic quarantine
    ///    file (`create_new`), fsyncs it and the parent dir, then truncates the WAL to
    ///    `last_durable_end_offset`, `sync_all()`s it, and fsyncs the parent dir,
    /// 3. Reopens [`WalWriter`] positioned at `last_durable_end_offset` with monotonic floor
    ///    `self.durable_epoch = recovered.durable_epoch`.
    pub fn recover_and_prepare_append(
        wal_path: impl AsRef<Path>,
        checkpoint_path: Option<&Path>,
    ) -> Result<(RecoveredState, WalWriter), WalError> {
        let wal_path = wal_path.as_ref();
        let mut recovered = Self::recover(wal_path, checkpoint_path, false)?;

        if recovered.truncated_tail_bytes > 0 {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(wal_path)
                .map_err(|e| WalError::Io(e.to_string()))?;
            f.seek(SeekFrom::Start(recovered.last_durable_end_offset))
                .map_err(|e| WalError::Io(e.to_string()))?;
            let mut excised = Vec::with_capacity(recovered.truncated_tail_bytes as usize);
            f.read_to_end(&mut excised)
                .map_err(|e| WalError::Io(e.to_string()))?;

            let q_path = write_unique_quarantine_file(
                wal_path,
                recovered.durable_epoch,
                recovered.last_durable_end_offset,
                &excised,
            )?;
            recovered.quarantined_tail_path = Some(q_path);

            f.set_len(recovered.last_durable_end_offset)
                .map_err(|e| WalError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
            fsync_parent_dir(wal_path)?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(wal_path)
            .map_err(|e| WalError::Io(e.to_string()))?;

        let (base_epoch, crc_salt, file_bytes) = if let Some(existing_salt) = recovered.wal_crc_salt
        {
            file.seek(SeekFrom::Start(recovered.last_durable_end_offset))
                .map_err(|e| WalError::Io(e.to_string()))?;
            (
                recovered.wal_base_epoch,
                existing_salt,
                recovered.last_durable_end_offset,
            )
        } else {
            // Empty 0-byte WAL: initialize with a fresh WalHeader anchored at recovered.durable_epoch.
            let new_salt = generate_wal_salt();
            let hdr = encode_wal_header_frame(recovered.durable_epoch, new_salt);
            file.seek(SeekFrom::Start(0))
                .map_err(|e| WalError::Io(e.to_string()))?;
            file.write_all(&hdr)
                .map_err(|e| WalError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| WalError::Io(e.to_string()))?;
            fsync_parent_dir(wal_path)?;
            recovered.wal_base_epoch = recovered.durable_epoch;
            recovered.wal_crc_salt = Some(new_salt);
            recovered.last_durable_end_offset = WAL_HEADER_FRAME_BYTES as u64;
            (
                recovered.durable_epoch,
                new_salt,
                WAL_HEADER_FRAME_BYTES as u64,
            )
        };

        let writer = WalWriter {
            path: wal_path.to_path_buf(),
            writer: BufWriter::new(file),
            base_epoch,
            durable_epoch: recovered.durable_epoch,
            crc_salt,
            file_bytes,
            pending_by_epoch: BTreeMap::new(),
            poisoned: false,
            inject_io_error_once: false,
        };

        Ok((recovered, writer))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_recovered_state(
    checkpoint_epoch: u32,
    wal_base_epoch: u32,
    wal_crc_salt: Option<u64>,
    durable_epoch: u32,
    max_observed_epoch: u32,
    recovered_records: usize,
    last_durable_end_offset: u64,
    truncated_tail_bytes: u64,
    merged: BTreeMap<String, (TidWord, Option<String>)>,
) -> RecoveredState {
    let mut final_state = BTreeMap::new();
    let mut final_head_tids = BTreeMap::new();
    for (k, (tid, val_opt)) in merged {
        final_head_tids.insert(k.clone(), tid);
        if let Some(v) = val_opt {
            final_state.insert(k, v);
        }
    }
    RecoveredState {
        checkpoint_epoch,
        wal_base_epoch,
        wal_crc_salt,
        durable_epoch,
        max_observed_epoch,
        recovered_records,
        last_durable_end_offset,
        truncated_tail_bytes,
        quarantined_tail_path: None,
        final_state,
        final_head_tids,
    }
}

fn write_json_str<W: Write>(s: &str, w: &mut W) -> io::Result<()> {
    w.write_all(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if i > start {
            w.write_all(&bytes[start..i])?;
        }
        if let Some(e) = esc {
            w.write_all(e)?;
        } else {
            write!(w, "\\u{:04x}", b)?;
        }
        start = i + 1;
    }
    if start < bytes.len() {
        w.write_all(&bytes[start..])?;
    }
    w.write_all(b"\"")
}

/// Streams canonical sorted-key JSON for `replay-wal` output.
pub fn write_recovered_state_json<W: Write>(
    recovered: &RecoveredState,
    w: &mut W,
) -> io::Result<()> {
    write!(
        w,
        "{{\"checkpoint_epoch\":{},\"durable_epoch\":{},\"final_head_tids\":{{",
        recovered.checkpoint_epoch, recovered.durable_epoch
    )?;
    for (i, (k, tid)) in recovered.final_head_tids.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(k, w)?;
        w.write_all(b":")?;
        write_json_str(&tid.format_hex(), w)?;
    }
    w.write_all(b"},\"final_state\":{")?;
    for (i, (k, v)) in recovered.final_state.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(k, w)?;
        w.write_all(b":")?;
        write_json_str(v, w)?;
    }
    writeln!(
        w,
        "}},\"max_observed_epoch\":{},\"recovered_records\":{},\"truncated_tail_bytes\":{},\"verdict\":\"ok\"}}",
        recovered.max_observed_epoch,
        recovered.recovered_records,
        recovered.truncated_tail_bytes
    )
}

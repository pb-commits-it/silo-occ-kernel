use std::fmt;

use crate::store::StoreError;

pub const LOCK_BIT: u64 = 0x0000_0000_0000_0001;
pub const LATEST_BIT: u64 = 0x0000_0000_0000_0002;
pub const ABSENT_BIT: u64 = 0x0000_0000_0000_0004;
pub const STATUS_MASK: u64 = 0x0000_0000_0000_0007;
pub const SEQ_SHIFT: u32 = 3;
pub const SEQ_MAX: u32 = 0x1FFF_FFFF; // (1 << 29) - 1 = 536_870_911
pub const SEQ_MASK: u64 = (SEQ_MAX as u64) << SEQ_SHIFT;
pub const EPOCH_SHIFT: u32 = 32;
pub const EPOCH_MASK: u64 = 0xFFFF_FFFF_0000_0000;
pub const VERSION_MASK: u64 = !STATUS_MASK;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TidError {
    SeqOutOfRange { seq: u32 },
    InvalidHexFormat { input: String },
}

impl fmt::Display for TidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeqOutOfRange { seq } => write!(f, "seq {seq} exceeds SEQ_MAX ({SEQ_MAX})"),
            Self::InvalidHexFormat { input } => write!(f, "invalid TID hex format: {input:?}"),
        }
    }
}

impl std::error::Error for TidError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TidVersion {
    epoch: u32,
    seq: u32, // private; invariant seq <= SEQ_MAX enforced by all constructors
}

impl TidVersion {
    pub const GENESIS: Self = Self { epoch: 0, seq: 1 };
    pub const ZERO: Self = Self { epoch: 0, seq: 0 };

    pub const fn try_new(epoch: u32, seq: u32) -> Result<Self, TidError> {
        if seq > SEQ_MAX {
            Err(TidError::SeqOutOfRange { seq })
        } else {
            Ok(Self { epoch, seq })
        }
    }

    pub const fn epoch(self) -> u32 {
        self.epoch
    }

    pub const fn seq(self) -> u32 {
        self.seq
    }

    pub const fn epoch_floor(epoch: u32) -> Self {
        Self { epoch, seq: 0 }
    }

    pub const fn packed_u61(self) -> u64 {
        ((self.epoch as u64) << 29) | (self.seq as u64)
    }

    pub fn checked_next_in_epoch(
        read_max: Option<Self>,
        write_max: Option<Self>,
        worker_last: Option<Self>,
        global_epoch: u32,
    ) -> Result<Self, StoreError> {
        if global_epoch == 0 {
            return Err(StoreError::InvalidInitialEpoch { initial_epoch: 0 });
        }
        let mut base = Self::epoch_floor(global_epoch);
        for v in [read_max, write_max, worker_last].into_iter().flatten() {
            if v.epoch > global_epoch {
                return Err(StoreError::EpochRegression {
                    observed: v.epoch,
                    current: global_epoch,
                });
            }
            if v > base {
                base = v;
            }
        }
        match base.seq.checked_add(1) {
            Some(next_seq) if next_seq <= SEQ_MAX => Ok(Self {
                epoch: global_epoch,
                seq: next_seq,
            }),
            _ => Err(StoreError::TidSeqOverflow {
                epoch: global_epoch,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TidWord(u64);

impl TidWord {
    pub const ABSENT_UNSEEN: Self = Self(ABSENT_BIT | LATEST_BIT);
    pub const ABSENT_LOCKED_PLACEHOLDER: Self = Self(ABSENT_BIT | LATEST_BIT | LOCK_BIT);
    pub const GENESIS_PRESENT: Self = Self((1u64 << SEQ_SHIFT) | LATEST_BIT);
    pub const GENESIS_LOCKED: Self = Self((1u64 << SEQ_SHIFT) | LATEST_BIT | LOCK_BIT);
    pub const GENESIS_ARCHIVED: Self = Self(1u64 << SEQ_SHIFT);

    pub fn try_new(
        version: TidVersion,
        absent: bool,
        latest: bool,
        locked: bool,
    ) -> Result<Self, TidError> {
        if version.seq() > SEQ_MAX {
            return Err(TidError::SeqOutOfRange { seq: version.seq() });
        }
        let mut raw =
            ((version.epoch() as u64) << EPOCH_SHIFT) | ((version.seq() as u64) << SEQ_SHIFT);
        if absent {
            raw |= ABSENT_BIT;
        }
        if latest {
            raw |= LATEST_BIT;
        }
        if locked {
            raw |= LOCK_BIT;
        }
        Ok(Self(raw))
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn version(self) -> TidVersion {
        TidVersion {
            epoch: self.epoch(),
            seq: self.seq(),
        }
    }

    pub const fn epoch(self) -> u32 {
        (self.0 >> EPOCH_SHIFT) as u32
    }

    pub const fn seq(self) -> u32 {
        ((self.0 & SEQ_MASK) >> SEQ_SHIFT) as u32
    }

    pub const fn is_locked(self) -> bool {
        (self.0 & LOCK_BIT) != 0
    }

    pub const fn is_latest(self) -> bool {
        (self.0 & LATEST_BIT) != 0
    }

    pub const fn is_absent(self) -> bool {
        (self.0 & ABSENT_BIT) != 0
    }

    pub const fn with_lock(self) -> Self {
        Self(self.0 | LOCK_BIT)
    }

    pub const fn without_lock(self) -> Self {
        Self(self.0 & !LOCK_BIT)
    }

    pub const fn clear_latest(self) -> Self {
        Self(self.0 & !LATEST_BIT)
    }

    pub fn format_hex(self) -> String {
        format!("0x{:016x}", self.0)
    }

    pub fn parse_hex(s: &str) -> Result<Self, TidError> {
        let bytes = s.as_bytes();
        if bytes.len() != 18 || bytes[0] != b'0' || bytes[1] != b'x' {
            return Err(TidError::InvalidHexFormat {
                input: s.to_string(),
            });
        }
        for &b in &bytes[2..] {
            if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
                return Err(TidError::InvalidHexFormat {
                    input: s.to_string(),
                });
            }
        }
        let raw = u64::from_str_radix(&s[2..], 16).map_err(|_| TidError::InvalidHexFormat {
            input: s.to_string(),
        })?;
        Ok(Self(raw))
    }
}

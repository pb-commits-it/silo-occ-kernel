//! Bounded stdlib-only JSON-subset parser (compact `Vec<(String, JsonValue)>`-backed objects)
//! and streaming canonical JSON serializer (`io::Write` / `BufWriter`).

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::rc::Rc;

use crate::limits::{
    LimitError, TraceLimits, HARD_MAX_INPUT_BYTES, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES,
};
use crate::store::{AbortReason, ProtocolMode, RejectReason, SeedRecord, Store, StoreError};
use crate::tid::{TidVersion, TidWord};
use crate::trace::{
    run_trace, CommittedTxSummary, RejectedCommand, SelfCheckReport, TraceCommand, TraceReport,
    TraceSpec,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    Str(String),
    Array(Vec<JsonValue>),
    /// Compact sorted key-value vector avoiding BTreeMap leaf overhead (~0.6 KiB/object).
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let entries = self.as_object()?;
        entries
            .binary_search_by(|(k, _)| k.as_str().cmp(key))
            .ok()
            .map(|idx| &entries[idx].1)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CodecError {
    Io(String),
    InputTooLarge { limit: usize },
    InvalidUtf8,
    MaxDepthExceeded { limit: usize },
    MaxValuesExceeded { limit: usize },
    DuplicateKey { key: String },
    UnescapedControlChar { offset: usize },
    InvalidEscape { offset: usize },
    InvalidSurrogate { offset: usize },
    InvalidNumber { offset: usize },
    UnexpectedToken { offset: usize, detail: String },
    TrailingTokens { offset: usize },
    Schema(String),
    Store(StoreError),
    Limit(LimitError),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::InputTooLarge { limit } => write!(f, "input exceeds max size ({limit} bytes)"),
            Self::InvalidUtf8 => write!(f, "input is not valid UTF-8"),
            Self::MaxDepthExceeded { limit } => write!(f, "JSON nesting exceeds max depth {limit}"),
            Self::MaxValuesExceeded { limit } => {
                write!(f, "JSON parsed value count exceeds max {limit}")
            }
            Self::DuplicateKey { key } => write!(f, "duplicate JSON object key: {key:?}"),
            Self::UnescapedControlChar { offset } => {
                write!(f, "unescaped control character at byte offset {offset}")
            }
            Self::InvalidEscape { offset } => {
                write!(f, "invalid JSON escape at byte offset {offset}")
            }
            Self::InvalidSurrogate { offset } => {
                write!(f, "invalid UTF-16 surrogate escape at byte offset {offset}")
            }
            Self::InvalidNumber { offset } => {
                write!(f, "invalid JSON integer at byte offset {offset}")
            }
            Self::UnexpectedToken { offset, detail } => {
                write!(f, "unexpected JSON token at offset {offset}: {detail}")
            }
            Self::TrailingTokens { offset } => {
                write!(
                    f,
                    "trailing tokens after root JSON value at offset {offset}"
                )
            }
            Self::Schema(msg) => write!(f, "schema error: {msg}"),
            Self::Store(e) => write!(f, "store validation error: {e}"),
            Self::Limit(e) => write!(f, "limit error: {e}"),
        }
    }
}

impl std::error::Error for CodecError {}

pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, CodecError> {
    let file = File::open(path).map_err(|e| CodecError::Io(e.to_string()))?;
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| CodecError::Io(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(CodecError::InputTooLarge { limit: max_bytes });
    }
    Ok(buf)
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    max_depth: usize,
    max_values: usize,
    values_seen: usize,
    max_depth_seen: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a [u8], max_depth: usize, max_values: usize) -> Self {
        Self {
            src,
            pos: 0,
            max_depth,
            max_values,
            values_seen: 0,
            max_depth_seen: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn count_value(&mut self) -> Result<(), CodecError> {
        self.values_seen += 1;
        if self.values_seen > self.max_values {
            return Err(CodecError::MaxValuesExceeded {
                limit: self.max_values,
            });
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.skip_ws();
        self.count_value()?;
        let Some(b) = self.peek() else {
            return Err(CodecError::UnexpectedToken {
                offset: self.pos,
                detail: "unexpected end of input".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(CodecError::UnexpectedToken {
                offset: self.pos,
                detail: format!("unexpected byte 0x{other:02x}"),
            }),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, CodecError> {
        if self.src[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(CodecError::UnexpectedToken {
                offset: self.pos,
                detail: "invalid literal".to_string(),
            })
        }
    }

    fn parse_object(&mut self, new_depth: usize) -> Result<JsonValue, CodecError> {
        if new_depth > self.max_depth {
            return Err(CodecError::MaxDepthExceeded {
                limit: self.max_depth,
            });
        }
        if new_depth > self.max_depth_seen {
            self.max_depth_seen = new_depth;
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CodecError::UnexpectedToken {
                    offset: self.pos,
                    detail: "expected string key in object".to_string(),
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CodecError::UnexpectedToken {
                    offset: self.pos,
                    detail: "expected ':' after object key".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value(new_depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CodecError::UnexpectedToken {
                        offset: self.pos,
                        detail: "expected ',' or '}' in object".to_string(),
                    });
                }
            }
        }

        if entries.len() > 1 {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for w in entries.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(CodecError::DuplicateKey {
                        key: w[0].0.clone(),
                    });
                }
            }
        }
        // Shrink compactly so 32,767 one-member objects allocate 1-slot Vecs (56 B) instead of 4-slot Vecs (224 B).
        entries.shrink_to_fit();
        Ok(JsonValue::Object(entries))
    }

    fn parse_array(&mut self, new_depth: usize) -> Result<JsonValue, CodecError> {
        if new_depth > self.max_depth {
            return Err(CodecError::MaxDepthExceeded {
                limit: self.max_depth,
            });
        }
        if new_depth > self.max_depth_seen {
            self.max_depth_seen = new_depth;
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items: Vec<JsonValue> = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(new_depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CodecError::UnexpectedToken {
                        offset: self.pos,
                        detail: "expected ',' or ']' in array".to_string(),
                    });
                }
            }
        }
        items.shrink_to_fit();
        Ok(JsonValue::Array(items))
    }

    fn parse_hex4(&mut self, esc_offset: usize) -> Result<u16, CodecError> {
        if self.pos + 4 > self.src.len() {
            return Err(CodecError::InvalidEscape { offset: esc_offset });
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let b = self.src[self.pos + i];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(CodecError::InvalidEscape { offset: esc_offset }),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, CodecError> {
        self.pos += 1; // opening '"'
        let start = self.pos;

        // Fast path: scan for '"' with no escapes or control chars -> exact-sized String allocation.
        let mut scan = start;
        let mut has_escape = false;
        while scan < self.src.len() {
            let b = self.src[scan];
            if b == b'"' {
                break;
            }
            if b == b'\\' {
                has_escape = true;
                break;
            }
            if b < 0x20 {
                return Err(CodecError::UnescapedControlChar { offset: scan });
            }
            scan += 1;
        }

        if !has_escape {
            if scan >= self.src.len() {
                return Err(CodecError::UnexpectedToken {
                    offset: start,
                    detail: "unterminated string".to_string(),
                });
            }
            let s = std::str::from_utf8(&self.src[start..scan])
                .map_err(|_| CodecError::InvalidUtf8)?
                .to_owned();
            self.pos = scan + 1;
            return Ok(s);
        }

        // Slow path with escape sequences
        let mut out = String::new();
        let mut seg_start = start;
        self.pos = start;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                if self.pos > seg_start {
                    let seg = std::str::from_utf8(&self.src[seg_start..self.pos])
                        .map_err(|_| CodecError::InvalidUtf8)?;
                    out.push_str(seg);
                }
                self.pos += 1;
                out.shrink_to_fit();
                return Ok(out);
            }
            if b < 0x20 {
                return Err(CodecError::UnescapedControlChar { offset: self.pos });
            }
            if b == b'\\' {
                if self.pos > seg_start {
                    let seg = std::str::from_utf8(&self.src[seg_start..self.pos])
                        .map_err(|_| CodecError::InvalidUtf8)?;
                    out.push_str(seg);
                }
                let esc_offset = self.pos;
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(CodecError::InvalidEscape { offset: esc_offset });
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4(esc_offset)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate
                            if self.pos + 2 > self.src.len()
                                || self.src[self.pos] != b'\\'
                                || self.src[self.pos + 1] != b'u'
                            {
                                return Err(CodecError::InvalidSurrogate { offset: esc_offset });
                            }
                            self.pos += 2;
                            let low = self.parse_hex4(esc_offset)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(CodecError::InvalidSurrogate { offset: esc_offset });
                            }
                            let cp = 0x10000
                                + ((((code as u32) - 0xD800) << 10) | ((low as u32) - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or(CodecError::InvalidSurrogate { offset: esc_offset })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(CodecError::InvalidSurrogate { offset: esc_offset });
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or(CodecError::InvalidEscape { offset: esc_offset })?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(CodecError::InvalidEscape { offset: esc_offset }),
                }
                seg_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        Err(CodecError::UnexpectedToken {
            offset: start,
            detail: "unterminated string".to_string(),
        })
    }

    fn parse_number(&mut self) -> Result<JsonValue, CodecError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(CodecError::InvalidNumber { offset: start });
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(CodecError::InvalidNumber { offset: start }),
        }
        // Reject floats/exponents cleanly in this integer-only schema subset
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(CodecError::InvalidNumber { offset: start });
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| CodecError::InvalidNumber { offset: start })?;
        if negative {
            let v = s
                .parse::<i64>()
                .map_err(|_| CodecError::InvalidNumber { offset: start })?;
            Ok(JsonValue::I64(v))
        } else {
            let _ = digits_start;
            let v = s
                .parse::<u64>()
                .map_err(|_| CodecError::InvalidNumber { offset: start })?;
            Ok(JsonValue::U64(v))
        }
    }
}

fn parse_json_bytes_with_stats(
    bytes: &[u8],
    max_depth: usize,
    max_values: usize,
) -> Result<(JsonValue, usize, usize), CodecError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(CodecError::InvalidUtf8);
    }
    let mut parser = JsonParser::new(bytes, max_depth, max_values);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(CodecError::TrailingTokens { offset: parser.pos });
    }
    Ok((val, parser.max_depth_seen, parser.values_seen))
}

pub fn parse_json_bytes(
    bytes: &[u8],
    max_depth: usize,
    max_values: usize,
) -> Result<JsonValue, CodecError> {
    parse_json_bytes_with_stats(bytes, max_depth, max_values).map(|(v, _, _)| v)
}

fn req_str<'a>(obj: &'a JsonValue, field: &str, ctx: &str) -> Result<&'a str, CodecError> {
    obj.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing or non-string field {field:?}")))
}

fn req_u32(obj: &JsonValue, field: &str, ctx: &str) -> Result<u32, CodecError> {
    let raw = obj
        .get(field)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing or non-u64 field {field:?}")))?;
    u32::try_from(raw)
        .map_err(|_| CodecError::Schema(format!("{ctx}: field {field:?}={raw} overflows u32")))
}

fn opt_u32(obj: &JsonValue, field: &str, default: u32, ctx: &str) -> Result<u32, CodecError> {
    match obj.get(field) {
        None => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                CodecError::Schema(format!("{ctx}: field {field:?} must be unsigned integer"))
            })?;
            u32::try_from(raw).map_err(|_| {
                CodecError::Schema(format!("{ctx}: field {field:?}={raw} overflows u32"))
            })
        }
    }
}

fn check_allowed_keys(obj: &JsonValue, allowed: &[&str], ctx: &str) -> Result<(), CodecError> {
    let entries = obj
        .as_object()
        .ok_or_else(|| CodecError::Schema(format!("{ctx}: expected JSON object")))?;
    for (k, _) in entries {
        if !allowed.contains(&k.as_str()) {
            return Err(CodecError::Schema(format!("{ctx}: unknown field {k:?}")));
        }
    }
    Ok(())
}

fn decode_limits_override(obj: &JsonValue) -> Result<TraceLimits, CodecError> {
    let mut lim = TraceLimits::default();
    let entries = obj
        .as_object()
        .ok_or_else(|| CodecError::Schema("limits_override must be an object".to_string()))?;
    for (k, v) in entries {
        let raw = v.as_u64().ok_or_else(|| {
            CodecError::Schema(format!(
                "limits_override.{k} must be a non-negative integer"
            ))
        })?;
        let val = usize::try_from(raw)
            .map_err(|_| CodecError::Schema(format!("limits_override.{k} overflows usize")))?;
        match k.as_str() {
            "max_keys" => lim.store.max_keys = val,
            "max_key_bytes" => lim.store.max_key_bytes = val,
            "max_value_bytes" => lim.store.max_value_bytes = val,
            "max_active_txs" => lim.store.max_active_txs = val,
            "max_total_txs" => lim.store.max_total_txs = val,
            "max_workers" => lim.store.max_workers = val,
            "max_read_set" => lim.store.max_read_set = val,
            "max_write_set" => lim.store.max_write_set = val,
            "max_scan_results" => lim.store.max_scan_results = val,
            "max_range_scans_per_tx" => lim.store.max_range_scans_per_tx = val,
            "max_epoch_advances" => lim.store.max_epoch_advances = val,
            "max_history_per_key" => lim.store.max_history_per_key = val,
            "max_total_history_entries" => lim.store.max_total_history_entries = val,
            "max_trace_steps" => lim.max_trace_steps = val,
            "max_oracle_perm_txs" => lim.max_oracle_perm_txs = val,
            "max_input_bytes" => lim.max_input_bytes = val,
            "max_json_depth" => lim.max_json_depth = val,
            "max_json_values" => lim.max_json_values = val,
            other => {
                return Err(CodecError::Schema(format!(
                    "unknown limits_override field {other:?}"
                )));
            }
        }
    }
    lim.validated().map_err(CodecError::Limit)
}

fn decode_trace_spec_from_value(
    root: &JsonValue,
    defect_override: Option<ProtocolMode>,
    raw_len: usize,
    depth_seen: usize,
    values_seen: usize,
) -> Result<TraceSpec, CodecError> {
    check_allowed_keys(
        root,
        &[
            "id",
            "description",
            "protocol_mode",
            "limits_override",
            "initial_epoch",
            "initial_records",
            "commands",
            // Optional fixture metadata keys when decoding a case directly from fixtures.json
            "expectation_provenance",
            "kind",
            "discriminator_id",
            "paired_with",
            "expected",
        ],
        "trace",
    )?;

    let limits = match root.get("limits_override") {
        Some(lo) => decode_limits_override(lo)?,
        None => TraceLimits::default(),
    };
    if raw_len > limits.max_input_bytes {
        return Err(CodecError::InputTooLarge {
            limit: limits.max_input_bytes,
        });
    }
    if depth_seen > limits.max_json_depth {
        return Err(CodecError::MaxDepthExceeded {
            limit: limits.max_json_depth,
        });
    }
    if values_seen > limits.max_json_values {
        return Err(CodecError::MaxValuesExceeded {
            limit: limits.max_json_values,
        });
    }

    let id = match root.get("id") {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| CodecError::Schema("id must be string".to_string()))?
                .to_string(),
        ),
        None => None,
    };
    let description = match root.get("description") {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| CodecError::Schema("description must be string".to_string()))?
                .to_string(),
        ),
        None => None,
    };

    let file_mode = match root.get("protocol_mode") {
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| CodecError::Schema("protocol_mode must be string".to_string()))?;
            ProtocolMode::from_fixture_str(s)
                .ok_or_else(|| CodecError::Schema(format!("unknown protocol_mode {s:?}")))?
        }
        None => ProtocolMode::SiloStrict,
    };
    let protocol_mode = defect_override.unwrap_or(file_mode);

    let initial_epoch = req_u32(root, "initial_epoch", "trace")?;
    if initial_epoch == 0 {
        return Err(CodecError::Store(StoreError::InvalidInitialEpoch {
            initial_epoch: 0,
        }));
    }

    let seed_arr = root
        .get("initial_records")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CodecError::Schema("missing or non-array initial_records".to_string()))?;

    let mut initial_records = Vec::with_capacity(seed_arr.len());
    for (idx, item) in seed_arr.iter().enumerate() {
        let ctx = format!("initial_records[{idx}]");
        check_allowed_keys(item, &["key", "value", "tid_hex"], &ctx)?;
        let key = req_str(item, "key", &ctx)?;
        let tid_hex = req_str(item, "tid_hex", &ctx)?;
        let tid = TidWord::parse_hex(tid_hex).map_err(|e| CodecError::Store(StoreError::Tid(e)))?;
        let val_node = item
            .get("value")
            .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing field \"value\"")))?;
        let value = match val_node {
            JsonValue::Null => None,
            JsonValue::Str(s) => Some(Rc::from(s.as_str())),
            _ => {
                return Err(CodecError::Schema(format!(
                    "{ctx}: value must be string or null"
                )));
            }
        };
        initial_records.push(SeedRecord {
            key: Rc::from(key),
            value,
            tid,
        });
    }

    // Validate seeds fail-closed before accepting TraceSpec (Exit 2 on bad seeds)
    let _ = Store::new(initial_epoch, &initial_records, limits.store, protocol_mode)
        .map_err(CodecError::Store)?;

    let cmd_arr = root
        .get("commands")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CodecError::Schema("missing or non-array commands".to_string()))?;
    if cmd_arr.len() > limits.max_trace_steps {
        return Err(CodecError::Limit(LimitError::MaxTraceSteps {
            steps: cmd_arr.len(),
            max: limits.max_trace_steps,
        }));
    }

    let mut commands = Vec::with_capacity(cmd_arr.len());
    for (idx, item) in cmd_arr.iter().enumerate() {
        let ctx = format!("commands[{idx}]");
        let op = req_str(item, "op", &ctx)?;
        let check_tx = |label: &str| -> Result<Rc<str>, CodecError> {
            if label.is_empty() {
                return Err(CodecError::Schema(format!(
                    "{ctx}: tx label must be non-empty"
                )));
            }
            Ok(Rc::from(label))
        };
        let check_key = |k: &str| -> Result<Rc<str>, CodecError> {
            if k.is_empty() || k.len() > limits.store.max_key_bytes {
                return Err(CodecError::Limit(LimitError::InvalidKey {
                    reason: format!(
                        "{ctx}: key length {} not in 1..={}",
                        k.len(),
                        limits.store.max_key_bytes
                    ),
                }));
            }
            Ok(Rc::from(k))
        };

        let cmd = match op {
            "Begin" => {
                check_allowed_keys(item, &["op", "tx", "worker_id"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let worker_id = opt_u32(item, "worker_id", 0, &ctx)?;
                if (worker_id as usize) >= limits.store.max_workers {
                    return Err(CodecError::Limit(LimitError::InvalidWorkerId {
                        worker_id,
                        max_workers: limits.store.max_workers,
                    }));
                }
                TraceCommand::Begin { tx, worker_id }
            }
            "BeginSnapshot" => {
                check_allowed_keys(item, &["op", "tx", "snapshot_epoch"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let snapshot_epoch = req_u32(item, "snapshot_epoch", &ctx)?;
                TraceCommand::BeginSnapshot { tx, snapshot_epoch }
            }
            "BeginSafeSnapshot" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                TraceCommand::BeginSafeSnapshot { tx }
            }
            "Read" => {
                check_allowed_keys(item, &["op", "tx", "key"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let key = check_key(req_str(item, "key", &ctx)?)?;
                TraceCommand::Read { tx, key }
            }
            "Scan" => {
                check_allowed_keys(item, &["op", "tx", "low", "high"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let low = check_key(req_str(item, "low", &ctx)?)?;
                let high = check_key(req_str(item, "high", &ctx)?)?;
                TraceCommand::Scan { tx, low, high }
            }
            "Write" => {
                check_allowed_keys(item, &["op", "tx", "key", "value"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let key = check_key(req_str(item, "key", &ctx)?)?;
                let val = req_str(item, "value", &ctx)?;
                if val.len() > limits.store.max_value_bytes {
                    return Err(CodecError::Limit(LimitError::ValueTooLarge {
                        len: val.len(),
                        max: limits.store.max_value_bytes,
                    }));
                }
                TraceCommand::Write {
                    tx,
                    key,
                    value: Rc::from(val),
                }
            }
            "Delete" => {
                check_allowed_keys(item, &["op", "tx", "key"], &ctx)?;
                let tx = check_tx(req_str(item, "tx", &ctx)?)?;
                let key = check_key(req_str(item, "key", &ctx)?)?;
                TraceCommand::Delete { tx, key }
            }
            "Phase1LockNext" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase1LockNext {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "Phase1LockNextIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase1LockNext {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "Phase1LockAll" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase1LockAll {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "Phase1LockAllIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase1LockAll {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "Phase2Validate" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase2Validate {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "Phase2ValidateIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase2Validate {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "Phase3Publish" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase3Publish {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "Phase3PublishIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Phase3Publish {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "CommitNextPhase" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::CommitNextPhase {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "CommitNextPhaseIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::CommitNextPhase {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "Commit" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Commit {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "CommitIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Commit {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "Abort" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Abort {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: false,
                }
            }
            "AbortIfActive" => {
                check_allowed_keys(item, &["op", "tx"], &ctx)?;
                TraceCommand::Abort {
                    tx: check_tx(req_str(item, "tx", &ctx)?)?,
                    if_active: true,
                }
            }
            "AdvanceEpoch" => {
                check_allowed_keys(item, &["op"], &ctx)?;
                TraceCommand::AdvanceEpoch
            }
            "CollectGarbage" => {
                check_allowed_keys(item, &["op"], &ctx)?;
                TraceCommand::CollectGarbage
            }
            other => {
                return Err(CodecError::Schema(format!("{ctx}: unknown op {other:?}")));
            }
        };
        commands.push(cmd);
    }

    Ok(TraceSpec {
        id,
        description,
        protocol_mode,
        limits,
        initial_epoch,
        initial_records,
        commands,
    })
}

pub fn decode_trace_spec(
    bytes: &[u8],
    defect_override: Option<ProtocolMode>,
) -> Result<TraceSpec, CodecError> {
    if bytes.len() > HARD_MAX_INPUT_BYTES {
        return Err(CodecError::InputTooLarge {
            limit: HARD_MAX_INPUT_BYTES,
        });
    }
    let (val, depth_seen, values_seen) =
        parse_json_bytes_with_stats(bytes, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)?;
    decode_trace_spec_from_value(&val, defect_override, bytes.len(), depth_seen, values_seen)
    // `val` AST is dropped immediately on return, prior to trace execution.
}

fn write_json_str<W: io::Write>(s: &str, w: &mut W) -> io::Result<()> {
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
            0x00..=0x1F => None, // handled via \u00xx below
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

pub fn write_canonical_json<W: io::Write>(val: &JsonValue, w: &mut W) -> io::Result<()> {
    match val {
        JsonValue::Null => w.write_all(b"null"),
        JsonValue::Bool(true) => w.write_all(b"true"),
        JsonValue::Bool(false) => w.write_all(b"false"),
        JsonValue::U64(n) => write!(w, "{n}"),
        JsonValue::I64(n) => write!(w, "{n}"),
        JsonValue::Str(s) => write_json_str(s, w),
        JsonValue::Array(items) => {
            w.write_all(b"[")?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",")?;
                }
                write_canonical_json(item, w)?;
            }
            w.write_all(b"]")
        }
        JsonValue::Object(entries) => {
            w.write_all(b"{")?;
            // Ensure sorted output even if caller manually constructed an unsorted Vec
            let is_sorted = entries.windows(2).all(|p| p[0].0 <= p[1].0);
            if is_sorted {
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        w.write_all(b",")?;
                    }
                    write_json_str(k, w)?;
                    w.write_all(b":")?;
                    write_canonical_json(v, w)?;
                }
            } else {
                let mut idxs: Vec<usize> = (0..entries.len()).collect();
                idxs.sort_by(|&a, &b| entries[a].0.cmp(&entries[b].0));
                for (i, idx) in idxs.into_iter().enumerate() {
                    if i > 0 {
                        w.write_all(b",")?;
                    }
                    write_json_str(&entries[idx].0, w)?;
                    w.write_all(b":")?;
                    write_canonical_json(&entries[idx].1, w)?;
                }
            }
            w.write_all(b"}")
        }
    }
}

fn write_aborted_summary<W: io::Write>(
    tx: &str,
    reason: &AbortReason,
    w: &mut W,
) -> io::Result<()> {
    w.write_all(b"{")?;
    match reason {
        AbortReason::LockedOnRead { key, holder } => {
            w.write_all(b"\"holder\":")?;
            write_json_str(holder, w)?;
            w.write_all(b",\"key\":")?;
            write_json_str(key, w)?;
            w.write_all(b",\"reason\":\"LockedOnRead\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::NotLatest { key } => {
            w.write_all(b"\"key\":")?;
            write_json_str(key, w)?;
            w.write_all(b",\"reason\":\"NotLatest\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::ReadSetVersionChanged {
            key,
            expected,
            actual,
        } => {
            w.write_all(b"\"actual_tid_hex\":")?;
            write_json_str(&actual.format_hex(), w)?;
            w.write_all(b",\"expected_tid_hex\":")?;
            write_json_str(&expected.format_hex(), w)?;
            w.write_all(b",\"key\":")?;
            write_json_str(key, w)?;
            w.write_all(b",\"reason\":\"ReadSetVersionChanged\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::ReadSetLockedByOther { key, holder } => {
            w.write_all(b"\"holder\":")?;
            write_json_str(holder, w)?;
            w.write_all(b",\"key\":")?;
            write_json_str(key, w)?;
            w.write_all(b",\"reason\":\"ReadSetLockedByOther\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::WriteLockConflict { key, holder } => {
            w.write_all(b"\"holder\":")?;
            write_json_str(holder, w)?;
            w.write_all(b",\"key\":")?;
            write_json_str(key, w)?;
            w.write_all(b",\"reason\":\"WriteLockConflict\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::EpochAdvancedDuringCommit {
            validated_epoch,
            current_epoch,
        } => {
            write!(
                w,
                "\"current_epoch\":{current_epoch},\"reason\":\"EpochAdvancedDuringCommit\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
            write!(w, ",\"validated_epoch\":{validated_epoch}")?;
        }
        AbortReason::TidSeqOverflow { epoch } => {
            write!(w, "\"epoch\":{epoch},\"reason\":\"TidSeqOverflow\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::EpochRegression { observed, current } => {
            write!(
                w,
                "\"current\":{current},\"observed\":{observed},\"reason\":\"EpochRegression\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::ReadSetCapExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"ReadSetCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::WriteSetCapExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"WriteSetCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::MaxKeysExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"MaxKeysExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::HistoryCapExceeded { key, limit } => {
            w.write_all(b"\"key\":")?;
            write_json_str(key, w)?;
            write!(
                w,
                ",\"limit\":{limit},\"reason\":\"HistoryCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::TotalHistoryCapExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"TotalHistoryCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::RangeNodeVersionChanged {
            node_id,
            expected,
            actual,
        } => {
            write!(
                w,
                "\"actual\":{actual},\"expected\":{expected},\"node_id\":{},\"reason\":\"RangeNodeVersionChanged\",\"tx\":",
                node_id.0
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::RangeScanCapExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"RangeScanCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::ScanResultCapExceeded { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"ScanResultCapExceeded\",\"tx\":"
            )?;
            write_json_str(tx, w)?;
        }
        AbortReason::WalAppendFailed { detail } => {
            w.write_all(b"\"detail\":")?;
            write_json_str(detail, w)?;
            w.write_all(b",\"reason\":\"WalAppendFailed\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::ClientAbort => {
            w.write_all(b"\"reason\":\"ClientAbort\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
        AbortReason::TraceEnded => {
            w.write_all(b"\"reason\":\"TraceEnded\",\"tx\":")?;
            write_json_str(tx, w)?;
        }
    }
    w.write_all(b"}")
}

fn write_rejected_cmd<W: io::Write>(rc: &RejectedCommand, w: &mut W) -> io::Result<()> {
    w.write_all(b"{")?;
    let tx_str = rc.tx.as_deref();
    match &rc.reason {
        RejectReason::SnapshotEpochNotSealed {
            requested,
            global_epoch,
        } => {
            write!(
                w,
                "\"global_epoch\":{global_epoch},\"reason\":\"SnapshotEpochNotSealed\",\"requested\":{requested},\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::SnapshotBelowSeedEpoch {
            requested,
            max_seed_epoch,
        } => {
            write!(
                w,
                "\"max_seed_epoch\":{max_seed_epoch},\"reason\":\"SnapshotBelowSeedEpoch\",\"requested\":{requested},\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::SnapshotEpochReclaimed {
            requested,
            gc_floor_epoch,
        } => {
            write!(
                w,
                "\"gc_floor_epoch\":{gc_floor_epoch},\"reason\":\"SnapshotEpochReclaimed\",\"requested\":{requested},\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::NoSafeSnapshotEpoch {
            global_epoch,
            min_active_worker_epoch,
        } => {
            write!(
                w,
                "\"global_epoch\":{global_epoch},\"min_active_worker_epoch\":{min_active_worker_epoch},\"reason\":\"NoSafeSnapshotEpoch\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::InvalidRangeBounds { low, high } => {
            w.write_all(b"\"high\":")?;
            write_json_str(high, w)?;
            w.write_all(b",\"low\":")?;
            write_json_str(low, w)?;
            write!(w, ",\"reason\":\"InvalidRangeBounds\",\"step\":{}", rc.step)?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::InvalidKey { len, max } => {
            write!(
                w,
                "\"len\":{len},\"max\":{max},\"reason\":\"InvalidKey\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::ValueTooLarge { len, max } => {
            write!(
                w,
                "\"len\":{len},\"max\":{max},\"reason\":\"ValueTooLarge\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::MaxActiveTxs { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"MaxActiveTxs\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::MaxTotalTxs { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"MaxTotalTxs\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::MaxEpochAdvances { limit } => {
            write!(
                w,
                "\"limit\":{limit},\"reason\":\"MaxEpochAdvances\",\"step\":{}",
                rc.step
            )?;
        }
        RejectReason::EpochOverflow { global_epoch } => {
            write!(
                w,
                "\"global_epoch\":{global_epoch},\"reason\":\"EpochOverflow\",\"step\":{}",
                rc.step
            )?;
        }
        RejectReason::DuplicateTxId => {
            write!(w, "\"reason\":\"DuplicateTxId\",\"step\":{}", rc.step)?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::UnknownTx => {
            write!(w, "\"reason\":\"UnknownTx\",\"step\":{}", rc.step)?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::InvalidPhaseOrder => {
            write!(w, "\"reason\":\"InvalidPhaseOrder\",\"step\":{}", rc.step)?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::WriteInReadOnlySnapshot => {
            write!(
                w,
                "\"reason\":\"WriteInReadOnlySnapshot\",\"step\":{}",
                rc.step
            )?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
        RejectReason::TxAlreadyTerminated => {
            write!(w, "\"reason\":\"TxAlreadyTerminated\",\"step\":{}", rc.step)?;
            if let Some(t) = tx_str {
                w.write_all(b",\"tx\":")?;
                write_json_str(t, w)?;
            }
        }
    }
    w.write_all(b"}")
}

fn write_committed_summary<W: io::Write>(c: &CommittedTxSummary, w: &mut W) -> io::Result<()> {
    w.write_all(b"{")?;
    match c {
        CommittedTxSummary::WriteOcc {
            tx,
            commit_tid,
            delete_only,
        } => {
            if *delete_only {
                w.write_all(b"\"absent\":true,")?;
            }
            w.write_all(b"\"commit_tid_hex\":")?;
            write_json_str(&commit_tid.format_hex(), w)?;
            write!(
                w,
                ",\"epoch\":{},\"seq\":{},\"tx\":",
                commit_tid.epoch(),
                commit_tid.seq()
            )?;
            write_json_str(tx, w)?;
        }
        CommittedTxSummary::ReadOnlyOcc { tx, reads } => {
            w.write_all(b"\"commit_tid_hex\":null,\"reads\":{")?;
            for (i, (k, v)) in reads.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",")?;
                }
                write_json_str(k, w)?;
                w.write_all(b":")?;
                match v {
                    Some(s) => write_json_str(s, w)?,
                    None => w.write_all(b"null")?,
                }
            }
            w.write_all(b"},\"tx\":")?;
            write_json_str(tx, w)?;
        }
        CommittedTxSummary::Snapshot {
            tx,
            snapshot_epoch,
            reads,
        } => {
            w.write_all(b"\"reads\":{")?;
            for (i, (k, v)) in reads.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",")?;
                }
                write_json_str(k, w)?;
                w.write_all(b":")?;
                match v {
                    Some(s) => write_json_str(s, w)?,
                    None => w.write_all(b"null")?,
                }
            }
            write!(w, "}},\"snapshot_epoch\":{snapshot_epoch},\"tx\":")?;
            write_json_str(tx, w)?;
        }
    }
    w.write_all(b"}")
}

fn write_opt_str_array<W: io::Write>(arr: Option<&[String]>, w: &mut W) -> io::Result<()> {
    match arr {
        None => w.write_all(b"null"),
        Some(items) => {
            w.write_all(b"[")?;
            for (i, s) in items.iter().enumerate() {
                if i > 0 {
                    w.write_all(b",")?;
                }
                write_json_str(s, w)?;
            }
            w.write_all(b"]")
        }
    }
}

/// Streams canonical sorted-key `TraceReport` JSON directly into `w` without building
/// an intermediate multi-megabyte `String` or `JsonValue` tree.
pub fn write_canonical_report<W: io::Write>(report: &TraceReport, w: &mut W) -> io::Result<()> {
    // Keys strictly in lexicographical order:
    // 1. aborted
    w.write_all(b"{\"aborted\":[")?;
    for (i, a) in report.aborted.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_aborted_summary(&a.tx, &a.reason, w)?;
    }
    // 2. archived_history_tids
    w.write_all(b"],\"archived_history_tids\":{")?;
    for (i, (k, tids)) in report.archived_history_tids.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(k, w)?;
        w.write_all(b":[")?;
        for (j, t) in tids.iter().enumerate() {
            if j > 0 {
                w.write_all(b",")?;
            }
            write_json_str(&t.format_hex(), w)?;
        }
        w.write_all(b"]")?;
    }
    // 3. cli_exit_code
    write!(
        w,
        "}},\"cli_exit_code\":{},\"committed\":[",
        report.cli_exit_code
    )?;
    // 4. committed
    for (i, c) in report.committed.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_committed_summary(c, w)?;
    }
    // 5. deadlock_detected
    write!(
        w,
        "],\"deadlock_detected\":{},\"dsg_cycle\":",
        report.oracle.deadlock_detected
    )?;
    // 6. dsg_cycle
    write_opt_str_array(report.oracle.dsg_cycle.as_deref(), w)?;
    // 7. dsg_verdict
    w.write_all(b",\"dsg_verdict\":")?;
    write_json_str(report.oracle.dsg_verdict.as_str(), w)?;
    // 8. final_head_tids
    w.write_all(b",\"final_head_tids\":{")?;
    for (i, (k, t)) in report.final_head_tids.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(k, w)?;
        w.write_all(b":")?;
        write_json_str(&t.format_hex(), w)?;
    }
    // 9. final_state
    w.write_all(b"},\"final_state\":{")?;
    for (i, (k, v)) in report.final_state.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(k, w)?;
        w.write_all(b":")?;
        write_json_str(v, w)?;
    }
    // 10. held_locks_after, 11. placeholder_count_after, 12. rejected_commands
    write!(
        w,
        "}},\"held_locks_after\":{},\"placeholder_count_after\":{},\"rejected_commands\":[",
        report.held_locks_after, report.placeholder_count_after
    )?;
    for (i, rc) in report.rejected_commands.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_rejected_cmd(rc, w)?;
    }
    // 13. serial_equiv_verdict, 14. snapshot_epoch_leak, 15. store_slot_count,
    // 16. strict_serial_verdict, 17. telemetry, 18. tid_order_verdict
    w.write_all(b"],\"serial_equiv_verdict\":")?;
    write_json_str(report.oracle.serial_equiv_verdict.as_str(), w)?;
    write!(
        w,
        ",\"snapshot_epoch_leak\":{},\"store_slot_count\":{},\"strict_serial_verdict\":",
        report.oracle.snapshot_epoch_leak, report.store_slot_count
    )?;
    write_json_str(report.oracle.strict_serial_verdict.as_str(), w)?;
    write!(
        w,
        ",\"telemetry\":{{\"aborted_total\":{},\"aborts_by_category\":{{",
        report.telemetry.aborted_total
    )?;
    for (i, (cat, count)) in report.telemetry.aborts_by_category.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write_json_str(cat.as_str(), w)?;
        write!(w, ":{count}")?;
    }
    write!(
        w,
        "}},\"committed_read_only_occ\":{},\"committed_snapshots\":{},\"committed_write_occ\":{},\"top_contended_keys\":[",
        report.telemetry.committed_read_only_occ,
        report.telemetry.committed_snapshots,
        report.telemetry.committed_write_occ
    )?;
    for (i, (k, count)) in report.telemetry.top_contended_keys.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write!(w, "{{\"count\":{count},\"key\":")?;
        write_json_str(k, w)?;
        w.write_all(b"}")?;
    }
    w.write_all(b"]},\"tid_order_verdict\":")?;
    write_json_str(report.oracle.tid_order_verdict.as_str(), w)?;
    // 17. tid_violation
    w.write_all(b",\"tid_violation\":")?;
    match &report.oracle.tid_violation {
        None => w.write_all(b"null")?,
        Some(v) => {
            w.write_all(b"{\"edge\":")?;
            write_json_str(&v.edge, w)?;
            w.write_all(b",\"from_tid_hex\":")?;
            write_json_str(&v.from_tid.format_hex(), w)?;
            w.write_all(b",\"to_tid_hex\":")?;
            write_json_str(&v.to_tid.format_hex(), w)?;
            w.write_all(b"}")?;
        }
    }
    // 18. valid_serial_orders
    w.write_all(b",\"valid_serial_orders\":[")?;
    for (i, ord) in report.oracle.valid_serial_orders.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        w.write_all(b"[")?;
        for (j, lbl) in ord.iter().enumerate() {
            if j > 0 {
                w.write_all(b",")?;
            }
            write_json_str(lbl, w)?;
        }
        w.write_all(b"]")?;
    }
    // 19. wait_for_cycle, 20. wait_for_cycles
    w.write_all(b"],\"wait_for_cycle\":")?;
    write_opt_str_array(report.oracle.wait_for_cycle.as_deref(), w)?;
    write!(
        w,
        ",\"wait_for_cycles\":{}}}",
        report.oracle.wait_for_cycles
    )
}

pub fn report_to_json_value(report: &TraceReport) -> JsonValue {
    let mut buf = Vec::new();
    write_canonical_report(report, &mut buf).expect("writing to Vec cannot fail");
    parse_json_bytes(&buf, HARD_MAX_JSON_DEPTH, usize::MAX)
        .expect("canonical report JSON must always parse")
}

pub fn run_trace_json_to_writer<W: io::Write>(
    bytes: &[u8],
    defect_override: Option<ProtocolMode>,
    out: &mut W,
) -> Result<u8, CodecError> {
    let spec = decode_trace_spec(bytes, defect_override)?;
    let report = run_trace(&spec).map_err(CodecError::Store)?;
    write_canonical_report(&report, out).map_err(|e| CodecError::Io(e.to_string()))?;
    out.write_all(b"\n")
        .map_err(|e| CodecError::Io(e.to_string()))?;
    Ok(report.cli_exit_code)
}

fn check_expected_subset(actual: &JsonValue, expected: &JsonValue) -> Result<(), String> {
    let exp_entries = expected
        .as_object()
        .ok_or_else(|| "expected must be an object".to_string())?;
    for (k, exp_val) in exp_entries {
        let mapped = match k.as_str() {
            "expected_cycle" => "dsg_cycle",
            "expected_wait_for_cycle" => "wait_for_cycle",
            "expected_tid_violation" => "tid_violation",
            other => other,
        };
        let Some(act_val) = actual.get(mapped) else {
            return Err(format!("missing report field {mapped:?}"));
        };
        if act_val != exp_val {
            return Err(format!("field {mapped:?} mismatch"));
        }
    }
    Ok(())
}

pub fn verify_fixtures_json_to_writer<W: io::Write>(
    bytes: &[u8],
    case_filter: Option<&str>,
    out: &mut W,
) -> Result<u8, CodecError> {
    if bytes.len() > HARD_MAX_INPUT_BYTES {
        return Err(CodecError::InputTooLarge {
            limit: HARD_MAX_INPUT_BYTES,
        });
    }
    let root = parse_json_bytes(bytes, HARD_MAX_JSON_DEPTH, HARD_MAX_JSON_VALUES)?;

    // Verify all tid_word_vectors if present
    let mut tid_checked = 0usize;
    let mut tid_passed = 0usize;
    if let Some(vecs) = root.get("tid_word_vectors") {
        let arr = vecs
            .as_array()
            .ok_or_else(|| CodecError::Schema("tid_word_vectors must be an array".to_string()))?;
        for (i, item) in arr.iter().enumerate() {
            let ctx = format!("tid_word_vectors[{i}]");
            let epoch = req_u32(item, "epoch", &ctx)?;
            let seq = req_u32(item, "seq", &ctx)?;
            let absent = item
                .get("absent")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing bool absent")))?;
            let latest = item
                .get("latest")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing bool latest")))?;
            let locked = item
                .get("locked")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing bool locked")))?;
            let expected_hex = req_str(item, "expected_hex", &ctx)?;
            let expected_u64 = item
                .get("expected_u64")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| CodecError::Schema(format!("{ctx}: missing expected_u64")))?;
            tid_checked += 1;
            let ok = TidVersion::try_new(epoch, seq)
                .and_then(|v| TidWord::try_new(v, absent, latest, locked))
                .is_ok_and(|w| w.raw() == expected_u64 && w.format_hex() == expected_hex);
            if ok {
                tid_passed += 1;
            }
        }
    }

    let fixtures = root
        .get("fixtures")
        .and_then(|v| v.as_array())
        .ok_or_else(|| CodecError::Schema("missing or non-array fixtures".to_string()))?;

    let mut case_results: Vec<(String, bool, String)> = Vec::new();
    let mut passed_count = 0usize;
    let mut failed_count = 0usize;

    for fx in fixtures {
        let id = req_str(fx, "id", "fixture")?.to_string();
        if let Some(wanted) = case_filter {
            if id != wanted {
                continue;
            }
        }
        let expected = fx
            .get("expected")
            .ok_or_else(|| CodecError::Schema(format!("fixture {id}: missing expected")))?;
        let spec = decode_trace_spec_from_value(fx, None, bytes.len(), 0, 0)?;
        let report = run_trace(&spec).map_err(CodecError::Store)?;
        let actual_val = report_to_json_value(&report);
        match check_expected_subset(&actual_val, expected) {
            Ok(()) => {
                passed_count += 1;
                case_results.push((id, true, "ok".to_string()));
            }
            Err(msg) => {
                failed_count += 1;
                case_results.push((id, false, msg));
            }
        }
    }

    if let Some(wanted) = case_filter {
        if case_results.is_empty() {
            return Err(CodecError::Schema(format!(
                "requested --case {wanted:?} not found in fixtures"
            )));
        }
    }

    let all_ok = failed_count == 0 && tid_passed == tid_checked;
    let verdict = if all_ok { "pass" } else { "fail" };

    // Canonical sorted keys: cases, failed, passed, tid_vectors_checked, tid_vectors_passed, verdict
    out.write_all(b"{\"cases\":[")
        .map_err(|e| CodecError::Io(e.to_string()))?;
    for (i, (id, ok, detail)) in case_results.iter().enumerate() {
        if i > 0 {
            out.write_all(b",")
                .map_err(|e| CodecError::Io(e.to_string()))?;
        }
        out.write_all(b"{\"detail\":")
            .map_err(|e| CodecError::Io(e.to_string()))?;
        write_json_str(detail, out).map_err(|e| CodecError::Io(e.to_string()))?;
        out.write_all(b",\"id\":")
            .map_err(|e| CodecError::Io(e.to_string()))?;
        write_json_str(id, out).map_err(|e| CodecError::Io(e.to_string()))?;
        write!(out, ",\"passed\":{ok}}}").map_err(|e| CodecError::Io(e.to_string()))?;
    }
    writeln!(
        out,
        "],\"failed\":{failed_count},\"passed\":{passed_count},\"tid_vectors_checked\":{tid_checked},\"tid_vectors_passed\":{tid_passed},\"verdict\":\"{verdict}\"}}"
    )
    .map_err(|e| CodecError::Io(e.to_string()))?;

    Ok(if all_ok { 0 } else { 1 })
}

pub fn write_self_check_report<W: io::Write>(
    report: &SelfCheckReport,
    out: &mut W,
) -> io::Result<()> {
    out.write_all(b"{\"cases\":[")?;
    for (i, c) in report.cases.iter().enumerate() {
        if i > 0 {
            out.write_all(b",")?;
        }
        out.write_all(b"{\"detail\":")?;
        write_json_str(&c.detail, out)?;
        out.write_all(b",\"name\":")?;
        write_json_str(&c.name, out)?;
        write!(out, ",\"passed\":{}}}", c.passed)?;
    }
    let verdict = if report.passed { "pass" } else { "fail" };
    writeln!(
        out,
        "],\"passed\":{},\"verdict\":\"{verdict}\"}}",
        report.passed
    )
}

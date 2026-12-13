use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt::{self, Write as _};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};

use crate::{
    conversation::HistoryError,
    ids::{
        Blake3Hash, CallId, EndpointFingerprint, ModelId, NonEmptyVec, ProviderId, Seq, ToolName,
    },
};

const PROVIDER_REPLAY_DOMAIN: &[u8] = b"rx.provider_replay.v1";
const AUTHORITY_ENDPOINT_BYTES: usize = 32;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const SERDE_JSON_RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

#[derive(Clone, Copy)]
enum TooLargeTarget {
    ToolArgs,
    ProviderReplay,
}

impl TooLargeTarget {
    fn into_error(self, len: usize) -> HistoryError {
        match self {
            Self::ToolArgs => HistoryError::ToolArgsTooLarge { len },
            Self::ProviderReplay => HistoryError::ProviderReplayTooLarge { len },
        }
    }

    fn nesting_error(self, max_depth: usize) -> HistoryError {
        match self {
            Self::ToolArgs => HistoryError::InvalidJson {
                message: String::from("expected a JSON string for RawToolArgs"),
            },
            Self::ProviderReplay => HistoryError::ProviderReplayNestingTooDeep { max_depth },
        }
    }
}

fn parse_hex4(bytes: &[u8], start: usize) -> Option<u16> {
    let slice = bytes.get(start..start.checked_add(4)?)?;
    let mut val = 0u16;
    for &b in slice {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        val = (val << 4) | digit;
    }
    Some(val)
}

/// Zero-heap-allocation RFC 8259 bounded JSON pre-validator.
/// Rejects oversized wire inputs, oversized escaped/unescaped strings, excessive nesting depth,
/// and malformed escapes BEFORE `serde_json::Deserializer` can allocate its internal scratch buffer.
fn precheck_bounded_json(
    bytes: &[u8],
    max_wire_bytes: usize,
    max_str_bytes: usize,
    max_total_decoded_bytes: usize,
    max_depth: usize,
    target: TooLargeTarget,
) -> Result<(), HistoryError> {
    if bytes.len() > max_wire_bytes {
        return Err(target.into_error(bytes.len()));
    }

    let mut idx = 0usize;
    let mut depth = 0usize;
    let mut total_decoded = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                idx += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(target.nesting_error(max_depth));
                }
                total_decoded = total_decoded.saturating_add(1);
                if total_decoded > max_total_decoded_bytes {
                    return Err(target.into_error(total_decoded));
                }
                idx += 1;
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Err(HistoryError::InvalidJson {
                        message: String::from("unexpected closing delimiter"),
                    });
                }
                depth -= 1;
                total_decoded = total_decoded.saturating_add(1);
                if total_decoded > max_total_decoded_bytes {
                    return Err(target.into_error(total_decoded));
                }
                idx += 1;
            }
            b'"' => {
                // Opening quote
                total_decoded = total_decoded.saturating_add(1);
                if total_decoded > max_total_decoded_bytes {
                    return Err(target.into_error(total_decoded));
                }
                idx += 1;
                let mut cur_str_decoded = 0usize;
                let mut closed = false;

                while idx < bytes.len() {
                    let sb = bytes[idx];
                    if sb == b'"' {
                        total_decoded = total_decoded.saturating_add(1);
                        if total_decoded > max_total_decoded_bytes {
                            return Err(target.into_error(total_decoded));
                        }
                        idx += 1;
                        closed = true;
                        break;
                    }
                    if sb == b'\\' {
                        idx += 1;
                        let Some(&esc) = bytes.get(idx) else {
                            return Err(HistoryError::InvalidJson {
                                message: String::from("unterminated JSON string escape"),
                            });
                        };
                        let decoded_step = match esc {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                                idx += 1;
                                1usize
                            }
                            b'u' => {
                                let Some(code) = parse_hex4(bytes, idx + 1) else {
                                    return Err(HistoryError::InvalidJson {
                                        message: String::from("invalid \\uXXXX escape"),
                                    });
                                };
                                idx += 5;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    // High surrogate MUST be followed by `\u` + low surrogate.
                                    if bytes.get(idx) != Some(&b'\\')
                                        || bytes.get(idx + 1) != Some(&b'u')
                                    {
                                        return Err(HistoryError::InvalidJson {
                                            message: String::from("unpaired high UTF-16 surrogate"),
                                        });
                                    }
                                    let Some(low) = parse_hex4(bytes, idx + 2) else {
                                        return Err(HistoryError::InvalidJson {
                                            message: String::from(
                                                "invalid low surrogate \\uXXXX escape",
                                            ),
                                        });
                                    };
                                    if !(0xDC00..=0xDFFF).contains(&low) {
                                        return Err(HistoryError::InvalidJson {
                                            message: String::from(
                                                "invalid UTF-16 low surrogate range",
                                            ),
                                        });
                                    }
                                    idx += 6;
                                    4usize
                                } else if (0xDC00..=0xDFFF).contains(&code) {
                                    return Err(HistoryError::InvalidJson {
                                        message: String::from("unpaired low UTF-16 surrogate"),
                                    });
                                } else if code <= 0x7F {
                                    1usize
                                } else if code <= 0x07FF {
                                    2usize
                                } else {
                                    3usize
                                }
                            }
                            _ => {
                                return Err(HistoryError::InvalidJson {
                                    message: String::from("invalid JSON escape sequence"),
                                });
                            }
                        };
                        cur_str_decoded = cur_str_decoded.saturating_add(decoded_step);
                        if cur_str_decoded > max_str_bytes {
                            return Err(target.into_error(cur_str_decoded));
                        }
                        total_decoded = total_decoded.saturating_add(decoded_step);
                        if total_decoded > max_total_decoded_bytes {
                            return Err(target.into_error(total_decoded));
                        }
                    } else if sb < 0x20 {
                        return Err(HistoryError::InvalidJson {
                            message: String::from("unescaped control character in JSON string"),
                        });
                    } else {
                        idx += 1;
                        cur_str_decoded = cur_str_decoded.saturating_add(1);
                        if cur_str_decoded > max_str_bytes {
                            return Err(target.into_error(cur_str_decoded));
                        }
                        total_decoded = total_decoded.saturating_add(1);
                        if total_decoded > max_total_decoded_bytes {
                            return Err(target.into_error(total_decoded));
                        }
                    }
                }

                if !closed {
                    return Err(HistoryError::InvalidJson {
                        message: String::from("unterminated JSON string"),
                    });
                }
            }
            _ => {
                total_decoded = total_decoded.saturating_add(1);
                if total_decoded > max_total_decoded_bytes {
                    return Err(target.into_error(total_decoded));
                }
                idx += 1;
            }
        }
    }

    Ok(())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn authority_budget_bytes(authority: &ProviderAuthorityKey) -> usize {
    authority
        .provider
        .as_str()
        .len()
        .saturating_add(authority.model.as_str().len())
        .saturating_add(AUTHORITY_ENDPOINT_BYTES)
}

fn json_escaped_str_byte_len(s: &str) -> usize {
    let mut len = 2usize; // surrounding quotes
    for &b in s.as_bytes() {
        let step = match b {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
        len = len.saturating_add(step);
    }
    len
}

fn json_number_byte_len(num: &serde_json::Number) -> usize {
    struct LenCounter(usize);
    impl fmt::Write for LenCounter {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.0 = self.0.saturating_add(s.len());
            Ok(())
        }
    }
    let mut counter = LenCounter(0);
    let _ = write!(&mut counter, "{num}");
    counter.0
}

trait ByteSink {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), HistoryError>;
}

struct CountingSink {
    written: usize,
    limit: usize,
}

impl ByteSink for CountingSink {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), HistoryError> {
        let next = self.written.saturating_add(bytes.len());
        if next > self.limit {
            return Err(HistoryError::ProviderReplayTooLarge { len: next });
        }
        self.written = next;
        Ok(())
    }
}

struct HashingSink<'a>(&'a mut blake3::Hasher);

impl ByteSink for HashingSink<'_> {
    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), HistoryError> {
        self.0.update(bytes);
        Ok(())
    }
}

struct SinkFmtAdapter<'a, S: ByteSink> {
    sink: &'a mut S,
    error: Option<HistoryError>,
}

impl<S: ByteSink> fmt::Write for SinkFmtAdapter<'_, S> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.error.is_some() {
            return Err(fmt::Error);
        }
        if let Err(err) = self.sink.write_bytes(s.as_bytes()) {
            self.error = Some(err);
            return Err(fmt::Error);
        }
        Ok(())
    }
}

fn write_json_escaped_str<S: ByteSink>(s: &str, sink: &mut S) -> Result<(), HistoryError> {
    sink.write_bytes(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let escape: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x09 => Some(b"\\t"),
            0x0A => Some(b"\\n"),
            0x0C => Some(b"\\f"),
            0x0D => Some(b"\\r"),
            _ => None,
        };
        if let Some(esc) = escape {
            if start < idx {
                sink.write_bytes(&bytes[start..idx])?;
            }
            sink.write_bytes(esc)?;
            start = idx + 1;
        } else if b < 0x20 {
            if start < idx {
                sink.write_bytes(&bytes[start..idx])?;
            }
            let hex = [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX_LOWER[(b >> 4) as usize],
                HEX_LOWER[(b & 0x0F) as usize],
            ];
            sink.write_bytes(&hex)?;
            start = idx + 1;
        }
    }
    if start < bytes.len() {
        sink.write_bytes(&bytes[start..])?;
    }
    sink.write_bytes(b"\"")
}

/// Zero-allocation iterative RFC 8259 / `serde_json::CompactFormatter`-identical canonical encoder.
/// Enforces `ProviderReplay::MAX_NESTING_DEPTH` without consuming call stack.
fn encode_canonical_parts<S: ByteSink>(
    parts: &[serde_json::Value],
    sink: &mut S,
) -> Result<(), HistoryError> {
    enum Frame<'a> {
        Value(&'a serde_json::Value),
        Seq {
            iter: core::slice::Iter<'a, serde_json::Value>,
            first: bool,
        },
        Map {
            entries: alloc::vec::IntoIter<(&'a str, &'a serde_json::Value)>,
            first: bool,
        },
    }

    let mut stack = Vec::new();
    let mut depth = 1usize;
    sink.write_bytes(b"[")?;
    stack.push(Frame::Seq {
        iter: parts.iter(),
        first: true,
    });

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Seq { mut iter, first } => {
                if let Some(next) = iter.next() {
                    if !first {
                        sink.write_bytes(b",")?;
                    }
                    stack.push(Frame::Seq { iter, first: false });
                    stack.push(Frame::Value(next));
                } else {
                    sink.write_bytes(b"]")?;
                    depth = depth.saturating_sub(1);
                }
            }
            Frame::Map { mut entries, first } => {
                if let Some((key, val)) = entries.next() {
                    if !first {
                        sink.write_bytes(b",")?;
                    }
                    write_json_escaped_str(key, sink)?;
                    sink.write_bytes(b":")?;
                    stack.push(Frame::Map {
                        entries,
                        first: false,
                    });
                    stack.push(Frame::Value(val));
                } else {
                    sink.write_bytes(b"}")?;
                    depth = depth.saturating_sub(1);
                }
            }
            Frame::Value(val) => match val {
                serde_json::Value::Null => sink.write_bytes(b"null")?,
                serde_json::Value::Bool(true) => sink.write_bytes(b"true")?,
                serde_json::Value::Bool(false) => sink.write_bytes(b"false")?,
                serde_json::Value::Number(num) => {
                    let mut adapter = SinkFmtAdapter { sink, error: None };
                    if write!(&mut adapter, "{num}").is_err() {
                        return Err(adapter
                            .error
                            .unwrap_or(HistoryError::ProviderReplayEncodingFailed));
                    }
                }
                serde_json::Value::String(s) => write_json_escaped_str(s, sink)?,
                serde_json::Value::Array(items) => {
                    if depth >= ProviderReplay::MAX_NESTING_DEPTH {
                        return Err(HistoryError::ProviderReplayNestingTooDeep {
                            max_depth: ProviderReplay::MAX_NESTING_DEPTH,
                        });
                    }
                    depth += 1;
                    sink.write_bytes(b"[")?;
                    stack.push(Frame::Seq {
                        iter: items.iter(),
                        first: true,
                    });
                }
                serde_json::Value::Object(map) => {
                    if depth >= ProviderReplay::MAX_NESTING_DEPTH {
                        return Err(HistoryError::ProviderReplayNestingTooDeep {
                            max_depth: ProviderReplay::MAX_NESTING_DEPTH,
                        });
                    }
                    depth += 1;
                    sink.write_bytes(b"{")?;
                    // Explicitly sort object keys independent of `serde_json::Map` backing
                    // (immune to Cargo feature unification enabling `serde_json/preserve_order`).
                    let mut entries: Vec<(&str, &serde_json::Value)> =
                        map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    entries.sort_unstable_by_key(|(ka, _)| *ka);
                    stack.push(Frame::Map {
                        entries: entries.into_iter(),
                        first: true,
                    });
                }
            },
        }
    }

    Ok(())
}

fn compute_replay_hash_streaming(
    authority: &ProviderAuthorityKey,
    opaque_parts: &[serde_json::Value],
    encoded_parts_len: usize,
) -> Result<Blake3Hash, HistoryError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PROVIDER_REPLAY_DOMAIN);
    update_len_prefixed(&mut hasher, authority.provider.as_str().as_bytes());
    update_len_prefixed(&mut hasher, authority.model.as_str().as_bytes());
    hasher.update(authority.endpoint.0.as_bytes());
    hasher.update(&(encoded_parts_len as u64).to_le_bytes());
    encode_canonical_parts(opaque_parts, &mut HashingSink(&mut hasher))?;
    Ok(Blake3Hash(*hasher.finalize().as_bytes()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub hash: Blake3Hash,
    pub size_bytes: u64,
    pub mime: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRef {
    pub blob: BlobRef,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentPart {
    Text(String),
    Image(ImageRef),
    Json(serde_json::Value),
    Blob(BlobRef),
}

/// Bounded raw JSON tool arguments (enforced to <= 4 MiB on construction and deserialization).
///
/// Both standalone [`RawToolArgs::from_json_slice`] / [`RawToolArgs::from_json_str`] and nested
/// `serde_json::from_str` / `serde_json::from_slice` deserialization (e.g. inside [`WireTurn`] or
/// [`ToolCall`]) run zero-allocation bounded pre-validation BEFORE `serde_json` unescapes strings
/// into its internal scratch buffer. Callers using streaming readers (`from_reader`) should cap
/// the underlying reader (e.g. `Read::take`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RawToolArgs {
    json: Arc<str>,
}

struct BoundedRawToolArgsStrVisitor;

impl Visitor<'_> for BoundedRawToolArgsStrVisitor {
    type Value = RawToolArgs;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a JSON string of at most {} bytes",
            RawToolArgs::MAX_BYTES
        )
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v.len() > RawToolArgs::MAX_BYTES {
            return Err(E::custom(HistoryError::ToolArgsTooLarge { len: v.len() }));
        }
        Ok(RawToolArgs { json: Arc::from(v) })
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v.len() > RawToolArgs::MAX_BYTES {
            return Err(E::custom(HistoryError::ToolArgsTooLarge { len: v.len() }));
        }
        Ok(RawToolArgs { json: Arc::from(v) })
    }
}

struct SerdeJsonRawKey;

impl<'de> Deserialize<'de> for SerdeJsonRawKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor;

        impl Visitor<'_> for KeyVisitor {
            type Value = SerdeJsonRawKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("serde_json raw value marker")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v == SERDE_JSON_RAW_VALUE_TOKEN {
                    Ok(SerdeJsonRawKey)
                } else {
                    Err(de::Error::custom("unexpected map key for RawToolArgs"))
                }
            }
        }

        deserializer.deserialize_identifier(KeyVisitor)
    }
}

struct PrecheckedRawToolArgsSeed;

impl<'de> DeserializeSeed<'de> for PrecheckedRawToolArgsSeed {
    type Value = RawToolArgs;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for PrecheckedRawToolArgsSeed {
    type Value = RawToolArgs;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("raw JSON string for RawToolArgs")
    }

    fn visit_str<E>(self, raw: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        RawToolArgs::from_json_slice(raw.as_bytes()).map_err(de::Error::custom)
    }
}

impl RawToolArgs {
    pub const MAX_BYTES: usize = 4 * 1024 * 1024;
    /// Maximum raw wire bytes accepted by [`Self::from_json_slice`] (`\u00XX` worst-case 6x + framing).
    pub const MAX_WIRE_BYTES: usize = Self::MAX_BYTES * 6 + 1024;

    pub fn try_new(json: impl Into<Arc<str>>) -> Result<Self, HistoryError> {
        let json = json.into();
        if json.len() > Self::MAX_BYTES {
            return Err(HistoryError::ToolArgsTooLarge { len: json.len() });
        }
        Ok(Self { json })
    }

    /// Parses a JSON-encoded string into [`RawToolArgs`] with zero heap allocation on oversized
    /// or malformed escaped inputs.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, HistoryError> {
        precheck_bounded_json(
            bytes,
            Self::MAX_WIRE_BYTES,
            Self::MAX_BYTES,
            Self::MAX_BYTES.saturating_add(2),
            0,
            TooLargeTarget::ToolArgs,
        )?;
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let val = de
            .deserialize_str(BoundedRawToolArgsStrVisitor)
            .map_err(|err| HistoryError::InvalidJson {
                message: alloc::format!("{err}"),
            })?;
        de.end().map_err(|err| HistoryError::InvalidJson {
            message: alloc::format!("{err}"),
        })?;
        Ok(val)
    }

    pub fn from_json_str(s: &str) -> Result<Self, HistoryError> {
        Self::from_json_slice(s.as_bytes())
    }

    pub fn as_str(&self) -> &str {
        &self.json
    }
}

impl<'de> Deserialize<'de> for RawToolArgs {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawToolArgsEntryVisitor;

        impl<'de> Visitor<'de> for RawToolArgsEntryVisitor {
            type Value = RawToolArgs;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a JSON string of at most {} bytes",
                    RawToolArgs::MAX_BYTES
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                if map.next_key::<SerdeJsonRawKey>()?.is_none() {
                    return Err(de::Error::invalid_type(de::Unexpected::Map, &self));
                }
                map.next_value_seed(PrecheckedRawToolArgsSeed)
            }

            fn visit_newtype_struct<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                deserializer.deserialize_str(BoundedRawToolArgsStrVisitor)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                BoundedRawToolArgsStrVisitor.visit_str(v)
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                BoundedRawToolArgsStrVisitor.visit_string(v)
            }
        }

        deserializer.deserialize_newtype_struct(SERDE_JSON_RAW_VALUE_TOKEN, RawToolArgsEntryVisitor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgIntegrity {
    Complete,
    StreamTruncated,
    Repaired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: CallId,
    pub provider_call_id: Option<Arc<str>>,
    pub name: ToolName,
    pub args: RawToolArgs,
    pub integrity: ArgIntegrity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasoningPart {
    pub summary_text: Option<String>,
    pub signature: Option<Arc<str>>,
    pub redacted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderToolCall {
    pub server_call_id: Arc<str>,
    pub kind: Arc<str>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderToolResult {
    pub server_call_id: Arc<str>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssistantPart {
    Text(String),
    Reasoning(ReasoningPart),
    LocalToolCall(ToolCall),
    ProviderToolCall(ProviderToolCall),
    ProviderToolResult(ProviderToolResult),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompletionState {
    Complete,
    TruncatedLength,
    InterruptedPartial,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAuthorityKey {
    pub provider: ProviderId,
    pub model: ModelId,
    /// Mandatory canonical endpoint fingerprint (`base_url | api_version | protocol | account_scope`).
    pub endpoint: EndpointFingerprint,
}

/// Bounded opaque provider replay payload (enforced to <= 1 MiB on construction and deserialization).
/// Its BLAKE3 commitment binds both `authority` and canonically key-sorted `opaque_parts`.
///
/// Both standalone [`ProviderReplay::from_json_slice`] / [`ProviderReplay::from_json_str`] and
/// nested `serde_json::from_str` / `serde_json::from_slice` deserialization (e.g. inside
/// [`WireTurn`], [`AssistantStep`], or [`CompactionBlock`]) run zero-allocation bounded
/// pre-validation BEFORE `serde_json` unescapes strings into its internal scratch buffer. Callers
/// using streaming readers (`from_reader`) should cap the underlying reader (e.g. `Read::take`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProviderReplay {
    authority: ProviderAuthorityKey,
    opaque_parts: Arc<[serde_json::Value]>,
    hash: Blake3Hash,
}

impl ProviderReplay {
    pub const MAX_BYTES: usize = 1024 * 1024;
    /// Maximum JSON container nesting depth inside `opaque_parts` (including the `opaque_parts`
    /// array itself). Chosen with generous headroom below `serde_json`'s default 127-container
    /// recursion limit so every accepted `ProviderReplay` round-trips cleanly both standalone
    /// and embedded inside [`WireTurn`] / [`AssistantStep`] / [`CompactionBlock`].
    pub const MAX_NESTING_DEPTH: usize = 64;
    /// Maximum raw wire bytes accepted by [`Self::from_json_slice`] (`\u00XX` worst-case 6x + wrapper).
    pub const MAX_WIRE_BYTES: usize = Self::MAX_BYTES * 6 + 4096;

    pub fn try_new(
        authority: ProviderAuthorityKey,
        opaque_parts: Arc<[serde_json::Value]>,
    ) -> Result<Self, HistoryError> {
        let auth_bytes = authority_budget_bytes(&authority);
        if auth_bytes > Self::MAX_BYTES {
            return Err(HistoryError::ProviderReplayTooLarge { len: auth_bytes });
        }

        let mut counter = CountingSink {
            written: auth_bytes,
            limit: Self::MAX_BYTES,
        };
        encode_canonical_parts(&opaque_parts, &mut counter)?;
        let encoded_parts_len = counter.written.saturating_sub(auth_bytes);

        let hash = compute_replay_hash_streaming(&authority, &opaque_parts, encoded_parts_len)?;
        Ok(Self {
            authority,
            opaque_parts,
            hash,
        })
    }

    /// Parses untrusted JSON bytes into [`ProviderReplay`] with zero-allocation pre-validation of
    /// wire length, decoded string/total byte bounds, and nesting depth before invoking `serde_json`.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, HistoryError> {
        // Standalone ProviderReplay adds 1 outer container (`{` or `[`) around `opaque_parts`
        // (which itself counts as depth 1 inside `MAX_NESTING_DEPTH`), so total wire depth <= MAX + 1.
        precheck_bounded_json(
            bytes,
            Self::MAX_WIRE_BYTES,
            Self::MAX_BYTES,
            Self::MAX_BYTES.saturating_add(1024),
            Self::MAX_NESTING_DEPTH.saturating_add(1),
            TooLargeTarget::ProviderReplay,
        )
        .map_err(|err| match err {
            HistoryError::ProviderReplayNestingTooDeep { .. } => {
                HistoryError::ProviderReplayNestingTooDeep {
                    max_depth: Self::MAX_NESTING_DEPTH,
                }
            }
            other => other,
        })?;
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let val = de
            .deserialize_struct(
                "ProviderReplay",
                &["authority", "opaque_parts", "hash"],
                ProviderReplayVisitor,
            )
            .map_err(|err| HistoryError::InvalidJson {
                message: alloc::format!("{err}"),
            })?;
        de.end().map_err(|err| HistoryError::InvalidJson {
            message: alloc::format!("{err}"),
        })?;
        Ok(val)
    }

    pub fn from_json_str(s: &str) -> Result<Self, HistoryError> {
        Self::from_json_slice(s.as_bytes())
    }

    pub fn authority(&self) -> &ProviderAuthorityKey {
        &self.authority
    }

    pub fn opaque_parts(&self) -> &[serde_json::Value] {
        &self.opaque_parts
    }

    pub fn hash(&self) -> Blake3Hash {
        self.hash
    }
}

struct ReplayBudget {
    used: usize,
    limit: usize,
}

impl ReplayBudget {
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), HistoryError> {
        let next = self.used.saturating_add(bytes);
        if next > self.limit {
            return Err(HistoryError::ProviderReplayTooLarge { len: next });
        }
        self.used = next;
        Ok(())
    }
}

struct BoundedArcStrSeed<'a>(&'a mut ReplayBudget);

impl<'de> DeserializeSeed<'de> for BoundedArcStrSeed<'_> {
    type Value = Arc<str>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrVisitor<'a>(&'a mut ReplayBudget);

        impl Visitor<'_> for StrVisitor<'_> {
            type Value = Arc<str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded authority identifier string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.0.charge(v.len()).map_err(E::custom)?;
                Ok(Arc::from(v))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.0.charge(v.len()).map_err(E::custom)?;
                Ok(Arc::from(v))
            }
        }

        deserializer.deserialize_str(StrVisitor(self.0))
    }
}

struct BoundedAuthoritySeed<'a>(&'a mut ReplayBudget);

impl<'de> DeserializeSeed<'de> for BoundedAuthoritySeed<'_> {
    type Value = ProviderAuthorityKey;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Provider,
            Model,
            Endpoint,
        }

        struct AuthorityVisitor<'a>(&'a mut ReplayBudget);

        impl<'de> Visitor<'de> for AuthorityVisitor<'_> {
            type Value = ProviderAuthorityKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("struct ProviderAuthorityKey")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                self.0
                    .charge(AUTHORITY_ENDPOINT_BYTES)
                    .map_err(de::Error::custom)?;
                let provider = seq
                    .next_element_seed(BoundedArcStrSeed(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let model = seq
                    .next_element_seed(BoundedArcStrSeed(self.0))?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                let endpoint: EndpointFingerprint = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(2, &self))?;
                Ok(ProviderAuthorityKey {
                    provider: ProviderId::new(provider),
                    model: ModelId::new(model),
                    endpoint,
                })
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                self.0
                    .charge(AUTHORITY_ENDPOINT_BYTES)
                    .map_err(de::Error::custom)?;
                let mut provider = None;
                let mut model = None;
                let mut endpoint = None;
                while let Some(key) = map.next_key::<Field>()? {
                    match key {
                        Field::Provider => {
                            if provider.is_some() {
                                return Err(de::Error::duplicate_field("provider"));
                            }
                            let s = map.next_value_seed(BoundedArcStrSeed(self.0))?;
                            provider = Some(ProviderId::new(s));
                        }
                        Field::Model => {
                            if model.is_some() {
                                return Err(de::Error::duplicate_field("model"));
                            }
                            let s = map.next_value_seed(BoundedArcStrSeed(self.0))?;
                            model = Some(ModelId::new(s));
                        }
                        Field::Endpoint => {
                            if endpoint.is_some() {
                                return Err(de::Error::duplicate_field("endpoint"));
                            }
                            endpoint = Some(map.next_value::<EndpointFingerprint>()?);
                        }
                    }
                }
                Ok(ProviderAuthorityKey {
                    provider: provider.ok_or_else(|| de::Error::missing_field("provider"))?,
                    model: model.ok_or_else(|| de::Error::missing_field("model"))?,
                    endpoint: endpoint.ok_or_else(|| de::Error::missing_field("endpoint"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "ProviderAuthorityKey",
            &["provider", "model", "endpoint"],
            AuthorityVisitor(self.0),
        )
    }
}

struct BoundedJsonKeySeed<'a> {
    budget: &'a mut ReplayBudget,
    first: bool,
}

impl<'de> DeserializeSeed<'de> for BoundedJsonKeySeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor<'a> {
            budget: &'a mut ReplayBudget,
            first: bool,
        }

        impl Visitor<'_> for KeyVisitor<'_> {
            type Value = String;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded JSON object key")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let sep = usize::from(!self.first);
                let cost = sep
                    .saturating_add(json_escaped_str_byte_len(v))
                    .saturating_add(1); // `:`
                self.budget.charge(cost).map_err(E::custom)?;
                Ok(String::from(v))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let sep = usize::from(!self.first);
                let cost = sep
                    .saturating_add(json_escaped_str_byte_len(&v))
                    .saturating_add(1); // `:`
                self.budget.charge(cost).map_err(E::custom)?;
                Ok(v)
            }
        }

        deserializer.deserialize_str(KeyVisitor {
            budget: self.budget,
            first: self.first,
        })
    }
}

struct BoundedValueSeed<'a> {
    budget: &'a mut ReplayBudget,
    depth: usize,
    preceding_comma: bool,
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.preceding_comma {
            self.budget.charge(1).map_err(de::Error::custom)?;
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget
            .charge(if v { 4 } else { 5 })
            .map_err(E::custom)?;
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let num = serde_json::Number::from(v);
        self.budget
            .charge(json_number_byte_len(&num))
            .map_err(E::custom)?;
        Ok(serde_json::Value::Number(num))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let num = serde_json::Number::from(v);
        self.budget
            .charge(json_number_byte_len(&num))
            .map_err(E::custom)?;
        Ok(serde_json::Value::Number(num))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let num = serde_json::Number::from_f64(v)
            .ok_or_else(|| E::custom("non-finite floating point number in provider replay"))?;
        self.budget
            .charge(json_number_byte_len(&num))
            .map_err(E::custom)?;
        Ok(serde_json::Value::Number(num))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget
            .charge(json_escaped_str_byte_len(v))
            .map_err(E::custom)?;
        Ok(serde_json::Value::String(String::from(v)))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget
            .charge(json_escaped_str_byte_len(&v))
            .map_err(E::custom)?;
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visit_unit()
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge(4).map_err(E::custom)?;
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= ProviderReplay::MAX_NESTING_DEPTH {
            return Err(de::Error::custom(
                HistoryError::ProviderReplayNestingTooDeep {
                    max_depth: ProviderReplay::MAX_NESTING_DEPTH,
                },
            ));
        }
        self.budget.charge(2).map_err(de::Error::custom)?; // `[]`
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(BoundedValueSeed {
            budget: self.budget,
            depth: self.depth + 1,
            preceding_comma: !items.is_empty(),
        })? {
            items.push(elem);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= ProviderReplay::MAX_NESTING_DEPTH {
            return Err(de::Error::custom(
                HistoryError::ProviderReplayNestingTooDeep {
                    max_depth: ProviderReplay::MAX_NESTING_DEPTH,
                },
            ));
        }
        self.budget.charge(2).map_err(de::Error::custom)?; // `{}`
        let mut entries = serde_json::Map::new();
        let mut first = true;
        while let Some(key) = map.next_key_seed(BoundedJsonKeySeed {
            budget: self.budget,
            first,
        })? {
            first = false;
            let val = map.next_value_seed(BoundedValueSeed {
                budget: self.budget,
                depth: self.depth + 1,
                preceding_comma: false,
            })?;
            entries.insert(key, val);
        }
        Ok(serde_json::Value::Object(entries))
    }
}

struct BoundedPartsSeed<'a>(&'a mut ReplayBudget);

impl<'de> DeserializeSeed<'de> for BoundedPartsSeed<'_> {
    type Value = Arc<[serde_json::Value]>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PartsVisitor<'a>(&'a mut ReplayBudget);

        impl<'de> Visitor<'de> for PartsVisitor<'_> {
            type Value = Arc<[serde_json::Value]>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a JSON array of replay parts totaling at most {} bytes",
                    ProviderReplay::MAX_BYTES
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                self.0.charge(2).map_err(de::Error::custom)?; // `[]`
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element_seed(BoundedValueSeed {
                    budget: self.0,
                    depth: 1,
                    preceding_comma: !items.is_empty(),
                })? {
                    items.push(elem);
                }
                Ok(Arc::from(items))
            }
        }

        deserializer.deserialize_seq(PartsVisitor(self.0))
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ProviderReplayField {
    Authority,
    OpaqueParts,
    Hash,
}

enum RawOrReplayField {
    Raw,
    Replay(ProviderReplayField),
}

impl<'de> Deserialize<'de> for RawOrReplayField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FieldVisitor;

        impl Visitor<'_> for FieldVisitor {
            type Value = RawOrReplayField;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`authority`, `opaque_parts`, `hash`, or serde_json raw value marker")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match v {
                    SERDE_JSON_RAW_VALUE_TOKEN => Ok(RawOrReplayField::Raw),
                    "authority" => Ok(RawOrReplayField::Replay(ProviderReplayField::Authority)),
                    "opaque_parts" => {
                        Ok(RawOrReplayField::Replay(ProviderReplayField::OpaqueParts))
                    }
                    "hash" => Ok(RawOrReplayField::Replay(ProviderReplayField::Hash)),
                    other => Err(de::Error::unknown_field(
                        other,
                        &["authority", "opaque_parts", "hash"],
                    )),
                }
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

struct PrecheckedProviderReplaySeed;

impl<'de> DeserializeSeed<'de> for PrecheckedProviderReplaySeed {
    type Value = ProviderReplay;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for PrecheckedProviderReplaySeed {
    type Value = ProviderReplay;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("raw JSON object for ProviderReplay")
    }

    fn visit_str<E>(self, raw: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        ProviderReplay::from_json_slice(raw.as_bytes()).map_err(de::Error::custom)
    }
}

struct ProviderReplayVisitor;

impl ProviderReplayVisitor {
    fn finish_map<'de, A>(
        mut map: A,
        first_key: Option<ProviderReplayField>,
    ) -> Result<ProviderReplay, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut budget = ReplayBudget::new(ProviderReplay::MAX_BYTES);
        let mut authority = None;
        let mut opaque_parts = None;
        let mut raw_hash = None;

        let mut next = first_key;
        loop {
            let key = match next.take() {
                Some(k) => k,
                None => match map.next_key::<ProviderReplayField>()? {
                    Some(k) => k,
                    None => break,
                },
            };
            match key {
                ProviderReplayField::Authority => {
                    if authority.is_some() {
                        return Err(de::Error::duplicate_field("authority"));
                    }
                    authority = Some(map.next_value_seed(BoundedAuthoritySeed(&mut budget))?);
                }
                ProviderReplayField::OpaqueParts => {
                    if opaque_parts.is_some() {
                        return Err(de::Error::duplicate_field("opaque_parts"));
                    }
                    opaque_parts = Some(map.next_value_seed(BoundedPartsSeed(&mut budget))?);
                }
                ProviderReplayField::Hash => {
                    if raw_hash.is_some() {
                        return Err(de::Error::duplicate_field("hash"));
                    }
                    raw_hash = Some(map.next_value::<Blake3Hash>()?);
                }
            }
        }

        let authority = authority.ok_or_else(|| de::Error::missing_field("authority"))?;
        let opaque_parts = opaque_parts.ok_or_else(|| de::Error::missing_field("opaque_parts"))?;
        let raw_hash = raw_hash.ok_or_else(|| de::Error::missing_field("hash"))?;
        let replay = ProviderReplay::try_new(authority, opaque_parts).map_err(de::Error::custom)?;
        if replay.hash != raw_hash {
            return Err(de::Error::custom("provider replay hash mismatch"));
        }
        Ok(replay)
    }
}

impl<'de> Visitor<'de> for ProviderReplayVisitor {
    type Value = ProviderReplay;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct ProviderReplay")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut budget = ReplayBudget::new(ProviderReplay::MAX_BYTES);
        let authority = seq
            .next_element_seed(BoundedAuthoritySeed(&mut budget))?
            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let opaque_parts = seq
            .next_element_seed(BoundedPartsSeed(&mut budget))?
            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
        let raw_hash: Blake3Hash = seq
            .next_element()?
            .ok_or_else(|| de::Error::invalid_length(2, &self))?;
        let replay = ProviderReplay::try_new(authority, opaque_parts).map_err(de::Error::custom)?;
        if replay.hash != raw_hash {
            return Err(de::Error::custom("provider replay hash mismatch"));
        }
        Ok(replay)
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        Self::finish_map(map, None)
    }
}

impl<'de> Deserialize<'de> for ProviderReplay {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProviderReplayEntryVisitor;

        impl<'de> Visitor<'de> for ProviderReplayEntryVisitor {
            type Value = ProviderReplay;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("struct ProviderReplay")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                match map.next_key::<RawOrReplayField>()? {
                    Some(RawOrReplayField::Raw) => {
                        map.next_value_seed(PrecheckedProviderReplaySeed)
                    }
                    Some(RawOrReplayField::Replay(first)) => {
                        ProviderReplayVisitor::finish_map(map, Some(first))
                    }
                    None => Err(de::Error::missing_field("authority")),
                }
            }

            fn visit_newtype_struct<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                deserializer.deserialize_struct(
                    "ProviderReplay",
                    &["authority", "opaque_parts", "hash"],
                    ProviderReplayVisitor,
                )
            }

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                ProviderReplayVisitor.visit_seq(seq)
            }
        }

        deserializer
            .deserialize_newtype_struct(SERDE_JSON_RAW_VALUE_TOKEN, ProviderReplayEntryVisitor)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub reasoning_tokens: u64,
    pub cost_micros: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantStep {
    pub parts: Vec<AssistantPart>,
    pub replay: Option<ProviderReplay>,
    pub usage: Option<Usage>,
    pub completion: CompletionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolStatus {
    Success,
    Failed { exit_code: Option<i32> },
    Denied,
    ReviewHeld,
    Cancelled,
    Interrupted,
    UnfinishedOnCrash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: CallId,
    pub status: ToolStatus,
    pub content: Vec<ContentPart>,
    pub overflow_blob: Option<BlobRef>,
    pub review_feedback: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionBlock {
    pub summary_markdown: String,
    pub replay_fallback: String,
    pub native_payload: Option<ProviderReplay>,
    pub compacted_through_seq: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireTurn {
    User { parts: Vec<ContentPart> },
    Assistant(AssistantStep),
    ToolResults(NonEmptyVec<ToolResult>),
    Compaction(CompactionBlock),
}

use alloc::{sync::Arc, vec::Vec};
use serde::{Deserialize, Serialize};

use crate::ids::Blake3Hash;

const PREFIX_SEGMENT_DOMAIN: &[u8] = b"rx.prefix_segment.v1";
const PREFIX_CHAIN_INIT_DOMAIN: &[u8] = b"rx.prefix_chain_init.v1";
const PREFIX_CHAIN_STEP_DOMAIN: &[u8] = b"rx.prefix_chain_step.v1";

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Immutable prefix segment whose BLAKE3 hash is domain-separated and length-prefixed
/// over `(id, text, cacheable)` so field boundaries cannot collide or be forged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixSegment {
    id: Arc<str>,
    text: Arc<str>,
    hash: Blake3Hash,
    cacheable: bool,
}

impl PrefixSegment {
    pub fn new(id: impl Into<Arc<str>>, text: impl Into<Arc<str>>, cacheable: bool) -> Self {
        let id = id.into();
        let text = text.into();
        let mut hasher = blake3::Hasher::new();
        hasher.update(PREFIX_SEGMENT_DOMAIN);
        update_len_prefixed(&mut hasher, id.as_bytes());
        update_len_prefixed(&mut hasher, text.as_bytes());
        hasher.update(&[u8::from(cacheable)]);
        let hash = Blake3Hash(*hasher.finalize().as_bytes());
        Self {
            id,
            text,
            hash,
            cacheable,
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn hash(&self) -> Blake3Hash {
        self.hash
    }

    pub fn cacheable(&self) -> bool {
        self.cacheable
    }
}

/// Immutable append-only prefix chain supporting monotonic KV-cache prefix assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixChain {
    segments: Vec<PrefixSegment>,
    cumulative_hash: Blake3Hash,
}

impl Default for PrefixChain {
    fn default() -> Self {
        Self::new()
    }
}

impl PrefixChain {
    pub fn new() -> Self {
        Self {
            segments: Vec::new(),
            cumulative_hash: Blake3Hash::hash_bytes(PREFIX_CHAIN_INIT_DOMAIN),
        }
    }

    pub fn push(&mut self, segment: PrefixSegment) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PREFIX_CHAIN_STEP_DOMAIN);
        hasher.update(self.cumulative_hash.as_bytes());
        hasher.update(segment.hash.as_bytes());
        self.cumulative_hash = Blake3Hash(*hasher.finalize().as_bytes());
        self.segments.push(segment);
    }

    pub fn segments(&self) -> &[PrefixSegment] {
        &self.segments
    }

    pub fn cumulative_hash(&self) -> Blake3Hash {
        self.cumulative_hash
    }

    /// Returns `true` iff `self` begins with every segment of `earlier` in identical order.
    pub fn extends(&self, earlier: &Self) -> bool {
        if self.segments.len() < earlier.segments.len() {
            return false;
        }
        self.segments
            .iter()
            .zip(earlier.segments.iter())
            .all(|(a, b)| a == b)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheTtl {
    FiveMinutes,
    OneHour,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheAnchor {
    SystemEnd,
    ToolsEnd,
    HistoryTurn(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachePlan {
    None,
    AutoPrefix {
        routing_key: Arc<str>,
    },
    ExplicitBreakpoints {
        points: Vec<(CacheAnchor, CacheTtl)>,
    },
    RemoteHandle {
        handle_name: Arc<str>,
        ttl_secs: u64,
    },
}

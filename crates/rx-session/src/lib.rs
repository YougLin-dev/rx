use std::path::{Path, PathBuf};

use rx_ir::Blake3Hash;

/// Payloads exceeding 16 KiB are externalized to content-addressed BLAKE3 blobs.
pub const DEFAULT_BLOB_INLINE_THRESHOLD_BYTES: usize = 16 * 1024;

/// Externalized blobs MUST be created with mode `0600` (never `0400`, which breaks Windows GC/rename).
pub const BLOB_FILE_MODE: u32 = 0o600;

/// Default SQLite WAL database file name inside `RX_HOME`.
pub const SESSION_DB_FILENAME: &str = "sessions.db";

/// Default content-addressed blob directory name inside `RX_HOME`.
pub const BLOBS_DIRNAME: &str = "blobs";

/// Resolved on-disk storage layout under `RX_HOME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePaths {
    pub root: PathBuf,
    pub db_path: PathBuf,
    pub blobs_dir: PathBuf,
}

impl StoragePaths {
    pub fn from_rx_home(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        let db_path = root.join(SESSION_DB_FILENAME);
        let blobs_dir = root.join(BLOBS_DIRNAME);
        Self {
            root,
            db_path,
            blobs_dir,
        }
    }

    pub fn blob_path_for(&self, hash: Blake3Hash) -> PathBuf {
        let hex = hash.to_hex();
        let shard = &hex[..2];
        self.blobs_dir.join(shard).join(hex)
    }
}

#[cfg(test)]
mod tests {
    use rx_ir::Blake3Hash;

    use super::{BLOB_FILE_MODE, StoragePaths};

    #[test]
    fn blob_path_shards_by_first_two_hex_chars_and_uses_0600() {
        assert_eq!(BLOB_FILE_MODE, 0o600);
        let paths = StoragePaths::from_rx_home("/tmp/rx-home");
        let hash = Blake3Hash::hash_bytes(b"hello");
        let hex = hash.to_hex();
        let blob_path = paths.blob_path_for(hash);
        assert!(blob_path.ends_with(format!("{}/{}", &hex[..2], hex)));
    }
}

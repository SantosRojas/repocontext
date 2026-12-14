//! Optional on-disk file index for fast repository scans with invalidation.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use crate::{Error, PackConfig, Result};
use serde::{Deserialize, Serialize};

/// Index file name stored in the repository root.
const INDEX_FILE_NAME: &str = ".repocontext.index";

/// Maximum age of index before forced rebuild (7 days).
const INDEX_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// In-memory representation of a single indexed file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedFile {
    pub relative: String,
    pub bytes: u64,
    pub modified: u64, // Unix timestamp of file modification time
}

/// On-disk file index for a single repository root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileIndex {
    /// Absolute path of the repository root this index belongs to.
    pub root: PathBuf,
    /// Unix timestamp when the index was created/updated.
    pub created_at: u64,
    /// List of indexed files with their metadata.
    pub files: Vec<IndexedFile>,
}

impl FileIndex {
    /// Load the index from the repository root, or return None if not found/invalid.
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let index_path = root.join(INDEX_FILE_NAME);
        if !index_path.exists() {
            return Ok(None);
        }

        let data =
            fs::read_to_string(&index_path).map_err(|e| crate::error::io_error(&index_path, e))?;
        let index: FileIndex = serde_json::from_str(&data)
            .map_err(|e| Error::Processing(format!("invalid index format: {e}")))?;

        // Verify the index root matches the requested root (canonicalized)
        let canonical_root = root
            .canonicalize()
            .map_err(|e| crate::error::io_error(root, e))?;
        let canonical_index_root = index.root.canonicalize().unwrap_or(index.root.clone());
        if canonical_index_root != canonical_root {
            return Ok(None);
        }

        // Check index age
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(index.created_at) > INDEX_MAX_AGE_SECS {
            return Ok(None);
        }

        Ok(Some(index))
    }

    /// Save the index to the repository root.
    pub fn save(&self) -> Result<()> {
        let index_path = self.root.join(INDEX_FILE_NAME);
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| Error::Processing(format!("index serialization failed: {e}")))?;
        fs::write(&index_path, data).map_err(|e| crate::error::io_error(&index_path, e))
    }

    /// Check if the index is still valid by comparing file metadata.
    /// Returns true if all indexed files still exist with the same size and mtime,
    /// and no new files have been added (approximate check via total count).
    pub fn is_valid(&self, config: &PackConfig) -> Result<bool> {
        let canonical_root = self
            .root
            .canonicalize()
            .map_err(|e| crate::error::io_error(&self.root, e))?;

        // Quick check: if file count differs significantly, invalidate
        let current_count = count_files_quick(&canonical_root, config)?;
        let indexed_count = self.files.len();
        // Allow some variance (e.g., new/removed files), but not drastic changes
        if indexed_count > 0 && current_count > indexed_count * 2 {
            return Ok(false);
        }

        // Verify each indexed file still exists with same metadata
        for indexed in &self.files {
            let path = canonical_root.join(&indexed.relative);
            let Ok(meta) = fs::metadata(&path) else {
                return Ok(false); // File deleted
            };
            if meta.len() != indexed.bytes {
                return Ok(false); // File size changed
            }
            let Ok(modified) = meta.modified() else {
                return Ok(false);
            };
            let modified_secs = modified
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if modified_secs != indexed.modified {
                return Ok(false); // File content changed
            }
        }

        Ok(true)
    }

    /// Convert index files to DiscoveredFile format for use in search/pack.
    pub fn to_discovered_files(&self) -> Vec<crate::walker::DiscoveredFile> {
        let root = self.root.clone();
        self.files
            .iter()
            .map(|f| crate::walker::DiscoveredFile {
                absolute: root.join(&f.relative),
                relative: f.relative.clone(),
                bytes: f.bytes,
            })
            .collect()
    }
}

/// Quick count of files that would be discovered (without full metadata collection).
fn count_files_quick(root: &Path, config: &PackConfig) -> Result<usize> {
    use ignore::WalkBuilder;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = count.clone();

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        .git_ignore(!config.include_ignored)
        .git_exclude(!config.include_ignored)
        .git_global(!config.include_ignored)
        .ignore(!config.include_ignored)
        .parents(!config.include_ignored)
        .follow_links(false)
        .build_parallel();

    walker.run(|| {
        let count = count_clone.clone();
        Box::new(move |result| {
            if let Ok(entry) = result
                && entry.file_type().is_some_and(|ft| ft.is_file())
            {
                count.fetch_add(1, Ordering::Relaxed);
            }
            ignore::WalkState::Continue
        })
    });

    Ok(count.load(Ordering::Relaxed))
}

/// Build a new file index for the given repository root.
pub fn build_index(root: &Path, config: &PackConfig) -> Result<FileIndex> {
    use crate::walker::discover_files;

    let canonical_root = root
        .canonicalize()
        .map_err(|e| crate::error::io_error(root, e))?;

    let (discovered, _, _) = discover_files(&canonical_root, config)?;

    let mut files = Vec::with_capacity(discovered.len());
    for file in discovered {
        let Ok(meta) = fs::metadata(&file.absolute) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        files.push(IndexedFile {
            relative: file.relative,
            bytes: file.bytes,
            modified,
        });
    }

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let index = FileIndex {
        root: canonical_root,
        created_at: now,
        files,
    };

    // Save the index
    index.save()?;

    Ok(index)
}

/// Get the file list for a repository, using the index if available and valid.
/// Returns (files, index_used).
pub fn get_files_with_index(
    root: &Path,
    config: &PackConfig,
    use_index: bool,
) -> Result<(Vec<crate::walker::DiscoveredFile>, bool)> {
    if !use_index {
        let (files, _, _) = crate::walker::discover_files(root, config)?;
        return Ok((files, false));
    }

    // Try to load existing index
    if let Some(index) = FileIndex::load(root)?
        && index.is_valid(config)?
    {
        return Ok((index.to_discovered_files(), true));
    }

    // Index not available or invalid, build new one
    let index = build_index(root, config)?;
    Ok((index.to_discovered_files(), true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PackConfig;

    #[test]
    fn index_roundtrip_and_validation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();

        // Create some test files
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();

        let config = PackConfig::default();
        let index = build_index(root, &config).unwrap();

        // Verify index was created
        assert!(root.join(INDEX_FILE_NAME).exists());
        assert_eq!(index.files.len(), 2);

        // Load and verify
        let loaded = FileIndex::load(root).unwrap().unwrap();
        assert_eq!(loaded.files.len(), 2);
        assert!(loaded.is_valid(&config).unwrap());

        // Modify a file -> index should be invalid
        fs::write(
            root.join("src/main.rs"),
            "fn main() { println!(\"changed\"); }",
        )
        .unwrap();
        assert!(!loaded.is_valid(&config).unwrap());
    }

    #[test]
    fn index_root_mismatch() {
        let temp1 = tempfile::tempdir().unwrap();
        let temp2 = tempfile::tempdir().unwrap();

        fs::write(temp1.path().join("a.txt"), "hello").unwrap();
        let config = PackConfig::default();
        let _ = build_index(temp1.path(), &config).unwrap();

        // Try to load index from different root - should return None
        let loaded = FileIndex::load(temp2.path()).unwrap();
        assert!(loaded.is_none());
    }
}

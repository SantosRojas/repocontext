//! Persistent inverted (trigram) search index.
//!
//! The index is built from *redacted* file content and stores only hashed
//! character trigrams mapped to file ids plus file metadata. It is used as a
//! candidate prefilter for literal ASCII queries of at least three characters;
//! the selected files are still read and redacted again before exact matching,
//! so regex/unsupported queries and redaction invariants keep the full-scan
//! behavior as a fallback.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    index::cross_session_index_path,
    inspect::read_utf8_bounded,
    security::{SecretScanner, ensure_within_root_canonical, is_sensitive_path},
    walker::DiscoveredFile,
};

/// Local repository search index file name.
const SEARCH_INDEX_FILE_NAME: &str = ".repocontext.search-index";

/// Maximum size accepted when loading a persisted search index (guards against
/// malicious/huge cache files).
const MAX_SEARCH_INDEX_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum age before forcing a rebuild (7 days).
const SEARCH_INDEX_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;

/// Schema/algorithm version.
const SEARCH_INDEX_VERSION: u32 = 1;

/// Process-local counter used to keep concurrent temp file names unique.
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// File metadata stored alongside the inverted postings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SearchIndexedFile {
    pub relative: String,
    pub bytes: u64,
    /// Modification timestamp in nanoseconds since the Unix epoch.
    pub modified: u64,
}

/// Persistent inverted index for a repository search scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SearchIndex {
    pub version: u32,
    /// Canonical repository root this index belongs to.
    pub root: PathBuf,
    /// Unix timestamp when the index was created/updated.
    pub created_at: u64,
    /// Effective per-file read limit used while building the index.
    pub max_file_bytes: u64,
    /// Fingerprint of the custom redaction patterns used to build the index.
    pub redaction_fingerprint: String,
    /// Indexed files in discovery order; posting ids index into this vector.
    pub files: Vec<SearchIndexedFile>,
    /// Hashed lowercase trigrams -> sorted unique file ids.
    pub trigrams: BTreeMap<u64, Vec<u32>>,
}

/// Deterministic FNV-1a hash over three Unicode scalar values.
fn trigram_hash(a: char, b: char, c: char) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for value in [a, b, c] {
        for byte in (value as u32).to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// Stable fingerprint for the custom secret redaction configuration.
pub(crate) fn redaction_fingerprint(custom_patterns: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"repocontext-search-redaction-v1\0");
    for pattern in custom_patterns {
        hasher.update(&(pattern.len() as u64).to_le_bytes());
        hasher.update(pattern.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn modified_nanos(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}

fn cross_session_search_index_path(root: &Path) -> PathBuf {
    cross_session_index_path(root).with_file_name("search-index.json")
}

impl SearchIndex {
    /// True when a literal query can safely use the trigram prefilter.
    pub(crate) fn can_prefilter(query: &str) -> bool {
        query.is_ascii() && query.chars().count() >= 3
    }

    fn read_from_path(index_path: &Path) -> Result<Option<Self>> {
        let metadata = match fs::symlink_metadata(index_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(crate::error::io_error(index_path, error)),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_SEARCH_INDEX_BYTES
        {
            return Ok(None);
        }
        let data =
            fs::read_to_string(index_path).map_err(|e| crate::error::io_error(index_path, e))?;
        let index: Self = match serde_json::from_str(&data) {
            Ok(index) => index,
            Err(_) => return Ok(None),
        };
        if index.version != SEARCH_INDEX_VERSION {
            return Ok(None);
        }
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(index.created_at) > SEARCH_INDEX_MAX_AGE_SECS {
            return Ok(None);
        }
        Ok(Some(index))
    }

    fn write_to_path(&self, index_path: &Path) -> Result<()> {
        if let Some(parent) = index_path.parent() {
            fs::create_dir_all(parent).map_err(|e| crate::error::io_error(parent, e))?;
        }
        let data = serde_json::to_vec(self)
            .map_err(|e| Error::Processing(format!("search index serialization failed: {e}")))?;
        let mut tmp_name = index_path
            .file_name()
            .map(std::ffi::OsString::from)
            .unwrap_or_default();
        let temp_id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        tmp_name.push(format!(".tmp-{}-{temp_id}", std::process::id()));
        let tmp = index_path.with_file_name(tmp_name);
        if let Err(error) = fs::write(&tmp, &data) {
            let _ = fs::remove_file(&tmp);
            return Err(crate::error::io_error(&tmp, error));
        }
        if let Err(error) = fs::rename(&tmp, index_path) {
            let _ = fs::remove_file(&tmp);
            return Err(crate::error::io_error(index_path, error));
        }
        Ok(())
    }

    fn root_matches(&self, root: &Path) -> Result<bool> {
        let canonical_root = root
            .canonicalize()
            .map_err(|e| crate::error::io_error(root, e))?;
        let canonical_index_root = self
            .root
            .canonicalize()
            .unwrap_or_else(|_| self.root.clone());
        Ok(canonical_index_root == canonical_root)
    }

    pub(crate) fn load_local(root: &Path) -> Result<Option<Self>> {
        let Some(index) = Self::read_from_path(&root.join(SEARCH_INDEX_FILE_NAME))? else {
            return Ok(None);
        };
        if !index.root_matches(root)? {
            return Ok(None);
        }
        Ok(Some(index))
    }

    pub(crate) fn load_cross_session(root: &Path) -> Result<Option<Self>> {
        let Some(index) = Self::read_from_path(&cross_session_search_index_path(root))? else {
            return Ok(None);
        };
        if !index.root_matches(root)? {
            return Ok(None);
        }
        Ok(Some(index))
    }

    pub(crate) fn save_local(&self) -> Result<()> {
        self.write_to_path(&self.root.join(SEARCH_INDEX_FILE_NAME))
    }

    pub(crate) fn save_cross_session(&self) -> Result<()> {
        self.write_to_path(&cross_session_search_index_path(&self.root))
    }

    /// Builds an index from the current filtered file list, redacting every
    /// file before trigram extraction.
    pub(crate) fn build_from_files(
        root: &Path,
        files: &[DiscoveredFile],
        max_file_bytes: u64,
        scanner: &SecretScanner,
        redaction_fingerprint: &str,
    ) -> Result<Self> {
        let canonical_root = root
            .canonicalize()
            .map_err(|e| crate::error::io_error(root, e))?;
        let mut indexed_files = Vec::with_capacity(files.len());
        let mut trigrams: BTreeMap<u64, Vec<u32>> = BTreeMap::new();

        for (file_id, file) in files.iter().enumerate() {
            let canonical = ensure_within_root_canonical(&canonical_root, &file.absolute)
                .unwrap_or_else(|_| file.absolute.clone());
            indexed_files.push(SearchIndexedFile {
                relative: file.relative.clone(),
                bytes: fs::metadata(&canonical)
                    .map(|meta| meta.len())
                    .unwrap_or(file.bytes),
                modified: modified_nanos(&canonical),
            });

            // Never index sensitive paths, and only index redacted text.
            if is_sensitive_path(&canonical) {
                continue;
            }
            let Ok(canonical) = ensure_within_root_canonical(&canonical_root, &file.absolute)
            else {
                continue;
            };
            let Some(text) = read_utf8_bounded(&canonical, max_file_bytes) else {
                continue;
            };
            let (redacted, _) = scanner.redact(&text);
            // Uppercase then lowercase folds characters such as `ſ` (long s) into
            // their ASCII lowercase form, matching Unicode case-insensitive regexes.
            let lowered = redacted.to_uppercase().to_lowercase();
            let chars: Vec<char> = lowered.chars().collect();
            if chars.len() < 3 {
                continue;
            }
            let mut seen = HashSet::new();
            for window in chars.windows(3) {
                seen.insert(trigram_hash(window[0], window[1], window[2]));
            }
            for hash in seen {
                trigrams.entry(hash).or_default().push(file_id as u32);
            }
        }

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok(Self {
            version: SEARCH_INDEX_VERSION,
            root: canonical_root,
            created_at: now,
            max_file_bytes,
            redaction_fingerprint: redaction_fingerprint.to_owned(),
            files: indexed_files,
            trigrams,
        })
    }

    /// Validates that the index matches the exact current file set, metadata,
    /// read limit, and redaction configuration.
    pub(crate) fn is_valid_for_files(
        &self,
        root: &Path,
        files: &[DiscoveredFile],
        max_file_bytes: u64,
        redaction_fingerprint: &str,
    ) -> Result<bool> {
        if self.version != SEARCH_INDEX_VERSION
            || self.max_file_bytes != max_file_bytes
            || self.redaction_fingerprint != redaction_fingerprint
            || self.files.len() != files.len()
        {
            return Ok(false);
        }
        let canonical_root = root
            .canonicalize()
            .map_err(|e| crate::error::io_error(root, e))?;
        let canonical_index_root = self
            .root
            .canonicalize()
            .unwrap_or_else(|_| self.root.clone());
        if canonical_index_root != canonical_root {
            return Ok(false);
        }
        let mut indexed: HashMap<&str, &SearchIndexedFile> =
            HashMap::with_capacity(self.files.len());
        for entry in &self.files {
            if indexed.insert(entry.relative.as_str(), entry).is_some() {
                return Ok(false);
            }
        }
        for file in files {
            let Some(entry) = indexed.get(file.relative.as_str()) else {
                return Ok(false);
            };
            if entry.bytes != file.bytes {
                return Ok(false);
            }
            let Ok(canonical) = ensure_within_root_canonical(&canonical_root, &file.absolute)
            else {
                return Ok(false);
            };
            let Ok(metadata) = fs::metadata(&canonical) else {
                return Ok(false);
            };
            if !metadata.is_file()
                || metadata.len() != entry.bytes
                || modified_nanos(&canonical) != entry.modified
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns candidate relative paths for an eligible literal query, or
    /// `None` when the query must use the exact full-scan fallback.
    pub(crate) fn prefilter_candidates(&self, query: &str) -> Option<HashSet<String>> {
        if !Self::can_prefilter(query) {
            return None;
        }
        let chars: Vec<char> = query.to_uppercase().to_lowercase().chars().collect();
        let mut hashes = HashSet::new();
        for window in chars.windows(3) {
            hashes.insert(trigram_hash(window[0], window[1], window[2]));
        }
        let mut iter = hashes.into_iter();
        let first = iter.next()?;
        let Some(postings) = self.trigrams.get(&first) else {
            return Some(HashSet::new());
        };
        let mut ids: HashSet<u32> = postings.iter().copied().collect();
        for hash in iter {
            let Some(postings) = self.trigrams.get(&hash) else {
                return Some(HashSet::new());
            };
            ids.retain(|id| postings.binary_search(id).is_ok());
            if ids.is_empty() {
                return Some(HashSet::new());
            }
        }
        Some(
            ids.into_iter()
                .filter_map(|id| self.files.get(id as usize))
                .map(|file| file.relative.clone())
                .collect(),
        )
    }
}

/// Loads a valid persisted index or builds and stores a fresh one. Persistence
/// failures are logged and do not prevent the in-memory index from being used.
pub(crate) fn get_or_build_search_index(
    root: &Path,
    files: &[DiscoveredFile],
    max_file_bytes: u64,
    scanner: &SecretScanner,
    redaction_fingerprint: &str,
    use_cross_session: bool,
) -> Result<SearchIndex> {
    if use_cross_session {
        if let Some(index) = SearchIndex::load_cross_session(root)?
            && index.is_valid_for_files(root, files, max_file_bytes, redaction_fingerprint)?
        {
            return Ok(index);
        }
        if let Some(index) = SearchIndex::load_local(root)?
            && index.is_valid_for_files(root, files, max_file_bytes, redaction_fingerprint)?
        {
            if let Err(error) = index.save_cross_session() {
                tracing::warn!(%error, "failed to promote local search index to cross-session cache");
            }
            return Ok(index);
        }
        let index = SearchIndex::build_from_files(
            root,
            files,
            max_file_bytes,
            scanner,
            redaction_fingerprint,
        )?;
        if let Err(error) = index.save_local() {
            tracing::warn!(%error, "failed to persist local search index");
        }
        if let Err(error) = index.save_cross_session() {
            tracing::warn!(%error, "failed to persist cross-session search index");
        }
        return Ok(index);
    }

    if let Some(index) = SearchIndex::load_local(root)?
        && index.is_valid_for_files(root, files, max_file_bytes, redaction_fingerprint)?
    {
        return Ok(index);
    }
    let index =
        SearchIndex::build_from_files(root, files, max_file_bytes, scanner, redaction_fingerprint)?;
    if let Err(error) = index.save_local() {
        tracing::warn!(%error, "failed to persist local search index");
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discovered(root: &Path, names: &[&str]) -> Vec<DiscoveredFile> {
        names
            .iter()
            .map(|name| DiscoveredFile {
                absolute: root.join(name),
                relative: (*name).to_owned(),
                bytes: fs::metadata(root.join(name)).unwrap().len(),
            })
            .collect()
    }

    #[test]
    fn trigram_index_filters_candidates_and_invalidates_on_changes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join("auth.rs"), "fn verify_password() {}\n").unwrap();
        fs::write(root.join("render.rs"), "fn draw_widget() {}\n").unwrap();
        let files = discovered(root, &["auth.rs", "render.rs"]);
        let scanner = SecretScanner::new(&[]).unwrap();
        let fingerprint = redaction_fingerprint(&[]);
        let index =
            SearchIndex::build_from_files(root, &files, 1024 * 1024, &scanner, &fingerprint)
                .unwrap();

        let candidates = index.prefilter_candidates("PASSWORD").unwrap();
        assert_eq!(candidates.len(), 1);
        assert!(candidates.contains("auth.rs"));
        assert!(
            index
                .prefilter_candidates("nonexistent")
                .unwrap()
                .is_empty()
        );
        assert!(index.prefilter_candidates("ab").is_none());
        assert!(index.prefilter_candidates("pw").is_none());
        // Non-ASCII queries fall back to the exact scan.
        assert!(index.prefilter_candidates("contraseña").is_none());

        assert!(
            index
                .is_valid_for_files(root, &files, 1024 * 1024, &fingerprint)
                .unwrap()
        );
        assert!(
            !index
                .is_valid_for_files(root, &files, 512, &fingerprint)
                .unwrap()
        );
        assert!(
            !index
                .is_valid_for_files(root, &files, 1024 * 1024, "other-fingerprint")
                .unwrap()
        );
        fs::write(root.join("render.rs"), "fn draw_widget(width: u32) {}\n").unwrap();
        let changed = discovered(root, &["auth.rs", "render.rs"]);
        assert!(
            !index
                .is_valid_for_files(root, &changed, 1024 * 1024, &fingerprint)
                .unwrap()
        );
    }

    #[test]
    fn index_never_stores_secret_content_and_excludes_secret_probe() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let secret = "top-secret-probe-999";
        fs::write(
            root.join("lib.rs"),
            format!("const NAME: &str = \"visible\";\nlet api_key = \"{secret}\";\n"),
        )
        .unwrap();
        let files = discovered(root, &["lib.rs"]);
        let scanner = SecretScanner::new(&[]).unwrap();
        let fingerprint = redaction_fingerprint(&[]);
        let index =
            SearchIndex::build_from_files(root, &files, 1024 * 1024, &scanner, &fingerprint)
                .unwrap();
        assert!(
            !index
                .prefilter_candidates(secret)
                .unwrap()
                .contains("lib.rs")
        );
        assert!(
            index
                .prefilter_candidates("visible")
                .unwrap()
                .contains("lib.rs")
        );

        let path = root.join(SEARCH_INDEX_FILE_NAME);
        index.save_local().unwrap();
        let persisted = fs::read_to_string(&path).unwrap();
        assert!(!persisted.contains(secret));
        assert!(!persisted.contains("visible"));
        let loaded = SearchIndex::load_local(root).unwrap().unwrap();
        assert_eq!(loaded.files.len(), 1);
    }

    #[test]
    fn index_file_roundtrip_rejects_other_roots_and_stale_timestamp() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::write(root.join("a.txt"), "needle in haystack").unwrap();
        let files = discovered(root, &["a.txt"]);
        let scanner = SecretScanner::new(&[]).unwrap();
        let index = SearchIndex::build_from_files(root, &files, 1024, &scanner, "fp").unwrap();
        let path = root.join("custom-index.json");
        index.write_to_path(&path).unwrap();
        assert!(SearchIndex::read_from_path(&path).unwrap().is_some());

        let other = tempfile::tempdir().unwrap();
        assert!(!index.root_matches(other.path()).unwrap());

        let mut stale = index.clone();
        stale.created_at = 0;
        stale.write_to_path(&path).unwrap();
        assert!(SearchIndex::read_from_path(&path).unwrap().is_none());
    }
}

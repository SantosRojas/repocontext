//! Semantic embeddings for relevance ranking using ONNX Runtime.
//!
//! Uses the `all-MiniLM-L6-v2` model (~90 MB ONNX, 384-dim embeddings) via ONNX Runtime.
//! Embeddings are cached per-file with mtime/size-based invalidation.

use std::{
    cmp::Ordering,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime},
};

use crate::{Error, PackConfig, Result};
use blake3::Hasher;
use ort::{
    session::Session,
    session::builder::{GraphOptimizationLevel, SessionBuilder},
    value::Tensor,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

/// Model file name.
const MODEL_FILE_NAME: &str = "all-MiniLM-L6-v2.onnx";

/// Tokenizer file name.
const TOKENIZER_FILE_NAME: &str = "tokenizer.json";

/// Pinned Hugging Face revision so remote updates cannot silently change local code execution.
/// Revision: 1110a243fdf4706b3f48f1d95db1a4f5529b4d41.
const MODEL_URL: &str = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/onnx/model.onnx";
const TOKENIZER_URL: &str = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/1110a243fdf4706b3f48f1d95db1a4f5529b4d41/tokenizer.json";
const MODEL_SHA256: &str = "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452";
const MODEL_SIZE: u64 = 90_405_214;
const TOKENIZER_SHA256: &str = "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037";
const TOKENIZER_SIZE: u64 = 466_247;

/// Number of download attempts for transient network/HTTP failures.
const DOWNLOAD_ATTEMPTS: usize = 3;

/// Streaming buffer size while downloading model assets.
const DOWNLOAD_BUFFER_BYTES: usize = 64 * 1024;

/// Maximum sequence length for the model.
const MAX_SEQ_LEN: usize = 256;

/// Approximate byte budget for one embedding chunk (all-MiniLM-L6-v2 truncates at 256 tokens).
const MAX_CHUNK_BYTES: usize = MAX_SEQ_LEN * 4;

/// Maximum number of evenly spaced chunks embedded and averaged per file.
const MAX_FILE_CHUNKS: usize = 3;

/// Maximum number of texts sent through the ONNX session in one batch.
const EMBED_BATCH_SIZE: usize = 16;

/// Cache schema/algorithm version; older caches are ignored and rebuilt.
const EMBEDDING_CACHE_VERSION: u32 = 2;

/// Timeout for the initial connection while downloading model assets.
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for completing a model asset download (~90 MB model on slow links).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// Default quota for per-repository embedding vector caches (256 MiB); model assets
/// are accounted separately. Overridable with `REPOCONTEXT_EMBEDDINGS_MAX_BYTES`; `0` disables.
const DEFAULT_EMBEDDINGS_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Computes a stable hash for a repository root path to use as cache directory name.
fn repo_cache_key(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let path_str = canonical.to_string_lossy();
    let mut hasher = Hasher::new();
    hasher.update(path_str.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Cache directory for embeddings and model assets.
///
/// Can be overridden with `REPOCONTEXT_EMBEDDINGS_DIR` to relocate the cache or point to a
/// pre-populated offline directory.
fn embedding_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("REPOCONTEXT_EMBEDDINGS_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("repocontext")
        .join("embeddings")
}

/// Gets the embedding cache directory for a repository root.
fn repo_embedding_cache_dir(root: &Path) -> PathBuf {
    embedding_cache_dir().join(repo_cache_key(root))
}

/// Returns the configured embedding cache quota in bytes (`0` means unlimited).
pub fn embedding_cache_quota_bytes() -> u64 {
    match std::env::var("REPOCONTEXT_EMBEDDINGS_MAX_BYTES") {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_EMBEDDINGS_MAX_BYTES),
        Err(_) => DEFAULT_EMBEDDINGS_MAX_BYTES,
    }
}

/// Summary of cached embedding vectors and separately stored model assets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingCacheStats {
    pub directory: PathBuf,
    pub repo_count: usize,
    pub total_bytes: u64,
    pub quota_bytes: u64,
    pub model_assets_bytes: u64,
}

fn directory_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0_u64;
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.is_dir() {
            total = total.saturating_add(directory_size_bytes(&entry.path()));
        } else {
            total = total.saturating_add(metadata.len());
        }
    }
    total
}

fn used_marker_path(dir: &Path) -> PathBuf {
    dir.join(".used")
}

fn touch_used_marker(dir: &Path) {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let _ = fs::write(used_marker_path(dir), timestamp.to_string());
}

fn read_used_marker(dir: &Path) -> u64 {
    if let Ok(text) = fs::read_to_string(used_marker_path(dir))
        && let Ok(value) = text.trim().parse::<u64>()
    {
        return value;
    }
    let metadata = fs::metadata(dir.join("embeddings.json")).ok();
    metadata
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn embedding_cache_stats_in(base_dir: &Path) -> Result<EmbeddingCacheStats> {
    let quota_bytes = embedding_cache_quota_bytes();
    let mut repo_count = 0_usize;
    let mut total_bytes = 0_u64;
    let mut model_assets_bytes = 0_u64;
    if let Ok(entries) = fs::read_dir(base_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                let cache_file = path.join("embeddings.json");
                if let Ok(cache_meta) = fs::metadata(&cache_file)
                    && cache_meta.is_file()
                {
                    repo_count += 1;
                    total_bytes = total_bytes.saturating_add(cache_meta.len());
                }
            } else if metadata.is_file()
                && path
                    .file_name()
                    .is_some_and(|name| name == MODEL_FILE_NAME || name == TOKENIZER_FILE_NAME)
            {
                model_assets_bytes = model_assets_bytes.saturating_add(metadata.len());
            }
        }
    }
    Ok(EmbeddingCacheStats {
        directory: base_dir.to_path_buf(),
        repo_count,
        total_bytes,
        quota_bytes,
        model_assets_bytes,
    })
}

/// Inspects the local embedding cache without mutating it.
pub fn embedding_cache_stats() -> Result<EmbeddingCacheStats> {
    embedding_cache_stats_in(&embedding_cache_dir())
}

/// Evicts the least-recently-used repository embedding caches and removes orphan cache
/// directories until the vector cache fits its quota. Model assets are not evicted here.
/// Returns the number of bytes freed.
pub fn enforce_embedding_cache_quota() -> Result<u64> {
    enforce_embedding_cache_quota_in(&embedding_cache_dir(), embedding_cache_quota_bytes(), None)
}

fn enforce_embedding_cache_quota_in(
    base_dir: &Path,
    quota_bytes: u64,
    keep_dir: Option<&Path>,
) -> Result<u64> {
    let Ok(entries) = fs::read_dir(base_dir) else {
        return Ok(0);
    };
    let mut freed = 0_u64;
    let mut repo_dirs: Vec<(PathBuf, u64, u64)> = Vec::new(); // (path, bytes, used)
    let keep_canonical = keep_dir.and_then(|dir| dir.canonicalize().ok());
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let cache_file = path.join("embeddings.json");
        if let Ok(cache_meta) = fs::metadata(&cache_file)
            && cache_meta.is_file()
        {
            let used = read_used_marker(&path);
            repo_dirs.push((path, cache_meta.len(), used));
        } else {
            // Orphan hash directory left by an interrupted/manual deletion.
            let orphan_size = directory_size_bytes(&path);
            if fs::remove_dir_all(&path).is_ok() {
                freed = freed.saturating_add(orphan_size);
            }
        }
    }

    if quota_bytes > 0 {
        let mut total: u64 = repo_dirs.iter().map(|(_, bytes, _)| *bytes).sum();
        repo_dirs.sort_by_key(|(_, _, used)| *used);
        for (path, bytes, _) in repo_dirs {
            if total <= quota_bytes {
                break;
            }
            let is_kept = keep_canonical
                .as_ref()
                .and_then(|keep| path.canonicalize().ok().map(|current| &current == keep))
                .unwrap_or(false);
            if is_kept {
                continue;
            }
            if fs::remove_dir_all(&path).is_ok() {
                total = total.saturating_sub(bytes);
                freed = freed.saturating_add(bytes);
            }
        }
    }
    Ok(freed)
}

/// Removes all cached embedding vectors and model assets, returning the previous stats.
pub fn clear_embedding_cache() -> Result<EmbeddingCacheStats> {
    clear_embedding_cache_in(&embedding_cache_dir())
}

fn clear_embedding_cache_in(base_dir: &Path) -> Result<EmbeddingCacheStats> {
    let previous = embedding_cache_stats_in(base_dir)?;
    if let Ok(entries) = fs::read_dir(base_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(metadata) = entry.metadata() {
                if metadata.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    Ok(previous)
}

fn hex_digest(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

/// Verifies both the expected size and SHA-256 of an existing asset before trusting it.
fn verify_file_sha256(path: &Path, expected_sha256: &str, expected_size: u64) -> Result<bool> {
    let metadata = fs::metadata(path).map_err(|e| crate::error::io_error(path, e))?;
    if !metadata.is_file() || metadata.len() != expected_size {
        return Ok(false);
    }
    let mut file = fs::File::open(path).map_err(|e| crate::error::io_error(path, e))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; DOWNLOAD_BUFFER_BYTES];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| crate::error::io_error(path, e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let actual = hex_digest(&hasher.finalize());
    Ok(actual.eq_ignore_ascii_case(expected_sha256))
}

/// Downloads one asset attempt directly to a temporary file while hashing it, then renames it.
fn download_once(
    client: &reqwest::blocking::Client,
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<()> {
    let mut response = client
        .get(url)
        .send()
        .map_err(|e| Error::Processing(format!("download failed ({url}): {e}")))?;
    if !response.status().is_success() {
        return Err(Error::Processing(format!(
            "download failed ({url}): HTTP {}",
            response.status()
        )));
    }

    let mut tmp_name = dest
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_default();
    tmp_name.push(format!(".download-{}", std::process::id()));
    let tmp = dest.with_file_name(tmp_name);
    let result = (|| {
        let mut file = fs::File::create(&tmp).map_err(|e| crate::error::io_error(&tmp, e))?;
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = [0u8; DOWNLOAD_BUFFER_BYTES];
        loop {
            let read = response
                .read(&mut buffer)
                .map_err(|e| Error::Processing(format!("read response failed ({url}): {e}")))?;
            if read == 0 {
                break;
            }
            total = total.saturating_add(read as u64);
            if total > expected_size {
                return Err(Error::Processing(format!(
                    "download failed ({url}): size mismatch (got more than {expected_size} bytes)"
                )));
            }
            hasher.update(&buffer[..read]);
            file.write_all(&buffer[..read])
                .map_err(|e| crate::error::io_error(&tmp, e))?;
        }
        if total != expected_size {
            return Err(Error::Processing(format!(
                "download failed ({url}): size mismatch (got {total}, expected {expected_size})"
            )));
        }
        let actual = hex_digest(&hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(Error::Processing(format!(
                "download failed ({url}): checksum mismatch (got {actual}, expected {expected_sha256})"
            )));
        }
        file.flush().map_err(|e| crate::error::io_error(&tmp, e))?;
        file.sync_all()
            .map_err(|e| crate::error::io_error(&tmp, e))?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(crate::error::io_error(dest, error));
    }
    Ok(())
}

/// Writes a file atomically via a sibling temporary file and rename.
fn write_atomic(dest: &Path, data: &[u8]) -> Result<()> {
    let mut tmp_name = dest
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_default();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = dest.with_file_name(tmp_name);
    if let Err(error) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(crate::error::io_error(&tmp, error));
    }
    if let Err(error) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(crate::error::io_error(dest, error));
    }
    Ok(())
}

/// Returns a UTF-8-safe prefix of at most `max_bytes` bytes.
fn prefix_at_char_boundary(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Splits text into UTF-8-safe chunks up to `MAX_CHUNK_BYTES`, preferring line boundaries,
/// and selects at most `max_chunks` evenly spaced chunks (including first and last).
fn file_chunks(content: &str, max_chunks: usize) -> Vec<&str> {
    if content.is_empty() || max_chunks == 0 {
        return Vec::new();
    }
    let mut windows = Vec::new();
    let mut start = 0usize;
    while start < content.len() {
        let remaining = &content[start..];
        let mut len = prefix_at_char_boundary(remaining, MAX_CHUNK_BYTES).len();
        if start + len < content.len() && len > MAX_CHUNK_BYTES / 2 {
            if let Some(newline) = remaining[..len].rfind('\n') {
                if newline > 0 {
                    len = newline + 1;
                }
            }
        }
        let end = start + len;
        windows.push(&content[start..end]);
        start = end;
    }
    if windows.len() <= max_chunks {
        return windows;
    }
    if max_chunks == 1 {
        return vec![windows[0]];
    }
    let last = windows.len() - 1;
    (0..max_chunks)
        .map(|index| windows[index * last / (max_chunks - 1)])
        .collect()
}

/// Averages L2-normalized chunk embeddings and re-normalizes the result.
fn average_embeddings(embeddings: &[Vec<f32>]) -> Vec<f32> {
    let Some(dim) = embeddings
        .iter()
        .find(|embedding| !embedding.is_empty())
        .map(Vec::len)
    else {
        return Vec::new();
    };
    let mut average = vec![0.0_f32; dim];
    let mut count = 0_usize;
    for embedding in embeddings {
        if embedding.len() != dim {
            continue;
        }
        count += 1;
        for (slot, value) in average.iter_mut().zip(embedding) {
            *slot += *value;
        }
    }
    if count == 0 {
        return Vec::new();
    }
    let scale = count as f32;
    for value in &mut average {
        *value /= scale;
    }
    let norm = average
        .iter()
        .map(|value| value * value)
        .sum::<f32>()
        .sqrt();
    if norm > 0.0 {
        for value in &mut average {
            *value /= norm;
        }
    }
    average
}

/// Cached embedding for a single file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedEmbedding {
    pub relative: String,
    pub embedding: Vec<f32>,
    /// Modification timestamp in nanoseconds since the Unix epoch.
    pub modified: u64,
    pub bytes: u64, // File size for quick change detection
}

/// Embedding cache for a repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbeddingCache {
    pub root: PathBuf,
    pub created_at: u64,
    pub embeddings: Vec<CachedEmbedding>,
    /// Schema/sample algorithm version; entries from other versions are treated as a miss.
    #[serde(default)]
    pub version: u32,
}

impl EmbeddingCache {
    /// Load the embedding cache from the repository's cross-session cache directory.
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let cache_dir = repo_embedding_cache_dir(root);
        let cache = Self::load_from_dir(root, &cache_dir)?;
        if cache.is_some() {
            touch_used_marker(&cache_dir);
        }
        Ok(cache)
    }

    fn load_from_dir(root: &Path, cache_dir: &Path) -> Result<Option<Self>> {
        let cache_path = cache_dir.join("embeddings.json");
        if !cache_path.exists() {
            return Ok(None);
        }

        let data =
            fs::read_to_string(&cache_path).map_err(|e| crate::error::io_error(&cache_path, e))?;
        let cache: EmbeddingCache = serde_json::from_str(&data)
            .map_err(|e| Error::Processing(format!("invalid embedding cache format: {e}")))?;
        if cache.version != EMBEDDING_CACHE_VERSION {
            return Ok(None);
        }

        // Verify the cache root matches the requested root (canonicalized)
        let canonical_root = root
            .canonicalize()
            .map_err(|e| crate::error::io_error(root, e))?;
        let canonical_cache_root = cache.root.canonicalize().unwrap_or(cache.root.clone());
        if canonical_cache_root != canonical_root {
            return Ok(None);
        }

        Ok(Some(cache))
    }

    /// Save the embedding cache to the cross-session cache directory and apply the cache quota.
    pub fn save(&self) -> Result<()> {
        let cache_dir = repo_embedding_cache_dir(&self.root);
        self.save_to_dir(&cache_dir)?;
        touch_used_marker(&cache_dir);
        if let Some(base_dir) = cache_dir.parent()
            && let Err(error) = enforce_embedding_cache_quota_in(
                base_dir,
                embedding_cache_quota_bytes(),
                Some(&cache_dir),
            )
        {
            tracing::warn!(%error, "failed to enforce embedding cache quota");
        }
        Ok(())
    }

    /// Drops cached entries whose files were deleted, changed, or moved outside the root.
    pub fn retain_valid(&mut self, root: &Path) -> usize {
        let before = self.embeddings.len();
        self.embeddings.retain(|entry| {
            let relative = Path::new(&entry.relative);
            if relative.is_absolute()
                || relative
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
            {
                return false;
            }
            let Ok(metadata) = fs::metadata(root.join(relative)) else {
                return false;
            };
            if !metadata.is_file() || metadata.len() != entry.bytes {
                return false;
            }
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos() as u64)
                .unwrap_or(0);
            modified == entry.modified
        });
        before.saturating_sub(self.embeddings.len())
    }

    fn save_to_dir(&self, cache_dir: &Path) -> Result<()> {
        fs::create_dir_all(cache_dir).map_err(|e| crate::error::io_error(cache_dir, e))?;
        let cache_path = cache_dir.join("embeddings.json");
        let data = serde_json::to_vec(self)
            .map_err(|e| Error::Processing(format!("embedding cache serialization failed: {e}")))?;
        write_atomic(&cache_path, &data)
    }

    /// Get embedding for a file if cached and valid.
    pub fn get(&self, relative: &str, bytes: u64, modified: u64) -> Option<&Vec<f32>> {
        self.embeddings
            .iter()
            .find(|e| e.relative == relative && e.bytes == bytes && e.modified == modified)
            .map(|e| &e.embedding)
    }

    /// Insert or update an embedding.
    pub fn insert(&mut self, relative: String, embedding: Vec<f32>, bytes: u64, modified: u64) {
        // Remove existing entry if present
        self.embeddings.retain(|e| e.relative != relative);
        self.embeddings.push(CachedEmbedding {
            relative,
            embedding,
            modified,
            bytes,
        });
    }
}

/// Semantic embedder using ONNX Runtime with all-MiniLM-L6-v2.
pub struct SemanticEmbedder {
    session: Session,
    tokenizer: Tokenizer,
}

impl SemanticEmbedder {
    /// Create a new semantic embedder, loading the model and tokenizer.
    pub fn new() -> Result<Self> {
        // Initialize ONNX Runtime environment
        let environment = ort::init()
            .with_name("repocontext-embeddings")
            .build()
            .map_err(|e| Error::Processing(format!("ONNX Runtime init failed: {e}")))?;

        // Get model and tokenizer paths (embedded or downloaded)
        let model_path = Self::ensure_model_file()?;
        let tokenizer_path = Self::ensure_tokenizer_file()?;

        // Create session
        let session = SessionBuilder::new(&environment)
            .map_err(|e| Error::Processing(format!("SessionBuilder creation failed: {e}")))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| Error::Processing(format!("Optimization level failed: {e}")))?
            .with_intra_threads(1)
            .map_err(|e| Error::Processing(format!("Intra threads failed: {e}")))?
            .commit_from_file(model_path)
            .map_err(|e| Error::Processing(format!("ONNX model load failed: {e}")))?;

        // Load tokenizer
        let tokenizer = Tokenizer::from_file(tokenizer_path)
            .map_err(|e| Error::Processing(format!("tokenizer load failed: {e}")))?;

        Ok(Self { session, tokenizer })
    }

    /// Get or download the ONNX model file, verifying its pinned revision and checksum.
    fn ensure_model_file() -> Result<PathBuf> {
        Self::ensure_asset(
            MODEL_FILE_NAME,
            MODEL_URL,
            MODEL_SHA256,
            MODEL_SIZE,
            "model",
        )
    }

    /// Get or download the tokenizer file, verifying its pinned revision and checksum.
    fn ensure_tokenizer_file() -> Result<PathBuf> {
        Self::ensure_asset(
            TOKENIZER_FILE_NAME,
            TOKENIZER_URL,
            TOKENIZER_SHA256,
            TOKENIZER_SIZE,
            "tokenizer",
        )
    }

    fn ensure_asset(
        file_name: &str,
        url: &str,
        expected_sha256: &str,
        expected_size: u64,
        label: &str,
    ) -> Result<PathBuf> {
        let cache_dir = embedding_cache_dir();
        let asset_path = cache_dir.join(file_name);
        if asset_path.exists() {
            if verify_file_sha256(&asset_path, expected_sha256, expected_size)? {
                return Ok(asset_path);
            }
            // Corrupt or tampered cache entry: remove it and re-download from the pinned URL.
            let _ = fs::remove_file(&asset_path);
        }

        fs::create_dir_all(&cache_dir).map_err(|e| crate::error::io_error(&cache_dir, e))?;
        Self::download_asset(url, &asset_path, expected_sha256, expected_size, label)?;
        Ok(asset_path)
    }

    fn download_asset(
        url: &str,
        dest: &Path,
        expected_sha256: &str,
        expected_size: u64,
        label: &str,
    ) -> Result<()> {
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(DOWNLOAD_TIMEOUT)
            .build()
            .map_err(|e| Error::Processing(format!("download client failed ({url}): {e}")))?;
        let mut last_error = None;
        for attempt in 1..=DOWNLOAD_ATTEMPTS {
            match download_once(&client, url, dest, expected_sha256, expected_size) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let message = error.to_string();
                    let fatal = message.contains("checksum")
                        || message.contains("size mismatch")
                        || message.contains("HTTP 4");
                    last_error = Some(error);
                    if fatal || attempt == DOWNLOAD_ATTEMPTS {
                        break;
                    }
                    tracing::warn!(
                        error = %message,
                        attempt,
                        label,
                        "model asset download failed; retrying"
                    );
                    std::thread::sleep(Duration::from_millis(200 * attempt as u64));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::Processing(format!("download failed ({url}): no attempts made"))
        }))
    }

    /// Encode a single text into an embedding vector.
    pub fn embed(&mut self, text: &str) -> Result<Vec<f32>> {
        let mut embeddings = self.embed_batch(&[text])?;
        embeddings
            .pop()
            .ok_or_else(|| Error::Processing("embedding batch returned no result".into()))
    }

    /// Embed multiple texts in padded ONNX batches, preserving input order.
    pub fn embed_batch(&mut self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let mut embeddings = Vec::with_capacity(texts.len());
        for batch in texts.chunks(EMBED_BATCH_SIZE) {
            embeddings.extend(self.embed_batch_once(batch)?);
        }
        Ok(embeddings)
    }

    fn embed_batch_once(&mut self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let mut tokenized = Vec::with_capacity(texts.len());
        let mut max_len = 1usize;
        for text in texts {
            // Truncate conservatively at a UTF-8 boundary before tokenizing.
            let truncated = prefix_at_char_boundary(text, MAX_SEQ_LEN * 4);
            let encoding = self
                .tokenizer
                .encode(truncated, true)
                .map_err(|e| Error::Processing(format!("tokenization failed: {e}")))?;
            let mut ids: Vec<i64> = encoding
                .get_ids()
                .iter()
                .take(MAX_SEQ_LEN)
                .map(|&x| x as i64)
                .collect();
            let mut mask: Vec<i64> = encoding
                .get_attention_mask()
                .iter()
                .take(MAX_SEQ_LEN)
                .map(|&x| x as i64)
                .collect();
            if ids.is_empty() {
                ids.push(0);
                mask.push(0);
            }
            max_len = max_len.max(ids.len());
            tokenized.push((ids, mask));
        }

        let batch_size = tokenized.len();
        let mut input_ids = vec![0_i64; batch_size * max_len];
        let mut attention_mask = vec![0_i64; batch_size * max_len];
        for (index, (ids, mask)) in tokenized.iter().enumerate() {
            let offset = index * max_len;
            input_ids[offset..offset + ids.len()].copy_from_slice(ids);
            attention_mask[offset..offset + mask.len()].copy_from_slice(mask);
        }
        let token_type_ids = vec![0_i64; batch_size * max_len];

        let shape = [batch_size as i64, max_len as i64];
        let input_ids_tensor = Tensor::from_array((shape, input_ids))
            .map_err(|e| Error::Processing(format!("input tensor creation failed: {e}")))?;
        let attention_mask_tensor = Tensor::from_array((shape, attention_mask)).map_err(|e| {
            Error::Processing(format!("attention mask tensor creation failed: {e}"))
        })?;
        let token_type_ids_tensor = Tensor::from_array((shape, token_type_ids))
            .map_err(|e| Error::Processing(format!("token type tensor creation failed: {e}")))?;

        let outputs = self
            .session
            .run(ort::inputs![
                "input_ids" => input_ids_tensor,
                "attention_mask" => attention_mask_tensor,
                "token_type_ids" => token_type_ids_tensor,
            ])
            .map_err(|e| Error::Processing(format!("inference failed: {e}")))?;

        let (output_shape, data) = outputs["last_hidden_state"]
            .try_extract_tensor::<f32>()
            .map_err(|e| Error::Processing(format!("output extraction failed: {e}")))?;
        if output_shape.len() < 3 {
            return Err(Error::Processing(format!(
                "unexpected model output shape: {output_shape:?}"
            )));
        }
        let output_batch = output_shape[0] as usize;
        let output_seq_len = output_shape[1] as usize;
        let dim = output_shape[2] as usize;
        if output_batch != batch_size || data.len() < output_batch * output_seq_len * dim {
            return Err(Error::Processing(format!(
                "unexpected model output shape: {output_shape:?}"
            )));
        }

        let mut embeddings = Vec::with_capacity(batch_size);
        for (index, (_, mask)) in tokenized.iter().enumerate() {
            // Mean pooling: [seq_len, 384] -> [384], weighted by attention mask.
            let mut embedding = vec![0.0_f32; dim];
            let mut active_tokens = 0usize;
            for (position, &weight) in mask.iter().take(output_seq_len).enumerate() {
                if weight == 0 {
                    continue;
                }
                active_tokens += 1;
                let offset = (index * output_seq_len + position) * dim;
                for (slot, value) in embedding.iter_mut().zip(&data[offset..offset + dim]) {
                    *slot += *value;
                }
            }
            if active_tokens > 0 {
                let scale = active_tokens as f32;
                for value in &mut embedding {
                    *value /= scale;
                }
            }
            let norm = embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
            if norm.is_finite() && norm > 0.0 {
                for value in &mut embedding {
                    *value /= norm;
                }
            }
            embeddings.push(embedding);
        }
        Ok(embeddings)
    }
}

/// Global embedder instance (lazy initialization).
static EMBEDDER: Mutex<Option<Arc<RwLock<SemanticEmbedder>>>> = Mutex::new(None);

/// Get or create the global embedder instance.
fn get_embedder() -> Result<Arc<RwLock<SemanticEmbedder>>> {
    let mut guard = EMBEDDER.lock().unwrap();
    if let Some(embedder) = guard.as_ref() {
        return Ok(embedder.clone());
    }
    let embedder = Arc::new(RwLock::new(SemanticEmbedder::new()?));
    *guard = Some(embedder.clone());
    Ok(embedder)
}

/// Compute cosine similarity between two embeddings.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm_a == 0.0 || norm_b == 0.0 {
        0.0
    } else {
        dot / (norm_a * norm_b)
    }
}

/// Computes the deterministic reorder for embedded files followed by unembedded files.
///
/// `scores` contains one similarity per embedded leading file. Embedded files are sorted by
/// similarity descending with original index as tie-break; the remaining files keep their
/// original relative order after them.
fn semantic_order(total_len: usize, scores: &[f32]) -> Vec<usize> {
    let embedded = scores.len().min(total_len);
    let mut order: Vec<usize> = (0..embedded).collect();
    order.sort_by(|&a, &b| {
        scores[b]
            .partial_cmp(&scores[a])
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.cmp(&b))
    });
    order.extend(embedded..total_len);
    order
}

/// Re-rank files by semantic similarity to a query.
///
/// Only the first `max_embed` files are embedded/scored (bounding model work); all files are kept,
/// with unembedded files appended in their original order.
pub fn rerank_by_semantic_similarity(
    files: &mut Vec<crate::walker::DiscoveredFile>,
    query: &str,
    root: &Path,
    _config: &PackConfig,
    max_embed: usize,
) -> Result<()> {
    let limit = files.len().min(max_embed);
    if limit == 0 {
        return Ok(());
    }

    let embedder = get_embedder()?;
    let mut embedder = embedder
        .write()
        .map_err(|e| Error::Processing(format!("Failed to acquire embedder lock: {e}")))?;
    let query_embedding = embedder.embed(query)?;

    // Load or create embedding cache
    let mut cache = EmbeddingCache::load(root)?.unwrap_or_else(|| EmbeddingCache {
        root: root.to_path_buf(),
        created_at: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        embeddings: Vec::new(),
        version: EMBEDDING_CACHE_VERSION,
    });

    // Compute or retrieve embeddings for the bounded prefix of files. Cache hits are
    // resolved first; missing files are chunked and embedded together in padded batches.
    let mut embeddings: Vec<Option<Vec<f32>>> = vec![None; limit];
    let mut pending: Vec<(usize, String, u64, u64, Vec<String>)> = Vec::new();
    for (index, file) in files.iter().take(limit).enumerate() {
        let canonical = file
            .absolute
            .canonicalize()
            .unwrap_or_else(|_| file.absolute.clone());
        let meta = fs::metadata(&canonical).ok();
        let bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        if let Some(cached) = cache.get(&file.relative, bytes, modified) {
            embeddings[index] = Some(cached.clone());
            continue;
        }
        let content = fs::read_to_string(&canonical).unwrap_or_default();
        let chunks: Vec<String> = file_chunks(&content, MAX_FILE_CHUNKS)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if chunks.is_empty() {
            cache.insert(file.relative.clone(), Vec::new(), bytes, modified);
            embeddings[index] = Some(Vec::new());
        } else {
            pending.push((index, file.relative.clone(), bytes, modified, chunks));
        }
    }

    if !pending.is_empty() {
        let texts: Vec<&str> = pending
            .iter()
            .flat_map(|(_, _, _, _, chunks)| chunks.iter().map(String::as_str))
            .collect();
        let computed = embedder.embed_batch(&texts)?;
        drop(texts);
        let mut offset = 0usize;
        for (index, relative, bytes, modified, chunks) in pending {
            let end = offset + chunks.len();
            if end > computed.len() {
                return Err(Error::Processing(
                    "semantic batch returned fewer embeddings than requested".into(),
                ));
            }
            let embedding = average_embeddings(&computed[offset..end]);
            offset = end;
            cache.insert(relative, embedding.clone(), bytes, modified);
            embeddings[index] = Some(embedding);
        }
    }

    let mut scores = Vec::with_capacity(limit);
    for embedding in embeddings {
        let embedding = embedding.unwrap_or_default();
        scores.push(cosine_similarity(&query_embedding, &embedding));
    }

    // Drop entries for deleted/stale files before saving so caches do not grow forever.
    let pruned = cache.retain_valid(root);
    if pruned > 0 {
        tracing::debug!(pruned, "pruned stale embedding cache entries");
    }
    // Save updated cache (best-effort)
    if let Err(error) = cache.save() {
        tracing::warn!(%error, "failed to save embedding cache");
    }

    let order = semantic_order(files.len(), &scores);
    let mut reordered = Vec::with_capacity(files.len());
    for index in order {
        reordered.push(files[index].clone());
    }
    *files = reordered;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosine_similarity_identical_vectors() {
        let a = vec![1.0, 2.0, 3.0];
        let b = vec![1.0, 2.0, 3.0];
        assert!((cosine_similarity(&a, &b) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn cosine_similarity_orthogonal_vectors() {
        let a = vec![1.0, 0.0];
        let b = vec![0.0, 1.0];
        assert!((cosine_similarity(&a, &b) - 0.0).abs() < 1e-6);
    }

    #[test]
    fn cosine_similarity_opposite_vectors() {
        let a = vec![1.0, 0.0];
        let b = vec![-1.0, 0.0];
        assert!((cosine_similarity(&a, &b) - (-1.0)).abs() < 1e-6);
    }

    #[test]
    fn semantic_order_is_deterministic_preserves_ties_and_keeps_rest() {
        let order = semantic_order(5, &[0.1, 0.9, 0.9, 0.2]);
        assert_eq!(order, vec![1, 2, 3, 0, 4]);
        assert_eq!(semantic_order(3, &[]), vec![0, 1, 2]);
    }

    #[test]
    fn prefix_at_char_boundary_never_panics_on_multibyte_text() {
        let text = "áéíóúáéíóú"; // 2 bytes per char
        for max in 0..=text.len() + 2 {
            let prefix = prefix_at_char_boundary(text, max);
            assert!(prefix.len() <= max);
            assert!(text.starts_with(prefix));
        }
        assert_eq!(prefix_at_char_boundary(text, 3), "á");
        assert_eq!(prefix_at_char_boundary("short", 10), "short");
    }

    #[test]
    fn file_chunks_selects_evenly_spaced_bounded_windows() {
        let mut content = String::new();
        for index in 0..200 {
            content.push_str(&format!("line {index:03} value = {index};\n"));
        }
        let chunks = file_chunks(&content, 3);
        assert_eq!(chunks.len(), 3);
        assert!(chunks[0].starts_with("line 000"));
        assert!(chunks.iter().all(|chunk| chunk.len() <= MAX_CHUNK_BYTES));
        assert!(chunks.iter().all(|chunk| content.contains(*chunk)));
        assert_ne!(chunks[0], chunks[1]);
        assert_ne!(chunks[1], chunks[2]);
        assert_eq!(file_chunks(&content, 1).len(), 1);
        assert!(file_chunks("", 3).is_empty());
    }

    #[test]
    fn average_embeddings_normalizes_mean_and_handles_empty() {
        let averaged = average_embeddings(&[vec![1.0, 0.0], vec![0.0, 1.0]]);
        assert!((averaged[0] - 0.707_106_77).abs() < 1e-5);
        assert!((averaged[1] - 0.707_106_77).abs() < 1e-5);
        assert!(average_embeddings(&[]).is_empty());
        assert!(average_embeddings(&[Vec::new()]).is_empty());
    }

    #[test]
    fn embedding_cache_ignores_entries_from_older_versions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let cache_dir = root.join("embedding-cache");
        let mut cache = EmbeddingCache {
            root: root.to_path_buf(),
            created_at: 0,
            embeddings: Vec::new(),
            version: EMBEDDING_CACHE_VERSION - 1,
        };
        cache.insert("test.rs".to_string(), vec![1.0], 10, 20);
        cache.save_to_dir(&cache_dir).unwrap();
        assert!(
            EmbeddingCache::load_from_dir(root, &cache_dir)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn embedding_cache_roundtrip_uses_injected_cache_dir() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let cache_dir = root.join("embedding-cache");

        let mut cache = EmbeddingCache {
            root: root.to_path_buf(),
            created_at: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            embeddings: vec![],
            version: EMBEDDING_CACHE_VERSION,
        };

        cache.insert("test.rs".to_string(), vec![0.1, 0.2, 0.3], 100, 12345);
        cache.save_to_dir(&cache_dir).unwrap();

        let loaded = EmbeddingCache::load_from_dir(root, &cache_dir)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.embeddings.len(), 1);
        assert_eq!(
            loaded.get("test.rs", 100, 12345),
            Some(&vec![0.1, 0.2, 0.3])
        );
        assert_eq!(loaded.get("test.rs", 101, 12345), None); // different bytes
        assert_eq!(loaded.get("test.rs", 100, 12346), None); // different modified
    }

    #[test]
    fn retain_valid_drops_deleted_changed_and_unsafe_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let live = root.join("live.rs");
        fs::write(&live, b"live").unwrap();
        let metadata = fs::metadata(&live).unwrap();
        let modified = metadata
            .modified()
            .unwrap()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let mut cache = EmbeddingCache {
            root: root.to_path_buf(),
            created_at: 0,
            embeddings: Vec::new(),
            version: EMBEDDING_CACHE_VERSION,
        };
        cache.insert("live.rs".to_string(), vec![1.0], metadata.len(), modified);
        assert_eq!(cache.retain_valid(root), 0);
        assert_eq!(cache.embeddings.len(), 1);

        // Changed content invalidates the entry.
        fs::write(&live, b"changed").unwrap();
        assert_eq!(cache.retain_valid(root), 1);
        assert!(cache.embeddings.is_empty());

        // Deleted file and traversal paths are also dropped.
        cache.embeddings = vec![
            CachedEmbedding {
                relative: "gone.rs".into(),
                bytes: 1,
                modified: 0,
                embedding: vec![1.0],
            },
            CachedEmbedding {
                relative: "../escape.rs".into(),
                bytes: 1,
                modified: 0,
                embedding: vec![1.0],
            },
        ];
        assert_eq!(cache.retain_valid(root), 2);
    }

    #[test]
    fn enforce_embedding_cache_quota_evicts_oldest_and_removes_orphans() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let make_repo = |name: &str, used: u64| {
            let dir = base.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("embeddings.json"), vec![b'x'; 100]).unwrap();
            fs::write(used_marker_path(&dir), used.to_string()).unwrap();
            dir
        };
        let oldest = make_repo("oldest", 10);
        let middle = make_repo("middle", 20);
        let newest = make_repo("newest", 30);
        let orphan = base.join("orphan");
        fs::create_dir_all(&orphan).unwrap();
        fs::write(orphan.join("scratch.bin"), vec![b'y'; 50]).unwrap();

        // 300-byte cache over a 200-byte quota: oldest repo and orphan are removed.
        let freed = enforce_embedding_cache_quota_in(base, 200, None).unwrap();
        assert_eq!(freed, 150);
        assert!(!oldest.exists());
        assert!(!orphan.exists());
        assert!(middle.exists());
        assert!(newest.exists());

        // The kept repository survives even if it is the oldest: the newer one is evicted.
        let freed = enforce_embedding_cache_quota_in(base, 100, Some(&middle)).unwrap();
        assert_eq!(freed, 100);
        assert!(middle.exists());
        assert!(!newest.exists());
    }

    #[test]
    fn cache_stats_and_clear_report_repo_and_model_assets() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        let repo = base.join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join("embeddings.json"), b"12345").unwrap();
        fs::write(base.join(MODEL_FILE_NAME), b"model").unwrap();
        fs::write(base.join(TOKENIZER_FILE_NAME), b"tok").unwrap();
        fs::create_dir_all(base.join("orphan")).unwrap();

        let stats = embedding_cache_stats_in(base).unwrap();
        assert_eq!(stats.repo_count, 1);
        assert_eq!(stats.total_bytes, 5);
        assert_eq!(stats.model_assets_bytes, 8);

        // Clearing removes everything including model assets and orphans.
        let removed = clear_embedding_cache_in(base).unwrap();
        assert_eq!(removed.repo_count, 1);
        assert_eq!(fs::read_dir(base).unwrap().count(), 0);
    }

    fn serve_responses(responses: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::Write as _;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                stream.write_all(&response).unwrap();
                let _ = stream.flush();
            }
        });
        (format!("http://{address}/asset"), handle)
    }

    fn http_ok(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn verify_file_sha256_checks_size_and_digest() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("asset.bin");
        fs::write(&path, b"hello world").unwrap();
        let digest = Sha256::digest(b"hello world");
        let expected = hex_digest(&digest);
        assert!(verify_file_sha256(&path, &expected, 11).unwrap());
        assert!(!verify_file_sha256(&path, &expected, 12).unwrap());
        assert!(!verify_file_sha256(&path, &"0".repeat(64), 11).unwrap());
    }

    #[test]
    fn download_once_streams_to_atomic_file_and_verifies_checksum() {
        let body = b"streamed model asset bytes";
        let expected = hex_digest(&Sha256::digest(body));
        let (url, handle) = serve_responses(vec![http_ok(body)]);
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("model.bin");
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        download_once(&client, &url, &dest, &expected, body.len() as u64).unwrap();
        handle.join().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
        assert!(verify_file_sha256(&dest, &expected, body.len() as u64).unwrap());
    }

    #[test]
    fn download_asset_retries_transient_http_failures() {
        let body = b"retry works";
        let expected = hex_digest(&Sha256::digest(body));
        let server_error =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let (url, handle) = serve_responses(vec![server_error, http_ok(body)]);
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("model.bin");
        SemanticEmbedder::download_asset(&url, &dest, &expected, body.len() as u64, "test")
            .unwrap();
        handle.join().unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
    }

    #[test]
    fn download_once_rejects_checksum_mismatch_and_cleans_temp_file() {
        let body = b"tampered bytes";
        let (url, handle) = serve_responses(vec![http_ok(body)]);
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("model.bin");
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let error =
            download_once(&client, &url, &dest, &"0".repeat(64), body.len() as u64).unwrap_err();
        handle.join().unwrap();
        assert!(error.to_string().contains("checksum"));
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }
}

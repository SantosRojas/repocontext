//! Semantic embeddings for relevance ranking using ONNX Runtime.
//!
//! Uses the `all-MiniLM-L6-v2` model (~90 MB ONNX, 384-dim embeddings) via ONNX Runtime.
//! Embeddings are cached per-file with mtime/size-based invalidation.

use std::{
    cmp::Ordering,
    fs,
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
use tokenizers::Tokenizer;

/// Model file name.
const MODEL_FILE_NAME: &str = "all-MiniLM-L6-v2.onnx";

/// Tokenizer file name.
const TOKENIZER_FILE_NAME: &str = "tokenizer.json";

/// Maximum sequence length for the model.
const MAX_SEQ_LEN: usize = 256;

/// Maximum number of bytes taken from a file as a representative sample.
const MAX_FILE_SAMPLE_BYTES: usize = 8192;

/// Timeout for the initial connection while downloading model assets.
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for completing a model asset download (~90 MB model on slow links).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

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

/// Computes a stable hash for a repository root path to use as cache directory name.
fn repo_cache_key(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let path_str = canonical.to_string_lossy();
    let mut hasher = Hasher::new();
    hasher.update(path_str.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Gets the embedding cache directory for a repository root.
fn repo_embedding_cache_dir(root: &Path) -> PathBuf {
    embedding_cache_dir().join(repo_cache_key(root))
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
}

impl EmbeddingCache {
    /// Load the embedding cache from the repository's cross-session cache directory.
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let cache_dir = repo_embedding_cache_dir(root);
        Self::load_from_dir(root, &cache_dir)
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

    /// Save the embedding cache to the cross-session cache directory.
    pub fn save(&self) -> Result<()> {
        let cache_dir = repo_embedding_cache_dir(&self.root);
        self.save_to_dir(&cache_dir)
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

    /// Get or download the ONNX model file.
    fn ensure_model_file() -> Result<PathBuf> {
        let cache_dir = embedding_cache_dir();
        let model_path = cache_dir.join(MODEL_FILE_NAME);
        if model_path.exists() {
            return Ok(model_path);
        }

        fs::create_dir_all(&cache_dir).map_err(|e| crate::error::io_error(&cache_dir, e))?;

        // Download model from Hugging Face (~90 MB)
        let url = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/onnx/model.onnx";
        Self::download_file(url, &model_path)?;
        Ok(model_path)
    }

    /// Get or download the tokenizer file.
    fn ensure_tokenizer_file() -> Result<PathBuf> {
        let cache_dir = embedding_cache_dir();
        let tokenizer_path = cache_dir.join(TOKENIZER_FILE_NAME);
        if tokenizer_path.exists() {
            return Ok(tokenizer_path);
        }

        fs::create_dir_all(&cache_dir).map_err(|e| crate::error::io_error(&cache_dir, e))?;

        // Download tokenizer from Hugging Face (~466 KB)
        let url = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main/tokenizer.json";
        Self::download_file(url, &tokenizer_path)?;
        Ok(tokenizer_path)
    }

    /// Download a file from a URL with connect/overall timeouts and atomic write.
    fn download_file(url: &str, dest: &Path) -> Result<()> {
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(DOWNLOAD_TIMEOUT)
            .build()
            .map_err(|e| Error::Processing(format!("download client failed ({url}): {e}")))?;
        let response = client
            .get(url)
            .send()
            .map_err(|e| Error::Processing(format!("download failed ({url}): {e}")))?;
        if !response.status().is_success() {
            return Err(Error::Processing(format!(
                "download failed ({url}): HTTP {}",
                response.status()
            )));
        }
        let bytes = response
            .bytes()
            .map_err(|e| Error::Processing(format!("read response failed ({url}): {e}")))?;
        write_atomic(dest, &bytes)
    }

    /// Encode a single text into an embedding vector.
    pub fn embed(&mut self, text: &str) -> Result<Vec<f32>> {
        // Truncate text conservatively at a UTF-8 boundary before tokenizing.
        let truncated = prefix_at_char_boundary(text, MAX_SEQ_LEN * 4);

        // Tokenize
        let encoding = self
            .tokenizer
            .encode(truncated, true)
            .map_err(|e| Error::Processing(format!("tokenization failed: {e}")))?;

        let input_ids = encoding.get_ids();
        let attention_mask = encoding.get_attention_mask();

        // Truncate to max sequence length
        let seq_len = input_ids.len().min(MAX_SEQ_LEN);
        let input_ids: Vec<i64> = input_ids[..seq_len].iter().map(|&x| x as i64).collect();
        let attention_mask: Vec<i64> = attention_mask[..seq_len]
            .iter()
            .map(|&x| x as i64)
            .collect();
        let token_type_ids = vec![0i64; seq_len];

        // Create input tensors with the actual sequence length (no padding needed).
        let shape = [1, seq_len as i64];
        let input_ids_tensor = Tensor::from_array((shape, input_ids))
            .map_err(|e| Error::Processing(format!("input tensor creation failed: {e}")))?;
        let attention_mask_tensor =
            Tensor::from_array((shape, attention_mask.clone())).map_err(|e| {
                Error::Processing(format!("attention mask tensor creation failed: {e}"))
            })?;
        let token_type_ids_tensor = Tensor::from_array((shape, token_type_ids))
            .map_err(|e| Error::Processing(format!("token type tensor creation failed: {e}")))?;

        // Run inference
        let outputs = self
            .session
            .run(ort::inputs![
                "input_ids" => input_ids_tensor,
                "attention_mask" => attention_mask_tensor,
                "token_type_ids" => token_type_ids_tensor,
            ])
            .map_err(|e| Error::Processing(format!("inference failed: {e}")))?;

        // Extract embedding (mean pooling over sequence length)
        let (shape, data) = outputs["last_hidden_state"]
            .try_extract_tensor::<f32>()
            .map_err(|e| Error::Processing(format!("output extraction failed: {e}")))?;

        if shape.len() < 3 {
            return Err(Error::Processing(format!(
                "unexpected model output shape: {shape:?}"
            )));
        }

        // Mean pooling: [1, seq_len, 384] -> [384], weighted by attention mask.
        let output_seq_len = shape[1] as usize;
        let dim = shape[2] as usize;

        let mut embedding = vec![0.0f32; dim];
        let mut active_tokens = 0usize;
        for (i, &mask) in attention_mask.iter().take(output_seq_len).enumerate() {
            if mask == 0 {
                continue;
            }
            active_tokens += 1;
            let offset = i * dim;
            for (j, val) in embedding.iter_mut().enumerate() {
                *val += data[offset + j];
            }
        }
        if active_tokens == 0 {
            return Ok(embedding);
        }
        for val in &mut embedding {
            *val /= active_tokens as f32;
        }

        // L2 normalize
        let norm: f32 = embedding.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for x in &mut embedding {
                *x /= norm;
            }
        }

        Ok(embedding)
    }

    /// Embed multiple texts in batch.
    pub fn embed_batch(&mut self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        texts.iter().map(|t| self.embed(t)).collect()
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
    });

    // Compute or retrieve embeddings for the bounded prefix of files
    let mut scores = Vec::with_capacity(limit);
    for file in files.iter().take(limit) {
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

        let embedding = if let Some(cached) = cache.get(&file.relative, bytes, modified) {
            cached.clone()
        } else {
            // Read file content and embed a representative UTF-8-safe sample
            let content = fs::read_to_string(&canonical).unwrap_or_default();
            let sample = prefix_at_char_boundary(&content, MAX_FILE_SAMPLE_BYTES);
            let embedding = embedder.embed(sample)?;
            cache.insert(file.relative.clone(), embedding.clone(), bytes, modified);
            embedding
        };

        scores.push(cosine_similarity(&query_embedding, &embedding));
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
}

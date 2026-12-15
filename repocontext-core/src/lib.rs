//! Domain layer for repository discovery, safe inspection and LLM context generation.
//! This crate intentionally has no dependency on CLI or MCP transports.

#![forbid(unsafe_code)]
#![warn(clippy::all)]

mod compress;
mod config;
mod embeddings;
mod error;
mod format;
mod git;
mod index;
mod index_search;
mod inspect;
mod model;
mod security;
mod tokens;
mod walker;

pub use compress::extract_symbols_outline;
pub use config::{ProjectConfig, load_project_config, write_default_config};
pub use embeddings::{
    EmbeddingCache, EmbeddingCacheStats, SemanticEmbedder, clear_embedding_cache,
    cosine_similarity, embedding_cache_dir, embedding_cache_quota_bytes, embedding_cache_stats,
    enforce_embedding_cache_quota, rerank_by_semantic_similarity, verify_file_sha256,
};
pub use error::{Error, ErrorCode, Result};
pub use git::{
    GitCacheStats, RepoSource, ResolvedRepository, changed_files_since,
    changed_files_since_with_options, clear_git_cache, enforce_git_cache_quota, git_cache_dir,
    git_cache_quota_bytes, git_cache_stats, resolve_source,
};
pub use index::{
    FileIndex, IndexedFile, build_index, get_files_with_cross_session_index, get_files_with_index,
};
pub use inspect::{
    audit_repository, audit_repository_with_overrides, diff_repository, get_project_tree,
    get_project_tree_with_overrides, list_repository_files, outline_file, outline_repo_file,
    outline_repository, pack_repository, pack_repository_dry_run,
    pack_repository_split_with_metric, pack_repository_split_with_overrides,
    pack_repository_with_overrides, read_file_range, read_filtered_file, read_repo_file,
    read_repo_file_range, read_repo_files_batch, relativize_to_root, search_repository,
};
pub use model::{
    AuditReport, BatchFileItem, BatchFileRequest, BatchReadResult, DiffFileEntry, DiffResult,
    DryRunResult, FileAudit, FileEntry, FileList, FileSlice, OmittedFile, OutlineBatchResult,
    OutputFormat, PackChunk, PackConfig, PackMode, PackOverrides, PackReport, PackResult,
    ProjectTree, RepositoryMetadata, SearchFileCount, SearchMatch, SearchMode, SearchOptions,
    SearchResult, SplitMetric, SplitPackResult, SymbolEntry, SymbolOutline,
};
pub use tokens::is_exact_tokenizer;

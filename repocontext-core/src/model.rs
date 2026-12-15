use camino::Utf8PathBuf;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackMode {
    #[default]
    Full,
    Compressed,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    #[default]
    Xml,
    Markdown,
    Text,
    Json,
    Jsonl,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PackConfig {
    pub mode: PackMode,
    pub format: OutputFormat,
    pub max_tokens: Option<usize>,
    /// Optional budget for the fully rendered document (content plus tree and markup).
    pub max_rendered_tokens: Option<usize>,
    /// When true, exceeding `max_tokens`/`max_rendered_tokens` is an error instead of a warning.
    pub fail_over_budget: bool,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: usize,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub include_ignored: bool,
    pub redact_secrets: bool,
    pub include_tree: bool,
    pub model: String,
    /// Omit `analyzed_at` so byte-identical inputs produce byte-identical output.
    pub deterministic: bool,
    /// Only include files changed since this Git revision (local or remote checkout).
    pub changed_since: Option<String>,
    /// Ask Git to detect renames in `--changed-since` (disabled by default).
    pub find_renames: bool,
    /// Include lockfiles (Cargo.lock, package-lock.json, etc.). Excluded by default to save tokens.
    pub include_lockfiles: bool,
    /// Optional metadata focus (path words, crate/module names) used to rank files.
    pub focus: Option<String>,
    /// Download and include Git LFS file content (requires `git-lfs` installed). Disabled by default.
    pub include_lfs: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    pub semantic: bool,
}

impl Default for PackConfig {
    fn default() -> Self {
        Self {
            mode: PackMode::Full,
            format: OutputFormat::Xml,
            max_tokens: None,
            max_rendered_tokens: None,
            fail_over_budget: false,
            max_file_bytes: 1024 * 1024,
            max_total_bytes: 128 * 1024 * 1024,
            max_files: 20_000,
            include_patterns: Vec::new(),
            exclude_patterns: Vec::new(),
            include_ignored: false,
            redact_secrets: true,
            include_tree: true,
            model: "cl100k_base".to_owned(),
            deterministic: false,
            changed_since: None,
            find_renames: false,
            include_lockfiles: false,
            focus: None,
            include_lfs: false,
            semantic: false,
        }
    }
}

/// Explicit operator-supplied overrides (from CLI flags or MCP arguments).
///
/// Unlike `PackConfig`, every field is optional so `repocontext.toml` defaults
/// apply only when the operator did not pass an explicit value — allowing, for
/// example, `--mode full` to cleanly override `mode = "compressed"` in
/// `repocontext.toml` while still preventing untrusted project configs from
/// raising resource limits or disabling security controls.
#[derive(Debug, Clone, Default)]
pub struct PackOverrides {
    pub mode: Option<PackMode>,
    pub format: Option<OutputFormat>,
    pub max_tokens: Option<usize>,
    pub max_rendered_tokens: Option<usize>,
    pub fail_over_budget: Option<bool>,
    pub max_file_bytes: Option<u64>,
    pub max_total_bytes: Option<u64>,
    pub max_files: Option<usize>,
    pub include_patterns: Option<Vec<String>>,
    pub exclude_patterns: Option<Vec<String>>,
    pub include_ignored: Option<bool>,
    pub redact_secrets: Option<bool>,
    pub include_tree: Option<bool>,
    pub model: Option<String>,
    pub deterministic: Option<bool>,
    pub changed_since: Option<String>,
    pub find_renames: Option<bool>,
    pub include_lockfiles: Option<bool>,
    /// Optional metadata focus (path words, crate/module names) used to rank files.
    pub focus: Option<String>,
    /// Download and include Git LFS file content (requires `git-lfs` installed).
    pub include_lfs: Option<bool>,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    pub semantic: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryMetadata {
    pub name: String,
    pub source: String,
    pub revision: Option<String>,
    pub commit: Option<String>,
    pub branch: Option<String>,
    pub analyzed_at: String,
    pub mode: PackMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAudit {
    pub path: Utf8PathBuf,
    pub bytes: u64,
    pub lines: usize,
    pub tokens: usize,
    pub language: String,
}

/// A file that was discovered but not included, with the reason it was dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OmittedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackReport {
    pub included_files: usize,
    pub omitted_files: usize,
    pub redacted_files: usize,
    pub binary_files: usize,
    pub oversized_files: usize,
    pub total_bytes: u64,
    pub estimated_tokens: usize,
    /// Actual token count of the full rendered pack document (including tree and wrapper markup).
    #[serde(default)]
    pub rendered_tokens: usize,
    /// Effective tokenizer profile used for the counts in this report.
    #[serde(default)]
    pub model: String,
    /// Bounded list of omitted paths with the reason each was excluded.
    #[serde(default)]
    pub omitted: Vec<OmittedFile>,
    /// True when `omitted` hit its 512-entry cap and more paths were dropped.
    #[serde(default)]
    pub omitted_truncated: bool,
    pub files: Vec<FileAudit>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackResult {
    pub content: String,
    pub report: PackReport,
    pub metadata: RepositoryMetadata,
}

/// One self-contained chunk produced by `pack_repository_split_with_overrides`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackChunk {
    /// 1-based part number.
    pub index: usize,
    pub total: usize,
    pub content: String,
    pub included_files: usize,
    pub estimated_tokens: usize,
    /// Actual token count of this rendered chunk (including tree and markup overhead).
    #[serde(default)]
    pub rendered_tokens: usize,
    pub total_bytes: u64,
    pub files: Vec<String>,
}

/// Metric used to decide chunk boundaries when splitting a pack.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SplitMetric {
    /// Split by content tokens (fast; ignores tree/markup overhead).
    #[default]
    Content,
    /// Split by the token count of the fully rendered chunk (accurate, slower).
    Rendered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitPackResult {
    pub chunks: Vec<PackChunk>,
    pub report: PackReport,
    pub metadata: RepositoryMetadata,
}

/// Result of a dry-run pack operation: the report with selected/omitted files
/// and optional selection reasons for each included file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunResult {
    pub metadata: RepositoryMetadata,
    pub report: PackReport,
    /// Selection reasons for each included file, in the same order as `report.files`.
    /// Only populated when `explain` is true.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selection_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub repository: RepositoryMetadata,
    pub totals: PackReport,
    pub by_language: Vec<(String, usize, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectTree {
    pub repository: RepositoryMetadata,
    pub tree: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub languages: Vec<(String, usize)>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    #[default]
    Content,
    FilesWithMatches,
    Count,
}

/// Options for a repository-wide text search.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOptions {
    pub query: String,
    #[serde(default)]
    pub is_regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_search_max_results")]
    pub max_results: usize,
    #[serde(default)]
    pub mode: SearchMode,
    #[serde(default)]
    pub context_lines: usize,
    #[serde(default)]
    pub offset: usize,
    /// Stop scanning after this many file bytes (capped by `max_total_bytes`).
    #[serde(default)]
    pub max_scanned_bytes: Option<u64>,
    /// Stop scanning after this many milliseconds (checked between file batches).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Use the optional on-disk file index instead of walking the repository first.
    #[serde(default)]
    pub use_index: bool,
    /// Use the cross-session cache index (persisted in user cache dir) for faster repeated scans.
    #[serde(default)]
    pub use_cross_session_index: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    #[serde(default)]
    pub semantic: bool,
}

fn default_search_max_results() -> usize {
    100
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            is_regex: false,
            case_sensitive: false,
            max_results: default_search_max_results(),
            mode: SearchMode::Content,
            context_lines: 0,
            offset: 0,
            max_scanned_bytes: None,
            timeout_ms: None,
            use_index: false,
            use_cross_session_index: false,
            semantic: false,
        }
    }
}

/// One matching line returned by `search_repository`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: String,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column (in characters) of the first match.
    pub column: usize,
    /// Redacted line content, clipped for transport.
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before_context: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after_context: Vec<String>,
}

/// Per-file match summary returned for `FilesWithMatches` / `Count` search modes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchFileCount {
    pub path: String,
    pub matches: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub repository: RepositoryMetadata,
    pub query: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    #[serde(default)]
    pub mode: SearchMode,
    #[serde(default)]
    pub offset: usize,
    pub matches: Vec<SearchMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_counts: Vec<SearchFileCount>,
    #[serde(default)]
    pub total_matches: usize,
    pub truncated: bool,
    /// True when the scan stopped early because of a byte or time budget.
    #[serde(default)]
    pub scan_limited: bool,
    /// Approximate bytes of file content considered before stopping.
    #[serde(default)]
    pub bytes_scanned: u64,
    /// True when an on-disk index (file list or inverted search index) was used.
    #[serde(default)]
    pub index_used: bool,
    /// True when the inverted search index narrowed the candidate file set.
    #[serde(default)]
    pub index_prefiltered: bool,
    pub files_scanned: usize,
    pub files_matched: usize,
    pub warnings: Vec<String>,
}

/// A file discovered in the repository, without its content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub bytes: u64,
    pub language: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileList {
    pub repository: RepositoryMetadata,
    pub files: Vec<FileEntry>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

/// A contiguous line range from a single file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSlice {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub content: String,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_start_line: Option<usize>,
}

/// A structured symbol declaration with 1-based line coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymbolEntry {
    pub signature: String,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolOutline {
    pub path: String,
    pub language: String,
    pub symbols: Vec<String>,
    #[serde(default)]
    pub items: Vec<SymbolEntry>,
    pub parser_used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineBatchResult {
    pub repository: RepositoryMetadata,
    pub files: Vec<SymbolOutline>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFileRequest {
    pub path: String,
    #[serde(default)]
    pub start_line: Option<usize>,
    #[serde(default)]
    pub end_line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchFileItem {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReadResult {
    pub repository: RepositoryMetadata,
    pub files: Vec<BatchFileItem>,
    pub total_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffFileEntry {
    pub status: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffResult {
    pub repository: RepositoryMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    pub files: Vec<DiffFileEntry>,
    pub patch: String,
    pub truncated: bool,
    pub redacted: bool,
    pub warnings: Vec<String>,
}

//! CLI entry point.

#![forbid(unsafe_code)]
#![warn(clippy::all)]

use std::{
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use repocontext_core::{
    OutputFormat, PackMode, PackOverrides, PackReport, SearchMode, SearchOptions, SplitMetric,
    audit_repository_with_overrides, clear_embedding_cache, clear_git_cache, diff_repository,
    embedding_cache_stats, enforce_embedding_cache_quota, enforce_git_cache_quota,
    get_project_tree_with_overrides, git_cache_stats, is_exact_tokenizer, list_repository_files,
    outline_file, outline_repository, pack_repository_dry_run, pack_repository_split_with_metric,
    pack_repository_with_overrides, read_file_range, read_filtered_file, relativize_to_root,
    search_repository, write_default_config,
};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

mod guide;

#[derive(Debug, Parser)]
#[command(
    name = "repocontext",
    version,
    about = "Repository context engine for LLMs and coding agents",
    long_about = "Build safe, budgeted context from a local or remote Git repository.\n\n\
repocontext filters, redacts, ranks and packages repository content so that an LLM or a\n\
coding agent can work with it inside a limited context window.",
    after_help = guide::QUICK_START,
    after_long_help = guide::QUICK_START
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Pack a local directory or remote Git repository.
    #[command(after_help = guide::PACK_EXAMPLES)]
    Pack(PackArgs),
    /// Print a filtered repository tree and lightweight statistics.
    #[command(after_help = guide::TREE_EXAMPLES)]
    Tree(TreeArgs),
    /// Audit token usage by file and language.
    #[command(after_help = guide::AUDIT_EXAMPLES)]
    Audit(AuditArgs),
    /// Extract symbols from one local file or directory.
    #[command(after_help = guide::OUTLINE_EXAMPLES)]
    Outline {
        /// File or directory to inspect.
        path: PathBuf,
        /// Optional repository root (used to load repocontext.toml secret patterns and enforce containment).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Maximum file size in bytes (default 1 MiB; hard cap 10 MiB).
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
    },
    /// Read a local file safely and redact secrets.
    #[command(after_help = guide::READ_EXAMPLES)]
    Read {
        /// Repository root that bounds the file access (inferred from file path if omitted).
        #[arg(long)]
        root: Option<PathBuf>,
        /// File to read (relative to the root, or absolute inside it).
        path: PathBuf,
        /// Maximum file size in bytes (default 1 MiB; hard cap 10 MiB).
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
        /// Do not redact detected secrets (not recommended).
        #[arg(long)]
        no_redact: bool,
    },
    /// Search repository text and print redacted matching lines.
    #[command(after_help = guide::SEARCH_EXAMPLES)]
    Search(SearchArgs),
    /// List discovered repository files without their content.
    #[command(after_help = guide::LIST_EXAMPLES)]
    List(ListArgs),
    /// Read a bounded line range from a local file.
    #[command(after_help = guide::READ_RANGE_EXAMPLES)]
    ReadRange {
        /// Repository root that bounds the file access (inferred from file path if omitted).
        #[arg(long)]
        root: Option<PathBuf>,
        /// File to read (relative to the root, or absolute inside it).
        path: PathBuf,
        /// First line to return (1-based).
        #[arg(long, default_value_t = 1)]
        start_line: usize,
        /// Last line to return (inclusive).
        #[arg(long)]
        end_line: usize,
        /// Maximum file size in bytes (default 1 MiB; hard cap 10 MiB).
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
    },
    /// Show changed files and a redacted unified Git diff.
    #[command(after_help = guide::DIFF_EXAMPLES)]
    Diff(DiffArgs),
    /// Create a starter repocontext.toml without overwriting existing files.
    #[command(after_help = guide::INIT_EXAMPLES)]
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Print practical, copy-paste recipes for the most common tasks.
    #[command(after_help = guide::GUIDE_EXAMPLES)]
    Guide {
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
    /// Inspect or clean cached Git mirrors, embedding vectors and model assets.
    #[command(after_help = guide::CACHE_EXAMPLES)]
    Cache(CacheArgs),
    /// Diagnose git, model, caches, and configuration.
    #[command(after_help = guide::DOCTOR_EXAMPLES)]
    Doctor {
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
    /// Start the MCP server (stdio by default).
    #[command(after_help = guide::MCP_EXAMPLES)]
    Mcp(McpArgs),
}

#[derive(Debug, Clone, Args)]
struct SourceArgs {
    /// Local directory, HTTPS Git URL or SSH Git URL.
    source: String,
    /// Remote branch, tag or commit.
    #[arg(long = "ref")]
    revision: Option<String>,
}

#[derive(Debug, Args)]
struct PackArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Output file. If omitted, the generated context is written to stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Write to stdout (the default when --output is absent).
    #[arg(long, conflicts_with_all = ["output", "clipboard"])]
    stdout: bool,
    /// Output format (overrides repocontext.toml when passed).
    #[arg(long, value_enum)]
    format: Option<FormatArg>,
    /// Emit JSON output (same as --format json).
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Pack full source or an AST-based symbol skeleton (overrides repocontext.toml when passed).
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,
    /// Token budget for the included file content (content tokens, without wrapper/tree markup).
    #[arg(long)]
    max_tokens: Option<usize>,
    /// Budget for the fully rendered document (content plus tree and markup).
    #[arg(long)]
    max_rendered_tokens: Option<usize>,
    /// Fail instead of warning when the rendered document exceeds --max-rendered-tokens.
    #[arg(long, requires = "max_rendered_tokens")]
    fail_over_budget: bool,
    /// Maximum size for any one file (default 1 MiB; hard maximum 100 MiB).
    #[arg(long)]
    max_file_bytes: Option<u64>,
    /// Aggregate byte budget for files read into memory (default 128 MiB; hard maximum 2 GiB).
    #[arg(long)]
    max_total_bytes: Option<u64>,
    /// Maximum number of discovered files (default 20,000; hard maximum 1,000,000).
    #[arg(long)]
    max_files: Option<usize>,
    /// Print the N largest files by token count to stderr.
    #[arg(long, default_value_t = 10)]
    top_files: usize,
    /// Disable Git ignore rules (requires explicit opt-in).
    #[arg(long)]
    include_ignored: bool,
    /// Glob patterns to include (repeatable).
    #[arg(long = "include")]
    include_patterns: Vec<String>,
    /// Glob patterns to exclude (repeatable).
    #[arg(long = "exclude")]
    exclude_patterns: Vec<String>,
    /// Do not redact detected secrets (not recommended).
    #[arg(long)]
    no_redact: bool,
    /// Omit the directory tree header from generated context.
    #[arg(long)]
    no_tree: bool,
    /// Suppress summary and top-files diagnostics on stderr.
    #[arg(short, long)]
    quiet: bool,
    /// Tokenizer profile: cl100k_base, o200k_base, o200k_harmony, p50k_base or a model label.
    #[arg(long)]
    tokenizer: Option<String>,
    /// Omit analyzed_at so identical inputs produce byte-identical output.
    #[arg(long)]
    deterministic: bool,
    /// Only pack files changed since this Git revision (untracked files included).
    #[arg(long)]
    changed_since: Option<String>,
    /// Ask Git to detect renames in --changed-since (disabled by default).
    #[arg(long, requires = "changed_since")]
    find_renames: bool,
    /// Include lockfiles (Cargo.lock, package-lock.json, etc.). Excluded by default.
    #[arg(long)]
    include_lockfiles: bool,
    /// Focus keywords (path words, crate/module names) to boost relevance ranking.
    #[arg(long)]
    focus: Option<String>,
    /// Download and include Git LFS file content (requires git-lfs installed). Disabled by default.
    #[arg(long)]
    include_lfs: bool,
    /// Use the cross-session cache index (persisted in user cache dir) for faster repeated scans.
    #[arg(long)]
    use_cross_session_index: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    #[arg(long)]
    semantic: bool,
    /// Show which files would be selected and their token costs without generating the document.
    #[arg(long)]
    dry_run: bool,
    /// Include selection reason (heuristic rank, semantic score, etc.) for each file in --dry-run output.
    #[arg(long, requires = "dry_run")]
    explain: bool,
    /// Split output across multiple files on file boundaries, up to N content tokens per part (requires --output).
    #[arg(
        long,
        alias = "split-tokens",
        value_name = "TOKENS",
        requires = "output",
        conflicts_with_all = ["stdout", "clipboard"]
    )]
    split_output: Option<usize>,
    /// Metric used to decide --split-output boundaries (default: content).
    #[arg(long, value_enum, requires = "split_output")]
    split_by: Option<SplitByArg>,
    /// Copy the result to the system clipboard (requires feature `clipboard`).
    #[arg(long, conflicts_with_all = ["output", "stdout"])]
    clipboard: bool,
}

#[derive(Debug, Args)]
struct TreeArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Disable Git ignore rules (requires explicit opt-in).
    #[arg(long)]
    include_ignored: bool,
    /// Glob patterns to include (repeatable).
    #[arg(long = "include")]
    include_patterns: Vec<String>,
    /// Glob patterns to exclude (repeatable).
    #[arg(long = "exclude")]
    exclude_patterns: Vec<String>,
    /// Maximum number of discovered files (default 20,000; hard maximum 1,000,000).
    #[arg(long)]
    max_files: Option<usize>,
    /// Omit analyzed_at so identical inputs produce byte-identical output.
    #[arg(long)]
    deterministic: bool,
    /// Filter tree to files changed since this Git revision.
    #[arg(long)]
    changed_since: Option<String>,
    /// Focus keywords (path words, crate/module names) to boost relevance ranking.
    #[arg(long)]
    focus: Option<String>,
    /// Download and include Git LFS file content (requires git-lfs installed). Disabled by default.
    #[arg(long)]
    include_lfs: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    #[arg(long)]
    semantic: bool,
    /// Emit JSON instead of plain text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AuditArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Output format: json (default) or table.
    #[arg(long, value_enum, default_value_t = AuditFormatArg::Json)]
    format: AuditFormatArg,
    /// Emit JSON output (same as --format json).
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Audit full source or AST-compressed skeletons.
    #[arg(long, value_enum)]
    mode: Option<ModeArg>,
    /// Disable Git ignore rules (requires explicit opt-in).
    #[arg(long)]
    include_ignored: bool,
    /// Glob patterns to include (repeatable).
    #[arg(long = "include")]
    include_patterns: Vec<String>,
    /// Glob patterns to exclude (repeatable).
    #[arg(long = "exclude")]
    exclude_patterns: Vec<String>,
    /// Tokenizer profile: cl100k_base, o200k_base, o200k_harmony, p50k_base or a model label.
    #[arg(long)]
    tokenizer: Option<String>,
    /// Number of top files to display in table format.
    #[arg(long, default_value_t = 20)]
    top: usize,
    /// Omit analyzed_at so identical inputs produce byte-identical output.
    #[arg(long)]
    deterministic: bool,
    /// Filter audit to files changed since this Git revision.
    #[arg(long)]
    changed_since: Option<String>,
    /// Include lockfiles in audit totals.
    #[arg(long)]
    include_lockfiles: bool,
    /// Focus keywords (path words, crate/module names) to boost relevance ranking.
    #[arg(long)]
    focus: Option<String>,
    /// Download and include Git LFS file content (requires git-lfs installed). Disabled by default.
    #[arg(long)]
    include_lfs: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    #[arg(long)]
    semantic: bool,
}

#[derive(Debug, Args)]
struct SearchArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Literal text or regular expression to search for.
    query: String,
    /// Interpret the query as a regular expression.
    #[arg(long)]
    regex: bool,
    /// Match case (case-insensitive by default).
    #[arg(long)]
    case_sensitive: bool,
    /// Include N lines of context before/after each match (0..=10).
    #[arg(short = 'C', long, default_value_t = 0)]
    context_lines: usize,
    /// Return only matching file paths and counts without line snippets.
    #[arg(short = 'l', long, conflicts_with = "count")]
    files_with_matches: bool,
    /// Return match counts per file and total matches.
    #[arg(long)]
    count: bool,
    /// Maximum number of matching lines/files to return (hard maximum 1000).
    #[arg(long, default_value_t = 100)]
    max_results: usize,
    /// Skip the first N matches/files for pagination.
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Stop scanning after this many file bytes (bounded by max_total_bytes).
    #[arg(long)]
    max_scanned_bytes: Option<u64>,
    /// Stop scanning after this many milliseconds (checked between file batches).
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Disable Git ignore rules (requires explicit opt-in).
    #[arg(long)]
    include_ignored: bool,
    /// Glob patterns to include (repeatable).
    #[arg(long = "include")]
    include_patterns: Vec<String>,
    /// Glob patterns to exclude (repeatable).
    #[arg(long = "exclude")]
    exclude_patterns: Vec<String>,
    /// Filter search to files changed since this Git revision.
    #[arg(long)]
    changed_since: Option<String>,
    /// Include lockfiles during search.
    #[arg(long)]
    include_lockfiles: bool,
    /// Focus keywords (path words, crate/module names) to boost relevance ranking.
    #[arg(long)]
    focus: Option<String>,
    /// Use the repository-local on-disk index (file list and inverted search candidates).
    #[arg(long)]
    use_index: bool,
    /// Use the cross-session cache index (persisted in user cache dir) for faster repeated scans.
    #[arg(long)]
    use_cross_session_index: bool,
    /// Enable semantic reranking using embeddings (downloads the ~90 MB model on first use).
    #[arg(long)]
    semantic: bool,
}

#[derive(Debug, Args)]
struct ListArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Maximum number of files to return (hard maximum 100000).
    #[arg(long, default_value_t = 5000)]
    limit: usize,
    /// Disable Git ignore rules (requires explicit opt-in).
    #[arg(long)]
    include_ignored: bool,
    /// Glob patterns to include (repeatable).
    #[arg(long = "include")]
    include_patterns: Vec<String>,
    /// Glob patterns to exclude (repeatable).
    #[arg(long = "exclude")]
    exclude_patterns: Vec<String>,
    /// Filter list to files changed since this Git revision.
    #[arg(long)]
    changed_since: Option<String>,
    /// Emit JSON instead of one path per line.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// Local directory or remote Git URL (defaults to current working directory).
    #[arg(default_value = ".")]
    source: String,
    /// Remote branch, tag or commit.
    #[arg(long = "ref")]
    revision: Option<String>,
    /// Base Git reference to diff against (defaults to uncommitted changes vs HEAD).
    #[arg(long)]
    base: Option<String>,
    /// Maximum patch bytes to return (default 65536; hard cap 1 MiB).
    #[arg(long, default_value_t = 65_536)]
    max_bytes: usize,
    /// Omit analyzed_at for reproducible output.
    #[arg(long)]
    deterministic: bool,
    /// Emit JSON instead of plain diff text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CacheArgs {
    #[command(subcommand)]
    action: CacheAction,
}

#[derive(Debug, Subcommand)]
enum CacheAction {
    /// Show Git mirror and embedding cache locations, counts, disk usage, and quotas.
    Info {
        /// Emit JSON instead of plain text.
        #[arg(long)]
        json: bool,
    },
    /// Evict least-recently-used mirrors/embeddings until caches fit their quotas.
    Gc,
    /// Remove all cached Git mirrors, embeddings, and model assets.
    Clean,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Additional local directory roots accessible to MCP tools. Defaults to cwd.
    #[arg(long = "allow-root")]
    allow_roots: Vec<PathBuf>,
    /// Maximum tokens returned by one pack_repository MCP call (default 20,000; hard maximum 500,000).
    #[arg(long, default_value_t = 20_000, value_parser = parse_mcp_max_tokens)]
    max_tokens: usize,
}

fn parse_mcp_max_tokens(raw: &str) -> Result<usize, String> {
    let value: usize = raw
        .parse()
        .map_err(|_| format!("invalid numeric value for --max-tokens: {raw}"))?;
    if (1..=500_000).contains(&value) {
        Ok(value)
    } else {
        Err("--max-tokens must be between 1 and 500000".to_owned())
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Xml,
    Md,
    Txt,
    Json,
    Jsonl,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Full,
    Compressed,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AuditFormatArg {
    Json,
    Table,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SplitByArg {
    /// Split by content tokens only (fast, ignores tree/markup overhead).
    Content,
    /// Split by the fully rendered chunk size (accurate, re-renders candidates).
    Rendered,
}

impl From<SplitByArg> for SplitMetric {
    fn from(value: SplitByArg) -> Self {
        match value {
            SplitByArg::Content => Self::Content,
            SplitByArg::Rendered => Self::Rendered,
        }
    }
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Xml => Self::Xml,
            FormatArg::Md => Self::Markdown,
            FormatArg::Txt => Self::Text,
            FormatArg::Json => Self::Json,
            FormatArg::Jsonl => Self::Jsonl,
        }
    }
}

impl From<ModeArg> for PackMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Full => Self::Full,
            ModeArg::Compressed => Self::Compressed,
        }
    }
}

fn main() -> anyhow::Result<()> {
    // Traces are always sent to stderr. stdout remains machine-readable for pipes/MCP stdio.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(io::stderr)
        .without_time()
        .init();

    match Cli::parse().command {
        Commands::Pack(args) => cmd_pack(args),
        Commands::Tree(args) => cmd_tree(args),
        Commands::Audit(args) => cmd_audit(args),
        Commands::Outline {
            path,
            root,
            max_bytes,
        } => cmd_outline(&path, root.as_deref(), max_bytes),
        Commands::Read {
            root,
            path,
            max_bytes,
            no_redact,
        } => cmd_read(root.as_deref(), &path, max_bytes, !no_redact),
        Commands::Search(args) => cmd_search(args),
        Commands::List(args) => cmd_list(args),
        Commands::ReadRange {
            root,
            path,
            start_line,
            end_line,
            max_bytes,
        } => cmd_read_range(root.as_deref(), &path, start_line, end_line, max_bytes),
        Commands::Diff(args) => cmd_diff(args),
        Commands::Init { path } => cmd_init(&path),
        Commands::Guide { json } => cmd_guide(json),
        Commands::Cache(args) => cmd_cache(args),
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Mcp(args) => cmd_mcp(args),
    }
}

fn write_stdout(bytes: &[u8]) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn cmd_pack(args: PackArgs) -> anyhow::Result<()> {
    // stdout is intentionally the default; this read keeps the explicit --stdout flag
    // available as a documented self-describing option for pipes and scripts.
    let _stdout_requested = args.stdout;

    let overrides = PackOverrides {
        mode: args.mode.map(Into::into),
        format: args
            .format
            .map(Into::into)
            .or_else(|| args.json.then_some(OutputFormat::Json)),
        max_tokens: args.max_tokens,
        max_rendered_tokens: args.max_rendered_tokens,
        fail_over_budget: args.fail_over_budget.then_some(true),
        max_file_bytes: args.max_file_bytes,
        max_total_bytes: args.max_total_bytes,
        max_files: args.max_files,
        include_patterns: (!args.include_patterns.is_empty()).then_some(args.include_patterns),
        exclude_patterns: (!args.exclude_patterns.is_empty()).then_some(args.exclude_patterns),
        include_ignored: args.include_ignored.then_some(true),
        redact_secrets: args.no_redact.then_some(false),
        include_tree: args.no_tree.then_some(false),
        model: args.tokenizer,
        deterministic: args.deterministic.then_some(true),
        changed_since: args.changed_since,
        find_renames: args.find_renames.then_some(true),
        include_lockfiles: args.include_lockfiles.then_some(true),
        focus: args.focus,
        include_lfs: args.include_lfs.then_some(true),
        semantic: args.semantic.then_some(true),
    };

    // Handle --dry-run: run preparation but don't render the document
    if args.dry_run {
        let result = pack_repository_dry_run(
            &args.source.source,
            args.source.revision,
            overrides,
            args.explain,
        )
        .context("failed to dry-run pack the repository")?;
        if args.json {
            let out = format!("{}\n", serde_json::to_string_pretty(&result)?);
            write_stdout(out.as_bytes())?;
        } else {
            // Human-readable output
            let token_kind = if is_exact_tokenizer(&result.report.model) {
                "exact"
            } else {
                "estimated"
            };
            eprintln!("Repository: {}", result.metadata.name);
            eprintln!("Source: {}", result.metadata.source);
            eprintln!(
                "Commit: {}",
                result.metadata.commit.unwrap_or_else(|| "unknown".into())
            );
            eprintln!("Mode: {:?}", result.metadata.mode);
            eprintln!("Included files: {}", result.report.included_files);
            eprintln!("Omitted files: {}", result.report.omitted_files);
            eprintln!("Redacted files: {}", result.report.redacted_files);
            eprintln!(
                "Content tokens: {} ({})",
                result.report.estimated_tokens, token_kind
            );
            eprintln!("Total bytes: {}", result.report.total_bytes);
            if !result.report.omitted.is_empty() {
                eprintln!("\nOmitted files (first 20):");
                for omitted in result.report.omitted.iter().take(20) {
                    eprintln!("  {} - {}", omitted.path, omitted.reason);
                }
                if result.report.omitted.len() > 20 {
                    eprintln!("  ... and {} more", result.report.omitted.len() - 20);
                }
            }
            if !result.report.files.is_empty() {
                eprintln!("\nIncluded files (in selection order):");
                for (idx, file) in result.report.files.iter().enumerate() {
                    let reason = result
                        .selection_reasons
                        .get(idx)
                        .map(|r| format!(" ({})", r))
                        .unwrap_or_default();
                    eprintln!(
                        "  {:>3}. {:>8} tokens  {:>10} bytes  {}{}",
                        idx + 1,
                        file.tokens,
                        file.bytes,
                        file.path,
                        reason
                    );
                }
            }
            for warning in result.report.warnings.iter().take(20) {
                eprintln!("Warning: {warning}");
            }
        }
        return Ok(());
    }

    if let Some(max_tokens_per_chunk) = args.split_output {
        let base_path = args
            .output
            .as_ref()
            .context("--split-output requires --output")?;
        let split_by = args
            .split_by
            .map(Into::into)
            .unwrap_or(SplitMetric::Content);
        let split = pack_repository_split_with_metric(
            &args.source.source,
            args.source.revision,
            overrides,
            max_tokens_per_chunk,
            split_by,
        )
        .context("failed to pack the repository into parts")?;
        for chunk in &split.chunks {
            let chunk_path = split_output_path(base_path, chunk.index, chunk.total);
            write_atomic(&chunk_path, chunk.content.as_bytes())?;
            if !args.quiet {
                eprintln!(
                    "Part {}/{}: {} ({} files, {} content tokens, {} rendered tokens)",
                    chunk.index,
                    chunk.total,
                    chunk_path.display(),
                    chunk.included_files,
                    chunk.estimated_tokens,
                    chunk.rendered_tokens
                );
            }
        }
        if !args.quiet {
            print_pack_summary(&split.report, args.top_files);
        }
        return Ok(());
    }

    let result =
        pack_repository_with_overrides(&args.source.source, args.source.revision, overrides)
            .context("failed to pack the repository")?;
    if let Some(path) = args.output.as_ref() {
        write_atomic(path, result.content.as_bytes())?;
        if !args.quiet {
            eprintln!("Context written to {}", path.display());
        }
    } else if args.clipboard {
        #[cfg(feature = "clipboard")]
        {
            let mut clipboard =
                arboard::Clipboard::new().context("failed to open the clipboard")?;
            clipboard
                .set_text(result.content.clone())
                .context("failed to copy to the clipboard")?;
            if !args.quiet {
                eprintln!("Context copied to the clipboard");
            }
        }
        #[cfg(not(feature = "clipboard"))]
        anyhow::bail!("build with --features clipboard to enable --clipboard");
    } else {
        write_stdout(result.content.as_bytes())?;
    }

    if !args.quiet {
        print_pack_summary(&result.report, args.top_files);
    }
    Ok(())
}

fn print_pack_summary(report: &PackReport, top_files: usize) {
    let token_kind = if is_exact_tokenizer(&report.model) {
        "exactos"
    } else {
        "estimados"
    };
    if report.rendered_tokens > 0 {
        eprintln!(
            "\nSummary: {} files included, {} omitted, {} redacted, {} content tokens / {} rendered tokens ({}), {} bytes",
            report.included_files,
            report.omitted_files,
            report.redacted_files,
            report.estimated_tokens,
            report.rendered_tokens,
            token_kind,
            report.total_bytes
        );
    } else {
        eprintln!(
            "\nSummary: {} files included, {} omitted, {} redacted, {} tokens ({}), {} bytes",
            report.included_files,
            report.omitted_files,
            report.redacted_files,
            report.estimated_tokens,
            token_kind,
            report.total_bytes
        );
    }
    if top_files > 0 && !report.files.is_empty() {
        let mut files = report.files.clone();
        files.sort_by_key(|f| std::cmp::Reverse(f.tokens));
        eprintln!("Top {} files by tokens:", top_files.min(files.len()));
        for file in files.iter().take(top_files) {
            eprintln!(
                "  {:>8} tokens  {:>10} bytes  {}",
                file.tokens, file.bytes, file.path
            );
        }
    }
    for warning in report.warnings.iter().take(20) {
        eprintln!("Warning: {warning}");
    }
}

fn split_output_path(base: &Path, index: usize, total: usize) -> PathBuf {
    let width = total.to_string().len().max(2);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("context");
    let file_name = match base.extension().and_then(|s| s.to_str()) {
        Some(ext) if !ext.is_empty() => format!("{stem}.part{index:0width$}.{ext}"),
        _ => format!("{stem}.part{index:0width$}"),
    };
    match base.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

fn cmd_tree(args: TreeArgs) -> anyhow::Result<()> {
    let overrides = PackOverrides {
        include_patterns: (!args.include_patterns.is_empty()).then_some(args.include_patterns),
        exclude_patterns: (!args.exclude_patterns.is_empty()).then_some(args.exclude_patterns),
        include_ignored: args.include_ignored.then_some(true),
        max_files: args.max_files,
        deterministic: args.deterministic.then_some(true),
        changed_since: args.changed_since,
        focus: args.focus,
        include_lfs: args.include_lfs.then_some(true),
        semantic: args.semantic.then_some(true),
        ..PackOverrides::default()
    };
    let result =
        get_project_tree_with_overrides(&args.source.source, args.source.revision, overrides)?;
    if args.json {
        let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
        write_stdout(payload.as_bytes())?;
        return Ok(());
    }
    let output = format!(
        "{}\n{}\n{} files | {} bytes\n\n{}\n",
        result.repository.name,
        result.repository.source,
        result.file_count,
        result.total_bytes,
        result.tree
    );
    write_stdout(output.as_bytes())?;
    eprintln!(
        "Lenguajes: {}",
        result
            .languages
            .iter()
            .map(|(name, count)| format!("{name}={count}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

fn cmd_audit(args: AuditArgs) -> anyhow::Result<()> {
    let overrides = PackOverrides {
        mode: args.mode.map(Into::into),
        include_patterns: (!args.include_patterns.is_empty()).then_some(args.include_patterns),
        exclude_patterns: (!args.exclude_patterns.is_empty()).then_some(args.exclude_patterns),
        include_ignored: args.include_ignored.then_some(true),
        model: args.tokenizer,
        deterministic: args.deterministic.then_some(true),
        changed_since: args.changed_since,
        include_lockfiles: args.include_lockfiles.then_some(true),
        focus: args.focus,
        include_lfs: args.include_lfs.then_some(true),
        semantic: args.semantic.then_some(true),
        ..PackOverrides::default()
    };
    let mut result =
        audit_repository_with_overrides(&args.source.source, args.source.revision, overrides)?;
    let format = if args.json {
        AuditFormatArg::Json
    } else {
        args.format
    };
    match format {
        AuditFormatArg::Json => {
            let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
            write_stdout(payload.as_bytes())?;
        }
        AuditFormatArg::Table => {
            result
                .totals
                .files
                .sort_by_key(|f| std::cmp::Reverse(f.tokens));
            let mut out = format!(
                "Repository: {} ({})\nFiles: {} included, {} omitted ({} binary, {} oversized, {} redacted)\nTotal: {} tokens | {} bytes\n\nBy language:\n",
                result.repository.name,
                result.repository.source,
                result.totals.included_files,
                result.totals.omitted_files,
                result.totals.binary_files,
                result.totals.oversized_files,
                result.totals.redacted_files,
                result.totals.estimated_tokens,
                result.totals.total_bytes,
            );
            let mut by_lang = result.by_language.clone();
            by_lang.sort_by_key(|entry| std::cmp::Reverse(entry.2));
            for (lang, count, tokens) in by_lang {
                out.push_str(&format!(
                    "  {lang:<14} {count:>6} files  {tokens:>10} tokens\n"
                ));
            }
            if args.top > 0 && !result.totals.files.is_empty() {
                out.push_str(&format!(
                    "\nTop {} files by tokens:\n",
                    args.top.min(result.totals.files.len())
                ));
                for file in result.totals.files.iter().take(args.top) {
                    out.push_str(&format!(
                        "  {:>8} tokens  {:>10} bytes  {}\n",
                        file.tokens, file.bytes, file.path
                    ));
                }
            }
            write_stdout(out.as_bytes())?;
        }
    }
    Ok(())
}

fn cmd_outline(path: &Path, root: Option<&Path>, max_bytes: u64) -> anyhow::Result<()> {
    let resolved_root = match root {
        Some(explicit) => explicit.to_path_buf(),
        None => infer_outline_root(path),
    };
    if path.is_dir() {
        let overrides = PackOverrides {
            include_patterns: if root.is_some() {
                let canonical_dir = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
                let rel = relativize_to_root(&resolved_root, &canonical_dir);
                (rel != ".").then(|| vec![format!("{rel}/**")])
            } else {
                None
            },
            ..PackOverrides::default()
        };
        let batch = outline_repository(&resolved_root.to_string_lossy(), None, overrides, 50)?;
        let payload = format!("{}\n", serde_json::to_string_pretty(&batch)?);
        write_stdout(payload.as_bytes())?;
        return Ok(());
    }
    let content = read_filtered_file(&resolved_root, path, max_bytes, true)?;
    let mut outline = outline_file(path, &content);
    if let Ok(canonical) = path.canonicalize() {
        outline.path = relativize_to_root(&resolved_root, &canonical);
    }
    let payload = format!("{}\n", serde_json::to_string_pretty(&outline)?);
    write_stdout(payload.as_bytes())?;
    Ok(())
}

/// Infers a repository root for `outline` so that `repocontext.toml` (including custom
/// secret patterns) is honored even when the caller does not pass `--root`.
///
/// Relative paths resolve against the working directory. Absolute paths walk up to the
/// nearest directory containing `repocontext.toml` or `.git`, which matches the repository
/// root in normal usage and avoids the previous behavior of using the file's own parent.
fn infer_outline_root(path: &Path) -> PathBuf {
    let cwd = std::env::current_dir().ok();

    if !path.is_absolute() {
        let escapes_parent = path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
        if !escapes_parent && let Some(cwd) = cwd {
            return cwd;
        }
        return path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
    }

    let mut current = path.parent();
    while let Some(dir) = current {
        if dir.join("repocontext.toml").is_file() || dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        current = dir.parent();
    }
    if let Some(cwd) = cwd {
        let canonical_cwd = cwd.canonicalize().unwrap_or(cwd);
        if path.starts_with(&canonical_cwd) {
            return canonical_cwd;
        }
    }
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn cmd_read(root: Option<&Path>, path: &Path, max_bytes: u64, redact: bool) -> anyhow::Result<()> {
    let resolved_root = resolve_root(root, path);
    let content = read_filtered_file(&resolved_root, path, max_bytes, redact)?;
    write_stdout(content.as_bytes())?;
    Ok(())
}

fn cmd_read_range(
    root: Option<&Path>,
    path: &Path,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> anyhow::Result<()> {
    let resolved_root = resolve_root(root, path);
    let slice = read_file_range(&resolved_root, path, start_line, end_line, max_bytes)
        .context("failed to read the requested range")?;
    let payload = format!("{}\n", serde_json::to_string_pretty(&slice)?);
    write_stdout(payload.as_bytes())?;
    Ok(())
}

/// Resolves the repository root for read/read-range commands.
/// If root is explicitly provided, use it. Otherwise infer from the file path.
fn resolve_root(explicit_root: Option<&Path>, file_path: &Path) -> PathBuf {
    if let Some(root) = explicit_root {
        return root.to_path_buf();
    }
    infer_outline_root(file_path)
}

fn cmd_search(args: SearchArgs) -> anyhow::Result<()> {
    let overrides = PackOverrides {
        include_patterns: (!args.include_patterns.is_empty()).then_some(args.include_patterns),
        exclude_patterns: (!args.exclude_patterns.is_empty()).then_some(args.exclude_patterns),
        include_ignored: args.include_ignored.then_some(true),
        changed_since: args.changed_since,
        include_lockfiles: args.include_lockfiles.then_some(true),
        ..PackOverrides::default()
    };
    let mode = if args.files_with_matches {
        SearchMode::FilesWithMatches
    } else if args.count {
        SearchMode::Count
    } else {
        SearchMode::Content
    };
    let result = search_repository(
        &args.source.source,
        args.source.revision,
        overrides,
        SearchOptions {
            query: args.query,
            is_regex: args.regex,
            case_sensitive: args.case_sensitive,
            max_results: args.max_results,
            mode,
            context_lines: args.context_lines,
            offset: args.offset,
            max_scanned_bytes: args.max_scanned_bytes,
            timeout_ms: args.timeout_ms,
            use_index: args.use_index,
            use_cross_session_index: args.use_cross_session_index,
            semantic: args.semantic,
        },
    )
    .context("failed to search the repository")?;
    let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
    write_stdout(payload.as_bytes())?;
    eprintln!(
        "{} total matches in {} files ({} scanned, {} bytes){}",
        result.total_matches,
        result.files_matched,
        result.files_scanned,
        result.bytes_scanned,
        if result.scan_limited {
            " — scan limited by budget"
        } else if result.truncated {
            " — truncated"
        } else {
            ""
        }
    );
    Ok(())
}

fn cmd_list(args: ListArgs) -> anyhow::Result<()> {
    let overrides = PackOverrides {
        include_patterns: (!args.include_patterns.is_empty()).then_some(args.include_patterns),
        exclude_patterns: (!args.exclude_patterns.is_empty()).then_some(args.exclude_patterns),
        include_ignored: args.include_ignored.then_some(true),
        changed_since: args.changed_since,
        ..PackOverrides::default()
    };
    let result = list_repository_files(
        &args.source.source,
        args.source.revision,
        overrides,
        args.limit,
    )
    .context("failed to list the repository")?;
    if args.json {
        let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
        write_stdout(payload.as_bytes())?;
    } else {
        let mut out = String::new();
        for file in &result.files {
            out.push_str(&file.path);
            out.push('\n');
        }
        write_stdout(out.as_bytes())?;
    }
    eprintln!(
        "{} files listed out of {} ({} bytes){}",
        result.files.len(),
        result.total_files,
        result.total_bytes,
        if result.truncated {
            " — truncated"
        } else {
            ""
        }
    );
    Ok(())
}

fn cmd_diff(args: DiffArgs) -> anyhow::Result<()> {
    let result = diff_repository(
        &args.source,
        args.revision,
        args.base.as_deref(),
        args.max_bytes,
        args.deterministic,
    )
    .context("failed to compute the Git diff")?;
    if args.json {
        let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
        write_stdout(payload.as_bytes())?;
        return Ok(());
    }
    let mut out = String::new();
    for entry in &result.files {
        if let Some(old) = entry.old_path.as_deref() {
            out.push_str(&format!("{} {} -> {}\n", entry.status, old, entry.path));
        } else {
            out.push_str(&format!("{} {}\n", entry.status, entry.path));
        }
    }
    if !result.patch.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&result.patch);
    }
    write_stdout(out.as_bytes())?;
    if result.truncated {
        eprintln!("Warning: diff truncated at the byte limit");
    }
    Ok(())
}

fn cmd_init(path: &Path) -> anyhow::Result<()> {
    let root = path
        .canonicalize()
        .with_context(|| format!("directory not found: {}", path.display()))?;
    write_default_config(&root)?;
    let msg = format!("Created {}\n", root.join("repocontext.toml").display());
    write_stdout(msg.as_bytes())?;
    Ok(())
}

fn cmd_cache(args: CacheArgs) -> anyhow::Result<()> {
    match args.action {
        CacheAction::Info { json } => {
            let stats = git_cache_stats()?;
            let embeddings = embedding_cache_stats()?;
            if json {
                let payload = serde_json::json!({
                    "git": {
                        "directory": stats.directory,
                        "mirror_count": stats.mirror_count,
                        "total_bytes": stats.total_bytes,
                        "quota_bytes": stats.quota_bytes,
                    },
                    "embeddings": {
                        "directory": embeddings.directory,
                        "repo_count": embeddings.repo_count,
                        "total_bytes": embeddings.total_bytes,
                        "quota_bytes": embeddings.quota_bytes,
                        "model_assets_bytes": embeddings.model_assets_bytes,
                    },
                });
                let out = format!("{}\n", serde_json::to_string_pretty(&payload)?);
                write_stdout(out.as_bytes())?;
                return Ok(());
            }
            let format_quota = |quota_bytes: u64| {
                if quota_bytes == 0 {
                    "unlimited".to_owned()
                } else {
                    format!("{:.2} MiB", quota_bytes as f64 / (1024.0 * 1024.0))
                }
            };
            let msg = format!(
                "Cache dir: {}\nMirrors: {}\nSize: {} bytes ({:.2} MiB)\nQuota: {}\nEmbeddings dir: {}\nEmbedding caches: {}\nEmbeddings size: {} bytes ({:.2} MiB)\nEmbeddings quota: {}\nModel assets: {} bytes ({:.2} MiB)\n",
                stats.directory.display(),
                stats.mirror_count,
                stats.total_bytes,
                stats.total_bytes as f64 / (1024.0 * 1024.0),
                format_quota(stats.quota_bytes),
                embeddings.directory.display(),
                embeddings.repo_count,
                embeddings.total_bytes,
                embeddings.total_bytes as f64 / (1024.0 * 1024.0),
                format_quota(embeddings.quota_bytes),
                embeddings.model_assets_bytes,
                embeddings.model_assets_bytes as f64 / (1024.0 * 1024.0),
            );
            write_stdout(msg.as_bytes())?;
        }
        CacheAction::Gc => {
            let freed = enforce_git_cache_quota()?;
            let stats = git_cache_stats()?;
            let freed_embeddings = enforce_embedding_cache_quota()?;
            let embedding_stats = embedding_cache_stats()?;
            let msg = format!(
                "Cache trimmed to quota: {:.2} MiB freed ({} mirrors, {:.2} MiB in use)\nEmbeddings trimmed to quota: {:.2} MiB freed ({} caches, {:.2} MiB in use)\n",
                freed as f64 / (1024.0 * 1024.0),
                stats.mirror_count,
                stats.total_bytes as f64 / (1024.0 * 1024.0),
                freed_embeddings as f64 / (1024.0 * 1024.0),
                embedding_stats.repo_count,
                embedding_stats.total_bytes as f64 / (1024.0 * 1024.0),
            );
            write_stdout(msg.as_bytes())?;
        }
        CacheAction::Clean => {
            let removed = clear_git_cache()?;
            let removed_embeddings = clear_embedding_cache()?;
            let freed_embeddings = removed_embeddings
                .total_bytes
                .saturating_add(removed_embeddings.model_assets_bytes);
            let msg = format!(
                "Cache removed: {} ({} mirrors, {:.2} MiB freed)\nEmbeddings removed: {} caches, {:.2} MiB freed\n",
                removed.directory.display(),
                removed.mirror_count,
                removed.total_bytes as f64 / (1024.0 * 1024.0),
                removed_embeddings.repo_count,
                freed_embeddings as f64 / (1024.0 * 1024.0),
            );
            write_stdout(msg.as_bytes())?;
        }
    }
    Ok(())
}

/// Prints the practical recipes that back `repocontext --help` and the guide command.
fn cmd_guide(json: bool) -> anyhow::Result<()> {
    if json {
        let payload = format!("{}\n", serde_json::to_string_pretty(&guide::render_json())?);
        write_stdout(payload.as_bytes())?;
        return Ok(());
    }
    write_stdout(guide::render_text().as_bytes())
}

/// Runs diagnostics for git, model, caches, and configuration.
fn cmd_doctor(json: bool) -> anyhow::Result<()> {
    use repocontext_core::{embedding_cache_stats, git_cache_stats};
    use std::process::Command;

    #[derive(Serialize)]
    struct DoctorReport {
        git: GitCheck,
        model: ModelCheck,
        caches: CacheCheck,
        config: ConfigCheck,
        mcp: McpCheck,
    }

    #[derive(Serialize)]
    struct GitCheck {
        available: bool,
        version: Option<String>,
        error: Option<String>,
    }

    #[derive(Serialize)]
    struct ModelCheck {
        model_cached: bool,
        tokenizer_cached: bool,
        model_path: Option<String>,
        tokenizer_path: Option<String>,
        model_sha256_ok: Option<bool>,
        tokenizer_sha256_ok: Option<bool>,
        error: Option<String>,
    }

    #[derive(Serialize)]
    struct CacheCheck {
        git: CacheDetail,
        embeddings: CacheDetail,
    }

    #[derive(Serialize)]
    struct CacheDetail {
        directory: String,
        exists: bool,
        count: usize,
        size_bytes: u64,
        quota_bytes: u64,
        error: Option<String>,
    }

    #[derive(Serialize)]
    struct ConfigCheck {
        repocontext_toml_exists: bool,
        repocontext_toml_path: Option<String>,
        warnings: Vec<String>,
    }

    #[derive(Serialize)]
    struct McpCheck {
        stdin_is_tty: bool,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
    }

    // Git check
    let git_check = match Command::new("git").arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            GitCheck {
                available: true,
                version: Some(version),
                error: None,
            }
        }
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            GitCheck {
                available: false,
                version: None,
                error: Some(err),
            }
        }
        Err(e) => GitCheck {
            available: false,
            version: None,
            error: Some(e.to_string()),
        },
    };

    // Model check
    let embeddings_dir = repocontext_core::embedding_cache_dir();
    let model_path = embeddings_dir.join("all-MiniLM-L6-v2.onnx");
    let tokenizer_path = embeddings_dir.join("tokenizer.json");
    let model_cached = model_path.exists();
    let tokenizer_cached = tokenizer_path.exists();

    const MODEL_SHA256: &str = "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452";
    const MODEL_SIZE: u64 = 90_405_214;
    const TOKENIZER_SHA256: &str =
        "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037";
    const TOKENIZER_SIZE: u64 = 466_247;

    let model_sha256_ok = if model_cached {
        Some(
            repocontext_core::verify_file_sha256(&model_path, MODEL_SHA256, MODEL_SIZE)
                .unwrap_or(false),
        )
    } else {
        None
    };
    let tokenizer_sha256_ok = if tokenizer_cached {
        Some(
            repocontext_core::verify_file_sha256(&tokenizer_path, TOKENIZER_SHA256, TOKENIZER_SIZE)
                .unwrap_or(false),
        )
    } else {
        None
    };

    let model_check = ModelCheck {
        model_cached,
        tokenizer_cached,
        model_path: Some(model_path.display().to_string()),
        tokenizer_path: Some(tokenizer_path.display().to_string()),
        model_sha256_ok,
        tokenizer_sha256_ok,
        error: None,
    };

    // Cache check
    let git_cache = git_cache_stats().ok();
    let embeddings_cache = embedding_cache_stats().ok();

    let git_dir = git_cache
        .as_ref()
        .map(|c| c.directory.display().to_string())
        .unwrap_or_default();
    let git_exists = git_cache
        .as_ref()
        .map(|c| c.mirror_count > 0 || c.total_bytes > 0)
        .unwrap_or(false);
    let git_count = git_cache.as_ref().map(|c| c.mirror_count).unwrap_or(0);
    let git_size = git_cache.as_ref().map(|c| c.total_bytes).unwrap_or(0);
    let git_quota = git_cache.as_ref().map(|c| c.quota_bytes).unwrap_or(0);

    let emb_dir = embeddings_cache
        .as_ref()
        .map(|c| c.directory.display().to_string())
        .unwrap_or_default();
    let emb_exists = embeddings_cache
        .as_ref()
        .map(|c| c.repo_count > 0 || c.total_bytes > 0)
        .unwrap_or(false);
    let emb_count = embeddings_cache.as_ref().map(|c| c.repo_count).unwrap_or(0);
    let emb_size = embeddings_cache
        .as_ref()
        .map(|c| c.total_bytes)
        .unwrap_or(0);
    let emb_quota = embeddings_cache
        .as_ref()
        .map(|c| c.quota_bytes)
        .unwrap_or(0);

    let cache_check = CacheCheck {
        git: CacheDetail {
            directory: git_dir,
            exists: git_exists,
            count: git_count,
            size_bytes: git_size,
            quota_bytes: git_quota,
            error: None,
        },
        embeddings: CacheDetail {
            directory: emb_dir,
            exists: emb_exists,
            count: emb_count,
            size_bytes: emb_size,
            quota_bytes: emb_quota,
            error: None,
        },
    };

    // Config check
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let config_path = cwd.join("repocontext.toml");
    let config_check = ConfigCheck {
        repocontext_toml_exists: config_path.exists(),
        repocontext_toml_path: if config_path.exists() {
            Some(config_path.display().to_string())
        } else {
            None
        },
        warnings: Vec::new(),
    };

    // MCP check
    use std::io::{IsTerminal, stderr, stdin, stdout};
    let mcp_check = McpCheck {
        stdin_is_tty: stdin().is_terminal(),
        stdout_is_tty: stdout().is_terminal(),
        stderr_is_tty: stderr().is_terminal(),
    };

    let report = DoctorReport {
        git: git_check,
        model: model_check,
        caches: cache_check,
        config: config_check,
        mcp: mcp_check,
    };

    if json {
        let payload = format!("{}\n", serde_json::to_string_pretty(&report)?);
        write_stdout(payload.as_bytes())?;
        return Ok(());
    }

    // Human-readable output
    eprintln!("repocontext doctor");
    eprintln!("==================");
    eprintln!();

    // Git
    eprintln!("Git:");
    eprintln!(
        "  Available: {}",
        if report.git.available { "yes" } else { "no" }
    );
    if let Some(v) = &report.git.version {
        eprintln!("  Version: {v}");
    }
    if let Some(e) = &report.git.error {
        eprintln!("  Error: {e}");
    }
    eprintln!();

    // Model
    eprintln!("Embedding model (all-MiniLM-L6-v2):");
    eprintln!(
        "  Model cached: {}",
        if report.model.model_cached {
            "yes"
        } else {
            "no"
        }
    );
    eprintln!(
        "  Tokenizer cached: {}",
        if report.model.tokenizer_cached {
            "yes"
        } else {
            "no"
        }
    );
    if let Some(p) = &report.model.model_path {
        eprintln!("  Model path: {p}");
    }
    if let Some(p) = &report.model.tokenizer_path {
        eprintln!("  Tokenizer path: {p}");
    }
    if let Some(ok) = report.model.model_sha256_ok {
        eprintln!("  Model SHA-256: {}", if ok { "OK" } else { "MISMATCH" });
    }
    if let Some(ok) = report.model.tokenizer_sha256_ok {
        eprintln!(
            "  Tokenizer SHA-256: {}",
            if ok { "OK" } else { "MISMATCH" }
        );
    }
    eprintln!();

    // Caches
    eprintln!("Caches:");
    eprintln!("  Git mirrors:");
    eprintln!("    Directory: {}", report.caches.git.directory);
    eprintln!(
        "    Exists: {}",
        if report.caches.git.exists {
            "yes"
        } else {
            "no"
        }
    );
    eprintln!("    Mirrors: {}", report.caches.git.count);
    eprintln!(
        "    Size: {} bytes ({:.2} MiB)",
        report.caches.git.size_bytes,
        report.caches.git.size_bytes as f64 / (1024.0 * 1024.0)
    );
    eprintln!(
        "    Quota: {} bytes ({:.2} MiB)",
        report.caches.git.quota_bytes,
        report.caches.git.quota_bytes as f64 / (1024.0 * 1024.0)
    );
    eprintln!("  Embeddings:");
    eprintln!("    Directory: {}", report.caches.embeddings.directory);
    eprintln!(
        "    Exists: {}",
        if report.caches.embeddings.exists {
            "yes"
        } else {
            "no"
        }
    );
    eprintln!("    Repositories: {}", report.caches.embeddings.count);
    eprintln!(
        "    Size: {} bytes ({:.2} MiB)",
        report.caches.embeddings.size_bytes,
        report.caches.embeddings.size_bytes as f64 / (1024.0 * 1024.0)
    );
    eprintln!(
        "    Quota: {} bytes ({:.2} MiB)",
        report.caches.embeddings.quota_bytes,
        report.caches.embeddings.quota_bytes as f64 / (1024.0 * 1024.0)
    );
    eprintln!();

    // Config
    eprintln!("Configuration:");
    eprintln!(
        "  repocontext.toml: {}",
        if report.config.repocontext_toml_exists {
            "found"
        } else {
            "not found"
        }
    );
    if let Some(p) = &report.config.repocontext_toml_path {
        eprintln!("  Path: {p}");
    }
    eprintln!();

    // MCP
    eprintln!("MCP stdio:");
    eprintln!("  stdin is TTY: {}", report.mcp.stdin_is_tty);
    eprintln!("  stdout is TTY: {}", report.mcp.stdout_is_tty);
    eprintln!("  stderr is TTY: {}", report.mcp.stderr_is_tty);

    Ok(())
}

fn cmd_mcp(args: McpArgs) -> anyhow::Result<()> {
    // Only spin up a Tokio runtime when running the MCP server so CLI subcommands
    // stay lightweight with minimal startup latency and thread overhead.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to initialize the Tokio runtime for MCP")?;
    runtime.block_on(async move {
        let server =
            repocontext_mcp::McpServer::with_max_pack_tokens(args.allow_roots, args.max_tokens)
                .context("failed to validate the MCP roots or token budget")?;
        eprintln!("repocontext MCP running on stdio; diagnostics are sent to stderr");
        server.serve_stdio().await
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_is_a_boolean_flag_for_all_supported_commands() {
        let pack = Cli::try_parse_from(["repocontext", "pack", ".", "--semantic"]).unwrap();
        assert!(matches!(pack.command, Commands::Pack(args) if args.semantic));

        let tree = Cli::try_parse_from(["repocontext", "tree", ".", "--semantic"]).unwrap();
        assert!(matches!(tree.command, Commands::Tree(args) if args.semantic));

        let audit = Cli::try_parse_from(["repocontext", "audit", ".", "--semantic"]).unwrap();
        assert!(matches!(audit.command, Commands::Audit(args) if args.semantic));

        let search =
            Cli::try_parse_from(["repocontext", "search", ".", "query", "--semantic"]).unwrap();
        assert!(matches!(search.command, Commands::Search(args) if args.semantic));
    }
}

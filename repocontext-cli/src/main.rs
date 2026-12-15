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
    outline_file, outline_repository, pack_repository_split_with_metric,
    pack_repository_with_overrides, read_file_range, read_filtered_file, relativize_to_root,
    search_repository, write_default_config,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "repocontext",
    version,
    about = "Repository context engine for LLMs and coding agents",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Pack a local directory or remote Git repository.
    Pack(PackArgs),
    /// Print a filtered repository tree and lightweight statistics.
    Tree(TreeArgs),
    /// Audit token usage by file and language.
    Audit(AuditArgs),
    /// Extract symbols from one local file.
    Outline {
        /// File to inspect.
        path: PathBuf,
        /// Optional repository root (used to load repocontext.toml secret patterns and enforce containment).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Maximum file size in bytes (default 1 MiB; hard cap 10 MiB).
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
    },
    /// Read a local file safely and redact secrets.
    Read {
        /// Allowed repository root directory.
        root: PathBuf,
        /// File path inside root.
        path: PathBuf,
        /// Maximum file size in bytes (default 1 MiB; hard cap 10 MiB).
        #[arg(long, default_value_t = 1_048_576)]
        max_bytes: u64,
        /// Do not redact detected secrets (not recommended).
        #[arg(long)]
        no_redact: bool,
    },
    /// Search repository text and print redacted matching lines.
    Search(SearchArgs),
    /// List discovered repository files without their content.
    List(ListArgs),
    /// Read a bounded line range from a local file.
    ReadRange {
        /// Allowed repository root directory.
        root: PathBuf,
        /// File path inside root.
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
    Diff(DiffArgs),
    /// Create a starter repocontext.toml without overwriting existing files.
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Inspect or clean cached bare Git mirrors.
    Cache(CacheArgs),
    /// Start the MCP server (stdio by default).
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
    Info,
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
        .map_err(|_| format!("valor numérico inválido para --max-tokens: {raw}"))?;
    if (1..=500_000).contains(&value) {
        Ok(value)
    } else {
        Err("--max-tokens debe estar entre 1 y 500000".to_owned())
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
        } => cmd_read(&root, &path, max_bytes, !no_redact),
        Commands::Search(args) => cmd_search(args),
        Commands::List(args) => cmd_list(args),
        Commands::ReadRange {
            root,
            path,
            start_line,
            end_line,
            max_bytes,
        } => cmd_read_range(&root, &path, start_line, end_line, max_bytes),
        Commands::Diff(args) => cmd_diff(args),
        Commands::Init { path } => cmd_init(&path),
        Commands::Cache(args) => cmd_cache(args),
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
        format: args.format.map(Into::into),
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
    if let Some(max_tokens_per_chunk) = args.split_output {
        let base_path = args
            .output
            .as_ref()
            .context("--split-output requiere --output")?;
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
        .context("no se pudo empaquetar el repositorio en partes")?;
        for chunk in &split.chunks {
            let chunk_path = split_output_path(base_path, chunk.index, chunk.total);
            write_atomic(&chunk_path, chunk.content.as_bytes())?;
            if !args.quiet {
                eprintln!(
                    "Parte {}/{}: {} ({} archivos, {} tokens contenido, {} renderizados)",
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
            .context("no se pudo empaquetar el repositorio")?;
    if let Some(path) = args.output.as_ref() {
        write_atomic(path, result.content.as_bytes())?;
        if !args.quiet {
            eprintln!("Contexto escrito en {}", path.display());
        }
    } else if args.clipboard {
        #[cfg(feature = "clipboard")]
        {
            let mut clipboard =
                arboard::Clipboard::new().context("no se pudo abrir el portapapeles")?;
            clipboard
                .set_text(result.content.clone())
                .context("no se pudo copiar al portapapeles")?;
            if !args.quiet {
                eprintln!("Contexto copiado al portapapeles");
            }
        }
        #[cfg(not(feature = "clipboard"))]
        anyhow::bail!("compila con --features clipboard para habilitar --clipboard");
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
            "\nResumen: {} archivos incluidos, {} omitidos, {} redactados, {} tokens de contenido / {} renderizados ({}), {} bytes",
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
            "\nResumen: {} archivos incluidos, {} omitidos, {} redactados, {} tokens ({}), {} bytes",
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
        eprintln!("Top {} archivos por tokens:", top_files.min(files.len()));
        for file in files.iter().take(top_files) {
            eprintln!(
                "  {:>8} tokens  {:>10} bytes  {}",
                file.tokens, file.bytes, file.path
            );
        }
    }
    for warning in report.warnings.iter().take(20) {
        eprintln!("Advertencia: {warning}");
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
        "{}\n{}\n{} archivos | {} bytes\n\n{}\n",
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
    match args.format {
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

fn cmd_read(root: &Path, path: &Path, max_bytes: u64, redact: bool) -> anyhow::Result<()> {
    let content = read_filtered_file(root, path, max_bytes, redact)?;
    write_stdout(content.as_bytes())?;
    Ok(())
}

fn cmd_read_range(
    root: &Path,
    path: &Path,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> anyhow::Result<()> {
    let slice = read_file_range(root, path, start_line, end_line, max_bytes)
        .context("no se pudo leer el rango solicitado")?;
    let payload = format!("{}\n", serde_json::to_string_pretty(&slice)?);
    write_stdout(payload.as_bytes())?;
    Ok(())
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
    .context("no se pudo buscar en el repositorio")?;
    let payload = format!("{}\n", serde_json::to_string_pretty(&result)?);
    write_stdout(payload.as_bytes())?;
    eprintln!(
        "{} coincidencias totales en {} archivos ({} escaneados, {} bytes){}",
        result.total_matches,
        result.files_matched,
        result.files_scanned,
        result.bytes_scanned,
        if result.scan_limited {
            " — escaneo limitado por presupuesto"
        } else if result.truncated {
            " — truncado"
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
    .context("no se pudo listar el repositorio")?;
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
        "{} archivos listados de {} ({} bytes){}",
        result.files.len(),
        result.total_files,
        result.total_bytes,
        if result.truncated {
            " — truncado"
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
    .context("no se pudo calcular el diff Git")?;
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
        eprintln!("Advertencia: diff truncado al límite de bytes");
    }
    Ok(())
}

fn cmd_init(path: &Path) -> anyhow::Result<()> {
    let root = path
        .canonicalize()
        .with_context(|| format!("directorio no encontrado: {}", path.display()))?;
    write_default_config(&root)?;
    let msg = format!("Creado {}\n", root.join("repocontext.toml").display());
    write_stdout(msg.as_bytes())?;
    Ok(())
}

fn cmd_cache(args: CacheArgs) -> anyhow::Result<()> {
    match args.action {
        CacheAction::Info => {
            let stats = git_cache_stats()?;
            let embeddings = embedding_cache_stats()?;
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
                "Caché ajustada a la cuota: {:.2} MiB liberados ({} mirrors, {:.2} MiB en uso)\nEmbeddings ajustados a la cuota: {:.2} MiB liberados ({} caches, {:.2} MiB en uso)\n",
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
                "Caché eliminada: {} ({} mirrors, {:.2} MiB liberados)\nEmbeddings eliminados: {} caches, {:.2} MiB liberados\n",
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

fn cmd_mcp(args: McpArgs) -> anyhow::Result<()> {
    // Only spin up a Tokio runtime when running the MCP server so CLI subcommands
    // stay lightweight with minimal startup latency and thread overhead.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("no se pudo inicializar el runtime Tokio para MCP")?;
    runtime.block_on(async move {
        let server =
            repocontext_mcp::McpServer::with_max_pack_tokens(args.allow_roots, args.max_tokens)
                .context("no se pudieron validar las raíces o el presupuesto MCP")?;
        eprintln!("repocontext MCP activo por stdio; los diagnósticos se envían a stderr");
        server.serve_stdio().await
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("no se pudo crear {}", parent.display()))?;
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

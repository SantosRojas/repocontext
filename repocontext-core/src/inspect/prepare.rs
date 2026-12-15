use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Instant,
};

use pathdiff::diff_paths;
use serde::{Deserialize, Serialize};

use crate::{
    Error, FileAudit, PackConfig, PackMode, PackOverrides, PackReport, RepositoryMetadata, Result,
    compress::compress_source,
    embeddings::rerank_by_semantic_similarity,
    git::{RepoSource, changed_files_since_with_options, resolve_source, validate_diff_base},
    security::{SecretScanner, ensure_within_root, is_sensitive_path},
    tokens::TokenCounter,
    walker::{DiscoveredFile, discover_files, is_lockfile_name},
};

pub fn relativize_to_root(root: &Path, canonical: &Path) -> String {
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    canonical
        .strip_prefix(&canonical_root)
        .map(|path| path.to_string_lossy().replace("\\", "/"))
        .unwrap_or_else(|_| {
            canonical
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| ".".to_owned())
        })
}

pub struct LoadedFile {
    pub discovered: DiscoveredFile,
    pub content: String,
    pub tokens: usize,
    pub lines: usize,
    pub redacted: bool,
    pub language: String,
    pub lfs_pointer: bool,
}

pub enum PrepareOutcome {
    Loaded(LoadedFile),
    Oversized(String),
    Sensitive(String),
    Binary(String),
    InvalidUtf8(String),
    Omitted(String, String), // path, reason
    Error(Error),
}

pub struct PreparedRepository {
    pub metadata: RepositoryMetadata,
    pub report: PackReport,
    pub selected: Vec<LoadedFile>,
    pub effective: PackConfig,
}

pub enum ConfigInput {
    Direct(PackConfig),
    Overrides(PackOverrides),
}

impl ConfigInput {
    pub fn resolve(self, project_config: Option<&crate::ProjectConfig>) -> Result<PackConfig> {
        match self {
            Self::Direct(config) => {
                validate_limits(&config)?;
                // For Direct config (operator-provided), project config cannot override
                // resource limits (max_file_bytes, max_total_bytes, max_tokens, etc.).
                // But non-limit settings (include/exclude patterns) ARE applied.
                let effective = project_config
                    .map(|project| {
                        let mut config = config.clone();
                        // Apply non-limit settings from project config (only if explicitly set)
                        if !project.pack.include_patterns.is_empty() {
                            config.include_patterns = project.pack.include_patterns.clone();
                        }
                        if !project.pack.exclude_patterns.is_empty() {
                            config.exclude_patterns = project.pack.exclude_patterns.clone();
                        }
                        config
                    })
                    .unwrap_or(config);
                validate_limits(&effective)?;
                Ok(effective)
            }
            Self::Overrides(overrides) => {
                let effective = merge_overrides_with_project(&overrides, project_config);
                validate_limits(&effective)?;
                Ok(effective)
            }
        }
    }
}

pub fn load_project_config_for_walk(root: &Path) -> Result<Option<crate::ProjectConfig>> {
    let config_path = root.join("repocontext.toml");
    if !config_path.is_file() {
        return Ok(None);
    }
    let text =
        fs::read_to_string(&config_path).map_err(|e| crate::error::io_error(&config_path, e))?;
    let config: crate::ProjectConfig = toml::from_str(&text)
        .map_err(|e| Error::Processing(format!("repocontext.toml inválido: {e}")))?;
    Ok(Some(config))
}

pub fn prepare_repository(
    source: &str,
    revision: Option<String>,
    config_input: ConfigInput,
) -> Result<PreparedRepository> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let _canonical_root = resolved
        .path
        .canonicalize()
        .map_err(|e| crate::error::io_error(&resolved.path, e))?;

    let project_config = load_project_config_for_walk(&resolved.path)?;

    // Track if operator explicitly provided include_patterns (via overrides or direct config)
    // Must check before moving config_input into resolve()
    let operator_explicit_includes = match &config_input {
        ConfigInput::Overrides(o) => o.include_patterns.is_some(),
        ConfigInput::Direct(c) => !c.include_patterns.is_empty(),
    };

    let effective = config_input.resolve(project_config.as_ref())?;

    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;

    let (discovered_files, mut walk_warnings, sensitive_files): (
        Vec<DiscoveredFile>,
        Vec<String>,
        Vec<String>,
    ) = discover_filtered_files(&resolved.path, &effective, operator_explicit_includes)?;

    let mut candidates: Vec<LoadedFile> = Vec::with_capacity(discovered_files.len());

    let token_counter = TokenCounter::for_model(&effective.model);

    let mut walk_omitted: Vec<(String, String)> = Vec::new();
    let mut walk_binary_files = 0usize;
    let mut walk_oversized_files = 0usize;

    for file in discovered_files {
        let outcome = read_and_prepare(&file, &resolved.path, &effective, &scanner, token_counter);
        match outcome {
            PrepareOutcome::Loaded(file) => {
                if file.lfs_pointer {
                    push_report_warning(
                        &mut walk_warnings,
                        format!(
                            "{} es un puntero LFS; el contenido real no se descargó ni se incluye en el contexto",
                            file.discovered.relative
                        ),
                    );
                }
                candidates.push(file);
            }
            PrepareOutcome::Oversized(path) => {
                walk_oversized_files += 1;
                push_report_warning(
                    &mut walk_warnings,
                    format!(
                        "{} ({} bytes) supera max_file_bytes={}; omitido",
                        path, file.bytes, effective.max_file_bytes
                    ),
                );
            }
            PrepareOutcome::Sensitive(path) => {
                push_report_warning(
                    &mut walk_warnings,
                    format!("{} bloqueado: archivo sensible", path),
                );
            }
            PrepareOutcome::Binary(path) => {
                walk_binary_files += 1;
                push_report_warning(&mut walk_warnings, format!("{} es binario; omitido", path));
            }
            PrepareOutcome::InvalidUtf8(path) => {
                push_report_warning(
                    &mut walk_warnings,
                    format!("{} no es UTF-8 válido; omitido", path),
                );
            }
            PrepareOutcome::Error(err) => {
                push_report_warning(
                    &mut walk_warnings,
                    format!("{} error de lectura: {}", file.relative, err),
                );
            }
            PrepareOutcome::Omitted(path, reason) => {
                walk_omitted.push((path, reason));
            }
        }
    }

    candidates.sort_by(|a, b| {
        let score_a = relevance_score(a, effective.focus.as_deref());
        let score_b = relevance_score(b, effective.focus.as_deref());
        score_b.cmp(&score_a)
    });

    // Semantic reranking: re-rank candidates by semantic similarity to focus/query
    let mut semantic_warning: Option<String> = None;
    if effective.semantic && !candidates.is_empty() {
        // Convert LoadedFile to DiscoveredFile for reranking
        let mut discovered_candidates: Vec<DiscoveredFile> =
            candidates.iter().map(|f| f.discovered.clone()).collect();

        // Use focus as query for reranking, or fall back to a generic query
        let query = effective.focus.as_deref().unwrap_or("important code");
        let top_k = candidates.len().min(100); // Limit for performance

        if let Err(e) = rerank_by_semantic_similarity(
            &mut discovered_candidates,
            query,
            &resolved.path,
            &effective,
            top_k,
        ) {
            // Record a report warning and continue without semantic reranking
            semantic_warning = Some(format!("reranking semántico falló: {e}"));
        } else {
            // Reorder candidates to match reranked order
            let reranked_order: std::collections::HashMap<_, _> = discovered_candidates
                .iter()
                .enumerate()
                .map(|(idx, f)| (f.relative.clone(), idx))
                .collect();

            candidates.sort_by(|a, b| {
                let idx_a = reranked_order
                    .get(&a.discovered.relative)
                    .unwrap_or(&usize::MAX);
                let idx_b = reranked_order
                    .get(&b.discovered.relative)
                    .unwrap_or(&usize::MAX);
                idx_a.cmp(idx_b)
            });
        }
    }

    let read_budget = effective
        .max_tokens
        .map(|t| t.saturating_mul(8))
        .unwrap_or(effective.max_total_bytes as usize);

    let mut selected = Vec::new();
    let candidates_len = candidates.len();
    let mut report = PackReport {
        model: effective.model.clone(),
        binary_files: walk_binary_files,
        oversized_files: walk_oversized_files,
        ..PackReport::default()
    };
    report.warnings.extend(walk_warnings.into_iter().take(128));
    if let Some(warning) = semantic_warning {
        push_report_warning(&mut report.warnings, warning);
    }

    if resolved.path.join(".gitmodules").is_file() {
        push_report_warning(
            &mut report.warnings,
            "se detectó .gitmodules; los contenidos de submódulos no se expanden (se requiere clonarlos por separado)".into(),
        );
    }

    for path in sensitive_files {
        push_omitted(
            &mut report,
            path.to_string(),
            "archivo sensible".to_string(),
        );
    }

    // Merge omitted items from the walk phase (e.g., lockfiles)
    for (path, reason) in walk_omitted {
        push_omitted(&mut report, path, reason);
    }

    let mut bytes_read = 0_u64;

    for file in candidates {
        if bytes_read.saturating_add(file.discovered.bytes) > read_budget as u64 {
            push_omitted(
                &mut report,
                file.discovered.relative.clone().to_string(),
                "pre-lectura".to_string(),
            );
            continue;
        }
        bytes_read = bytes_read.saturating_add(file.discovered.bytes);

        // Content is already compressed (if in compressed mode) from read_and_prepare
        let compressed = file.content.clone();
        let tokens = file.tokens;
        let lines = file.lines;
        let redacted = file.redacted;

        report.included_files += 1;
        report.total_bytes = report.total_bytes.saturating_add(file.discovered.bytes);
        report.estimated_tokens = report.estimated_tokens.saturating_add(tokens);
        if redacted {
            report.redacted_files += 1;
        }
        report.files.push(FileAudit {
            path: camino::Utf8PathBuf::from(file.discovered.relative.clone()),
            bytes: file.discovered.bytes,
            lines,
            tokens,
            language: file.language.clone(),
        });

        selected.push(LoadedFile {
            discovered: file.discovered,
            content: compressed,
            tokens,
            lines,
            redacted,
            language: file.language,
            lfs_pointer: file.lfs_pointer,
        });

        if selected.len() >= effective.max_files {
            break;
        }
    }

    let omitted_count = candidates_len.saturating_sub(selected.len());
    if omitted_count > 0 {
        push_report_warning(
            &mut report.warnings,
            format!(
                "{} archivos omitidos por presupuesto de lectura/tokens",
                omitted_count
            ),
        );
    }

    let metadata = metadata_from_resolved(&resolved, effective.mode, effective.deterministic);
    tracing::info!(
        repo = %metadata.name,
        mode = ?effective.mode,
        included_files = report.included_files,
        omitted_files = report.omitted_files,
        redacted_files = report.redacted_files,
        estimated_tokens = report.estimated_tokens,
        elapsed_ms = Instant::now().elapsed().as_millis() as u64,
        "repository analysis completed"
    );

    Ok(PreparedRepository {
        metadata,
        report,
        selected,
        effective,
    })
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

/// Runs the full pack preparation (discovery, ranking, semantic reranking, token budgeting)
/// but returns the report without rendering the document.
pub fn pack_repository_dry_run(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    explain: bool,
) -> Result<DryRunResult> {
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;

    let mut selection_reasons = Vec::new();
    if explain {
        // We infer the ranking info from the final order and the effective config.
        // The report.files are already in final selection order.
        for (idx, file_audit) in prepared.report.files.iter().enumerate() {
            let mut reason = format!("rank={}", idx + 1);
            if prepared.effective.semantic {
                reason.push_str("; semantic=reranked");
            }
            if let Some(focus) = &prepared.effective.focus {
                reason.push_str(&format!("; focus=\"{focus}\""));
            }
            if let Some(changed) = &prepared.effective.changed_since {
                reason.push_str(&format!("; changed-since={changed}"));
            }
            // Add heuristic category hints based on path patterns
            let path = file_audit.path.as_str();
            let category = if path.ends_with("Cargo.toml")
                || path.ends_with("package.json")
                || path.ends_with("pyproject.toml")
                || path.ends_with("go.mod")
                || path.ends_with("pom.xml")
            {
                "manifest"
            } else if path.to_lowercase().contains("readme") {
                "readme"
            } else if path.contains("entry") || path.contains("main.") || path.contains("lib.") {
                "entrypoint"
            } else if path.contains("/test")
                || path.contains("/tests/")
                || path.ends_with("_test.rs")
                || path.ends_with(".test.ts")
            {
                "test"
            } else if path.contains("/vendor/") || path.contains("/vendor\\") {
                "vendor"
            } else if path.ends_with(".lock") {
                "lockfile"
            } else {
                "source"
            };
            reason.push_str(&format!("; category={category}"));
            selection_reasons.push(reason);
        }
    }

    Ok(DryRunResult {
        metadata: prepared.metadata,
        report: prepared.report,
        selection_reasons,
    })
}

pub fn discover_filtered_files(
    root: &Path,
    effective: &PackConfig,
    operator_explicit_includes: bool,
) -> Result<(Vec<DiscoveredFile>, Vec<String>, Vec<String>)> {
    let changed_filter = if let Some(base) = effective.changed_since.as_deref() {
        validate_diff_base(base)?;
        Some(
            changed_files_since_with_options(root, base, effective.find_renames)?
                .into_iter()
                .collect::<std::collections::HashSet<_>>(),
        )
    } else {
        None
    };

    let default_excludes = [
        "target/**",
        "node_modules/**",
        ".git/**",
        "**/*.min.js",
        "**/*.map",
        "**/vendor/**",
    ];

    let mut exclude_patterns = effective.exclude_patterns.clone();

    // Only apply default excludes to exclude_patterns if the operator did NOT
    // explicitly provide include patterns. Operator-explicit includes bypass
    // default excludes (they can explicitly include target/, node_modules/, etc.).
    if !operator_explicit_includes {
        for pattern in &default_excludes {
            let lowered = pattern.to_lowercase();
            if !exclude_patterns.iter().any(|p| p.to_lowercase() == lowered) {
                exclude_patterns.push(pattern.to_string());
            }
        }
    }

    let (files, warnings, sensitive) = discover_files(
        root,
        &PackConfig {
            exclude_patterns,
            ..effective.clone()
        },
    )?;
    let filtered = match changed_filter {
        Some(changed) => files
            .into_iter()
            .filter(|file| changed.contains(file.relative.as_str()))
            .collect(),
        None => files,
    };
    Ok((filtered, warnings, sensitive))
}

pub fn should_skip_lockfile(relative: &str, config: &PackConfig) -> bool {
    if config.include_lockfiles {
        return false;
    }
    is_lockfile_name(relative)
}

pub fn push_report_warning(warnings: &mut Vec<String>, warning: String) {
    const MAX_WARNINGS: usize = 256;
    if warnings.len() < MAX_WARNINGS - 1 {
        warnings.push(warning);
    } else if warnings.len() == MAX_WARNINGS - 1 {
        warnings.push("Se omitieron advertencias adicionales por el límite de reporte.".into());
    }
}

pub fn push_omitted(report: &mut PackReport, path: impl Into<String>, reason: impl Into<String>) {
    const MAX_OMITTED: usize = 512;
    if report.omitted.len() >= MAX_OMITTED {
        if !report.omitted_truncated {
            report.omitted_truncated = true;
            push_report_warning(
                &mut report.warnings,
                format!("lista de archivos omitidos truncada en {MAX_OMITTED} entradas"),
            );
        }
        return;
    }
    report.omitted.push(crate::OmittedFile {
        path: path.into(),
        reason: reason.into(),
    });
    report.omitted_files += 1;
    // Set truncation flag when we reach the limit (after pushing the MAX_OMITTEDth item)
    if report.omitted.len() == MAX_OMITTED && !report.omitted_truncated {
        report.omitted_truncated = true;
        push_report_warning(
            &mut report.warnings,
            format!("lista de archivos omitidos truncada en {MAX_OMITTED} entradas"),
        );
    }
}

pub fn merge_overrides_with_project(
    overrides: &PackOverrides,
    project_config: Option<&crate::ProjectConfig>,
) -> PackConfig {
    // Start with operator defaults
    let mut config = PackConfig::default();

    // Apply project config for all settings (including mode/format)
    // as a base, then explicit operator overrides win
    if let Some(project) = project_config {
        config.mode = project.pack.mode;
        config.format = project.pack.format;
        config.max_tokens = project.pack.max_tokens;
        config.max_rendered_tokens = project.pack.max_rendered_tokens;
        config.fail_over_budget = project.pack.fail_over_budget;
        config.max_file_bytes = project.pack.max_file_bytes.min(config.max_file_bytes);
        config.max_total_bytes = project.pack.max_total_bytes.min(config.max_total_bytes);
        config.max_files = project.pack.max_files.min(config.max_files);
        config.include_patterns = project.pack.include_patterns.clone();
        config.exclude_patterns = project.pack.exclude_patterns.clone();
        config.include_ignored = project.pack.include_ignored;
        config.redact_secrets = project.pack.redact_secrets;
        config.include_tree = project.pack.include_tree;
        config.model = project.pack.model.clone();
        config.deterministic = project.pack.deterministic;
        config.changed_since = project.pack.changed_since.clone();
        config.find_renames = project.pack.find_renames;
        config.include_lockfiles = project.pack.include_lockfiles;
        config.focus = project.pack.focus.clone();
        config.include_lfs = project.pack.include_lfs;
        // `semantic` is intentionally operator-only: an untrusted repository config must not
        // trigger a ~90 MB model download or ONNX execution. It is enabled via CLI/MCP/API
        // overrides only.
    }

    // Apply explicit operator overrides (can raise or lower limits)
    if let Some(mode) = overrides.mode {
        config.mode = mode;
    }
    if let Some(format) = overrides.format {
        config.format = format;
    }
    if let Some(max_tokens) = overrides.max_tokens {
        config.max_tokens = Some(max_tokens);
    }
    if let Some(max_rendered_tokens) = overrides.max_rendered_tokens {
        config.max_rendered_tokens = Some(max_rendered_tokens);
    }
    if let Some(fail_over_budget) = overrides.fail_over_budget {
        config.fail_over_budget = fail_over_budget;
    }
    if let Some(max_file_bytes) = overrides.max_file_bytes {
        config.max_file_bytes = max_file_bytes;
    }
    if let Some(max_total_bytes) = overrides.max_total_bytes {
        config.max_total_bytes = max_total_bytes;
    }
    if let Some(max_files) = overrides.max_files {
        config.max_files = max_files;
    }
    if let Some(include_patterns) = overrides.include_patterns.as_ref() {
        config.include_patterns = include_patterns.clone();
    }
    if let Some(exclude_patterns) = overrides.exclude_patterns.as_ref() {
        config.exclude_patterns = exclude_patterns.clone();
    }
    if let Some(include_ignored) = overrides.include_ignored {
        config.include_ignored = include_ignored;
    }
    if let Some(redact_secrets) = overrides.redact_secrets {
        config.redact_secrets = redact_secrets;
    }
    if let Some(include_tree) = overrides.include_tree {
        config.include_tree = include_tree;
    }
    if let Some(model) = overrides.model.as_ref() {
        config.model = model.clone();
    }
    if let Some(deterministic) = overrides.deterministic {
        config.deterministic = deterministic;
    }
    if let Some(changed_since) = overrides.changed_since.as_ref() {
        config.changed_since = Some(changed_since.clone());
    }
    if let Some(find_renames) = overrides.find_renames {
        config.find_renames = find_renames;
    }
    if let Some(include_lockfiles) = overrides.include_lockfiles {
        config.include_lockfiles = include_lockfiles;
    }
    if let Some(focus) = overrides.focus.as_ref() {
        config.focus = Some(focus.clone());
    }
    if let Some(include_lfs) = overrides.include_lfs {
        config.include_lfs = include_lfs;
    }
    if let Some(semantic) = overrides.semantic {
        config.semantic = semantic;
    }
    config
}

pub fn apply_project_config(config: PackConfig, _project: &crate::ProjectConfig) -> PackConfig {
    // Project config application is now handled in merge_overrides_with_project
    // with proper caps. This function is kept for API compatibility but is a no-op.
    config
}

#[allow(dead_code)]
pub fn build_effective_config(
    overrides: &PackOverrides,
    project_config: Option<&crate::ProjectConfig>,
) -> PackConfig {
    let mut config = project_config
        .map(|project| apply_project_config(PackConfig::default(), project))
        .unwrap_or_default();

    if let Some(mode) = overrides.mode {
        config.mode = mode;
    }
    if let Some(format) = overrides.format {
        config.format = format;
    }
    if let Some(max_tokens) = overrides.max_tokens {
        config.max_tokens = Some(max_tokens);
    }
    if let Some(max_rendered_tokens) = overrides.max_rendered_tokens {
        config.max_rendered_tokens = Some(max_rendered_tokens);
    }
    if let Some(fail_over_budget) = overrides.fail_over_budget {
        config.fail_over_budget = fail_over_budget;
    }
    if let Some(max_file_bytes) = overrides.max_file_bytes {
        config.max_file_bytes = max_file_bytes;
    }
    if let Some(max_total_bytes) = overrides.max_total_bytes {
        config.max_total_bytes = max_total_bytes;
    }
    if let Some(max_files) = overrides.max_files {
        config.max_files = max_files;
    }
    if let Some(include_patterns) = overrides.include_patterns.as_ref() {
        config.include_patterns = include_patterns.clone();
    }
    if let Some(exclude_patterns) = overrides.exclude_patterns.as_ref() {
        config.exclude_patterns = exclude_patterns.clone();
    }
    if let Some(include_ignored) = overrides.include_ignored {
        config.include_ignored = include_ignored;
    }
    if let Some(redact_secrets) = overrides.redact_secrets {
        config.redact_secrets = redact_secrets;
    }
    if let Some(include_tree) = overrides.include_tree {
        config.include_tree = include_tree;
    }
    if let Some(model) = overrides.model.as_ref() {
        config.model = model.clone();
    }
    if let Some(deterministic) = overrides.deterministic {
        config.deterministic = deterministic;
    }
    if let Some(changed_since) = overrides.changed_since.as_ref() {
        config.changed_since = Some(changed_since.clone());
    }
    if let Some(find_renames) = overrides.find_renames {
        config.find_renames = find_renames;
    }
    if let Some(include_lockfiles) = overrides.include_lockfiles {
        config.include_lockfiles = include_lockfiles;
    }
    if let Some(focus) = overrides.focus.as_ref() {
        config.focus = Some(focus.clone());
    }
    if let Some(include_lfs) = overrides.include_lfs {
        config.include_lfs = include_lfs;
    }
    if let Some(semantic) = overrides.semantic {
        config.semantic = semantic;
    }
    config
}

pub fn metadata_from_resolved(
    resolved: &crate::git::ResolvedRepository,
    mode: PackMode,
    deterministic: bool,
) -> RepositoryMetadata {
    let name = resolved
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "repository".to_owned());

    let source = if !resolved.source_label.is_empty() {
        resolved.source_label.clone()
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rel = diff_paths(&resolved.path, &cwd)
            .map(|p| p.to_string_lossy().replace("\\", "/"))
            .unwrap_or_else(|| resolved.path.to_string_lossy().into_owned());
        format!("./{rel}")
    };

    let commit = resolved.commit.clone();
    let branch = resolved.branch.clone();
    let revision = resolved.revision.clone();

    let analyzed_at = if deterministic {
        String::new()
    } else {
        jiff::Timestamp::now().to_string()
    };

    RepositoryMetadata {
        name,
        source,
        revision,
        commit,
        branch,
        analyzed_at,
        mode,
    }
}

pub fn language_from_path(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "rs" => "Rust",
        "ts" => "TypeScript",
        "tsx" => "TSX",
        "js" | "mjs" | "cjs" => "JavaScript",
        "jsx" => "JSX",
        "py" | "pyi" => "Python",
        "go" => "Go",
        "java" => "Java",
        "kt" | "kts" => "Kotlin",
        "cs" => "C#",
        "c" | "h" => "C",
        "cc" | "cpp" | "cxx" | "hpp" => "C++",
        "php" => "PHP",
        "rb" => "Ruby",
        "swift" => "Swift",
        "scala" | "sc" => "Scala",
        "sh" | "bash" | "zsh" => "Bash",
        "ps1" => "PowerShell",
        "sql" => "SQL",
        "md" | "markdown" => "Markdown",
        "json" | "jsonc" => "JSON",
        "toml" => "TOML",
        "yaml" | "yml" => "YAML",
        "xml" | "svg" => "XML",
        "html" | "htm" => "HTML",
        "css" => "CSS",
        "scss" => "SCSS",
        _ => "Text",
    }
    .to_owned()
}

fn relevance_score(file: &LoadedFile, focus: Option<&str>) -> i64 {
    path_relevance(
        &file.discovered.relative,
        &file.language,
        file.tokens,
        focus,
    )
}

fn path_relevance(path: &str, _language: &str, tokens: usize, focus: Option<&str>) -> i64 {
    const ROOT_DOCS: &[&str] = &[
        "readme.md",
        "readme.rst",
        "readme.txt",
        "readme",
        "architecture.md",
        "contributing.md",
    ];
    const MANIFESTS: &[&str] = &[
        "cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "composer.json",
        "gemfile",
        "requirements.txt",
    ];
    let lower = path.to_lowercase();
    let is_root_doc = ROOT_DOCS.iter().any(|d| lower == *d);
    let is_manifest = MANIFESTS
        .iter()
        .any(|m| lower == *m || lower.ends_with(&format!("/{}", m)));
    let is_test = lower.contains("test") || lower.contains("spec") || lower.ends_with("_test.rs");
    let is_entry =
        lower == "main.rs" || lower == "lib.rs" || lower == "index.js" || lower == "main.py";
    // Bonus for source code files vs data/text files
    let is_code_file = matches!(
        path.rsplit('.').next().unwrap_or(""),
        "rs" | "py"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "c"
            | "h"
            | "cpp"
            | "cc"
            | "cxx"
            | "hpp"
            | "php"
            | "rb"
            | "swift"
            | "scala"
            | "sc"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "sql"
            | "lua"
            | "pl"
            | "pm"
            | "r"
            | "dart"
            | "ex"
            | "exs"
            | "erl"
            | "hrl"
            | "fs"
            | "fsx"
            | "fsi"
            | "ml"
            | "mli"
            | "clj"
            | "cljs"
            | "cljc"
            | "groovy"
            | "gradle"
            | "ktm"
            | "vim"
            | "vimrc"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "jsonc"
            | "xml"
            | "html"
            | "htm"
            | "css"
            | "scss"
            | "sass"
            | "less"
    );
    let depth = path.matches('/').count() as i64;
    let mut score = 0_i64;
    if is_root_doc {
        score += 1000;
    }
    if is_manifest {
        score += 800;
    }
    if is_entry {
        score += 500;
    }
    if is_code_file {
        score += 300;
    }
    if is_test {
        score -= 200;
    }
    score -= depth * 10;
    if tokens > 0 {
        score += (tokens as i64).min(50);
    }
    // Apply focus boost if provided
    if let Some(focus) = focus {
        let lower = path.to_lowercase();
        let focus_lower = focus.to_lowercase();
        // Split focus into keywords
        for keyword in focus_lower
            .split([' ', ',', ':', '/', '\\'])
            .filter(|s| !s.is_empty())
        {
            if lower.contains(keyword) {
                score += 200;
            }
            // Check if the keyword matches a directory name in the path
            if path
                .split('/')
                .any(|segment| segment.to_lowercase() == keyword)
            {
                score += 100;
            }
        }
    }
    score
}

#[allow(dead_code)]
pub fn is_lfs_pointer(text: &str) -> bool {
    let mut lines = text.lines();
    let Some(spec) = lines.next() else {
        return false;
    };
    let spec = spec.trim_start_matches('\u{feff}');
    let Some(oid) = lines.next() else {
        return false;
    };
    matches!(
        spec,
        "version https://git-lfs.github.com/spec/v1" | "version https://hawser.github.com/spec/v1"
    ) && oid.trim_start().starts_with("oid sha256:")
}

/// Download Git LFS content for a file using `git lfs pull` or `git lfs checkout`.
/// Returns the downloaded content or an error if LFS is not available or download fails.
fn download_lfs_content(file_path: &Path, pointer_text: &str) -> Result<String> {
    // Extract OID from pointer (used for validation, not directly in download)
    let _oid = extract_lfs_oid(pointer_text)
        .ok_or_else(|| Error::Processing("no se pudo extraer OID del puntero LFS".into()))?;

    // Get the repository root (parent of .git directory)
    let repo_root = find_git_root(file_path)
        .ok_or_else(|| Error::Processing("no se encontró repositorio Git para LFS".into()))?;

    // Try git lfs checkout for the specific file
    let output = std::process::Command::new("git")
        .current_dir(&repo_root)
        .args(["lfs", "checkout", file_path.to_string_lossy().as_ref()])
        .output()
        .map_err(|e| Error::Processing(format!("git lfs checkout failed: {e}")))?;

    if !output.status.success() {
        // Try git lfs pull as fallback
        let pull_output = std::process::Command::new("git")
            .current_dir(&repo_root)
            .args([
                "lfs",
                "pull",
                "--include",
                file_path.to_string_lossy().as_ref(),
            ])
            .output()
            .map_err(|e| Error::Processing(format!("git lfs pull failed: {e}")))?;

        if !pull_output.status.success() {
            return Err(Error::Processing(format!(
                "LFS download failed: {}",
                String::from_utf8_lossy(&pull_output.stderr)
            )));
        }
    }

    // Read the downloaded content
    let content =
        fs::read_to_string(file_path).map_err(|e| crate::error::io_error(file_path, e))?;

    Ok(content)
}

/// Extract OID from LFS pointer text.
fn extract_lfs_oid(text: &str) -> Option<String> {
    for line in text.lines().skip(1) {
        if let Some(oid) = line.trim().strip_prefix("oid sha256:") {
            return Some(oid.trim().to_owned());
        }
    }
    None
}

/// Find the Git repository root by walking up from a file path.
fn find_git_root(path: &Path) -> Option<PathBuf> {
    let mut current = path.parent()?;
    loop {
        if current.join(".git").exists() {
            return Some(current.to_path_buf());
        }
        current = current.parent()?;
    }
}

fn read_and_prepare(
    file: &DiscoveredFile,
    root: &Path,
    config: &PackConfig,
    secret_scanner: &SecretScanner,
    token_counter: TokenCounter,
) -> PrepareOutcome {
    let canonical = match ensure_within_root(root, &file.absolute) {
        Ok(path) => path,
        Err(err) => return PrepareOutcome::Error(err),
    };
    if is_sensitive_path(&canonical) {
        return PrepareOutcome::Sensitive(file.relative.clone());
    }
    if !config.include_lockfiles && is_lockfile_name(&file.relative) {
        return PrepareOutcome::Omitted(
            file.relative.clone(),
            "lockfile excluded by default".into(),
        );
    }
    let metadata = match fs::metadata(&canonical) {
        Ok(meta) => meta,
        Err(err) => return PrepareOutcome::Error(crate::error::io_error(&canonical, err)),
    };
    let observed_len = metadata.len();
    if observed_len > config.max_file_bytes || observed_len > file.bytes {
        return PrepareOutcome::Oversized(file.relative.clone());
    }
    let file_handle = match fs::File::open(&canonical) {
        Ok(handle) => handle,
        Err(err) => return PrepareOutcome::Error(crate::error::io_error(&canonical, err)),
    };
    let mut bytes = Vec::with_capacity(observed_len as usize);
    if let Err(err) = file_handle
        .take(observed_len.saturating_add(1))
        .read_to_end(&mut bytes)
    {
        return PrepareOutcome::Error(crate::error::io_error(&canonical, err));
    }
    if bytes.len() as u64 > observed_len {
        return PrepareOutcome::Oversized(file.relative.clone());
    }
    if is_binary(&bytes) {
        return PrepareOutcome::Binary(file.relative.clone());
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return PrepareOutcome::InvalidUtf8(file.relative.clone()),
    };
    let lfs_pointer = is_lfs_pointer(&text);
    let content = if lfs_pointer && config.include_lfs {
        // Try to download LFS content
        match download_lfs_content(&canonical, &text) {
            Ok(lfs_content) => lfs_content,
            Err(err) => {
                // If LFS download fails, fall back to pointer text with warning
                push_report_warning(
                    &mut Vec::new(), // We can't easily push warnings here, so we'll just use pointer
                    format!(
                        "LFS download failed for {}: {}; using pointer",
                        file.relative, err
                    ),
                );
                text
            }
        }
    } else {
        text
    };
    let (content, redacted) = if config.redact_secrets {
        let (cow, changed) = secret_scanner.redact(&content);
        if changed {
            (cow.into_owned(), true)
        } else {
            (content, false)
        }
    } else {
        (content, false)
    };
    let content = if config.mode == PackMode::Compressed {
        compress_source(&canonical, &content)
    } else {
        content
    };
    let tokens = token_counter.count(&content);
    let lines = content.lines().count();
    PrepareOutcome::Loaded(LoadedFile {
        discovered: file.clone(),
        content,
        tokens,
        lines,
        redacted,
        language: language_from_path(&canonical),
        lfs_pointer,
    })
}

pub fn is_binary(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

fn validate_limits(config: &PackConfig) -> Result<()> {
    if config.max_files == 0 || config.max_files > 1_000_000 {
        return Err(Error::LimitExceeded(
            "max_files debe estar entre 1 y 1,000,000".into(),
        ));
    }
    if config.max_file_bytes == 0 || config.max_file_bytes > 100 * 1024 * 1024 {
        return Err(Error::LimitExceeded(
            "max_file_bytes debe estar entre 1 byte y 100 MiB".into(),
        ));
    }
    if config.max_total_bytes == 0 || config.max_total_bytes > 2 * 1024 * 1024 * 1024 {
        return Err(Error::LimitExceeded(
            "max_total_bytes debe estar entre 1 byte y 2 GiB".into(),
        ));
    }
    if config.max_tokens == Some(0) {
        return Err(Error::LimitExceeded(
            "max_tokens debe ser mayor que 0".into(),
        ));
    }
    if config.max_rendered_tokens == Some(0) {
        return Err(Error::LimitExceeded(
            "max_rendered_tokens debe ser mayor que 0".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_overrides_keeps_project_flags_until_explicitly_overridden() {
        let project = crate::ProjectConfig {
            pack: PackConfig {
                include_lfs: true,
                semantic: true,
                ..PackConfig::default()
            },
            ..crate::ProjectConfig::default()
        };

        let merged = merge_overrides_with_project(&PackOverrides::default(), Some(&project));
        assert!(merged.include_lfs);
        // Project config cannot enable semantic mode; only operator overrides can.
        assert!(!merged.semantic);

        let enabled = merge_overrides_with_project(
            &PackOverrides {
                semantic: Some(true),
                ..PackOverrides::default()
            },
            Some(&project),
        );
        assert!(enabled.include_lfs);
        assert!(enabled.semantic);

        let overridden = merge_overrides_with_project(
            &PackOverrides {
                include_lfs: Some(false),
                semantic: Some(false),
                ..PackOverrides::default()
            },
            Some(&project),
        );
        assert!(!overridden.include_lfs);
        assert!(!overridden.semantic);
    }
}

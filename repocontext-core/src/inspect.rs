use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, Read},
    path::Path,
    time::{Duration, Instant},
};

use jiff::Timestamp;
use rayon::prelude::*;
use regex::RegexBuilder;

use crate::{
    AuditReport, BatchFileItem, BatchFileRequest, BatchReadResult, DiffResult, Error, FileAudit,
    FileEntry, FileList, FileSlice, OutlineBatchResult, OutputFormat, PackChunk, PackConfig,
    PackMode, PackOverrides, PackReport, PackResult, ProjectTree, RepositoryMetadata, Result,
    SearchFileCount, SearchMatch, SearchMode, SearchOptions, SearchResult, SplitMetric,
    SplitPackResult, SymbolOutline,
    compress::{compress_source, extract_symbols_outline},
    format::{self, OwnedRenderFile, RenderFile},
    git::{
        RepoSource, changed_files_since_with_options, collect_git_diff, resolve_source,
        validate_diff_base,
    },
    security::{
        SecretScanner, ensure_within_root, ensure_within_root_canonical, is_sensitive_path,
        is_template_file,
    },
    tokens::TokenCounter,
    walker::{
        DiscoveredFile, discover_files, is_lockfile_name,
        project_include_targets_default_build_dirs,
    },
};

struct LoadedFile {
    discovered: DiscoveredFile,
    content: String,
    tokens: usize,
    lines: usize,
    redacted: bool,
    language: String,
    lfs_pointer: bool,
}

enum PrepareOutcome {
    Loaded(LoadedFile),
    Oversized(String),
    Sensitive(String),
    Binary(String),
    InvalidUtf8(String),
    Error(Error),
}

struct PreparedRepository {
    metadata: RepositoryMetadata,
    report: PackReport,
    selected: Vec<LoadedFile>,
    effective: PackConfig,
}

pub fn pack_repository(
    source: &str,
    revision: Option<String>,
    config: PackConfig,
) -> Result<PackResult> {
    let prepared = prepare_repository(source, revision, ConfigInput::Direct(config))?;
    render_prepared(prepared)
}

pub fn pack_repository_with_overrides(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
) -> Result<PackResult> {
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;
    render_prepared(prepared)
}

/// Packs a repository into multiple self-contained chunks, each bounded by
/// `max_tokens_per_chunk` on file boundaries.
///
/// A single file that exceeds `max_tokens_per_chunk` is never truncated mid-file; it is
/// placed into its own chunk and recorded in `report.warnings`.
pub fn pack_repository_split_with_overrides(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    max_tokens_per_chunk: usize,
) -> Result<SplitPackResult> {
    pack_repository_split_with_metric(
        source,
        revision,
        overrides,
        max_tokens_per_chunk,
        SplitMetric::Content,
    )
}

/// Like [`pack_repository_split_with_overrides`], but lets the caller choose
/// whether chunk boundaries are based on content tokens or the fully rendered
/// chunk (including tree and markup overhead).
pub fn pack_repository_split_with_metric(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    max_tokens_per_chunk: usize,
    split_by: SplitMetric,
) -> Result<SplitPackResult> {
    if max_tokens_per_chunk == 0 {
        return Err(Error::Config(
            "el tamaño máximo de tokens por parte debe ser mayor que cero".into(),
        ));
    }
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;
    render_prepared_split(prepared, max_tokens_per_chunk, split_by)
}

pub fn audit_repository(
    source: &str,
    revision: Option<String>,
    mut config: PackConfig,
) -> Result<AuditReport> {
    config.include_tree = false;
    // A very large explicit budget prevents a repository config from silently truncating audits.
    config.max_tokens = Some(usize::MAX);
    let prepared = prepare_repository(source, revision, ConfigInput::Direct(config))?;
    Ok(build_audit_report(prepared))
}

pub fn audit_repository_with_overrides(
    source: &str,
    revision: Option<String>,
    mut overrides: PackOverrides,
) -> Result<AuditReport> {
    overrides.include_tree = Some(false);
    overrides.max_tokens = Some(usize::MAX);
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;
    Ok(build_audit_report(prepared))
}

pub fn get_project_tree(
    source: &str,
    revision: Option<String>,
    config: PackConfig,
) -> Result<ProjectTree> {
    get_project_tree_inner(source, revision, ConfigInput::Direct(config))
}

pub fn get_project_tree_with_overrides(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
) -> Result<ProjectTree> {
    get_project_tree_inner(source, revision, ConfigInput::Overrides(overrides))
}

enum ConfigInput {
    Direct(PackConfig),
    Overrides(PackOverrides),
}

impl ConfigInput {
    fn resolve(self, project_config: Option<&crate::ProjectConfig>) -> Result<PackConfig> {
        match self {
            Self::Direct(config) => {
                validate_limits(&config)?;
                let effective = project_config
                    .map(|project| apply_project_config(config.clone(), project))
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

/// Load `repocontext.toml` and drop project include patterns that would re-enable
/// default build/dependency directories (`target/`, `node_modules/`, ...).
///
/// The project file is untrusted: `include_patterns = ["**/*"]` must not defeat the
/// walker's default exclusions. Operator-supplied includes are handled separately and
/// keep their explicit bypass.
fn load_project_config_for_walk(root: &Path) -> Result<Option<crate::ProjectConfig>> {
    let Some(mut config) = crate::load_project_config(root)? else {
        return Ok(None);
    };
    let mut kept = Vec::with_capacity(config.pack.include_patterns.len());
    for pattern in std::mem::take(&mut config.pack.include_patterns) {
        if !project_include_targets_default_build_dirs(root, &pattern)? {
            kept.push(pattern);
        }
    }
    config.pack.include_patterns = kept;
    Ok(Some(config))
}

fn prepare_repository(
    source: &str,
    revision: Option<String>,
    input: ConfigInput,
) -> Result<PreparedRepository> {
    let started = Instant::now();
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let root = &resolved.path;
    let project_config = load_project_config_for_walk(root)?;
    let custom_secret_patterns = project_config
        .as_ref()
        .map(|c| c.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let secret_scanner = SecretScanner::new(&custom_secret_patterns)?;
    let effective = input.resolve(project_config.as_ref())?;
    let token_counter = TokenCounter::for_model(&effective.model);

    let (discovered, walk_warnings, sensitive_files) = discover_filtered_files(root, &effective)?;
    let mut report = PackReport {
        model: effective.model.clone(),
        ..PackReport::default()
    };
    report.warnings.extend(walk_warnings.into_iter().take(128));
    if root.join(".gitmodules").is_file() {
        push_report_warning(
            &mut report,
            "se detectó .gitmodules; los contenidos de submódulos no se expanden (se requiere clonarlos por separado)"
                .into(),
        );
    }
    for path in sensitive_files {
        report.omitted_files += 1;
        push_omitted(
            &mut report,
            path,
            "archivo sensible (secretos/credenciales)",
        );
    }
    // Rank by metadata before reserving read/byte budgets. Otherwise a relevant file
    // that the walker visits late (or that sorts late) is dropped before its score is
    // known. The final token allocation still re-ranks with real token counts.
    let mut discovered = discovered;
    discovered.sort_by(|a, b| {
        metadata_relevance(b)
            .cmp(&metadata_relevance(a))
            .then_with(|| a.relative.cmp(&b.relative))
    });
    let mut candidates = Vec::new();
    let mut reserved_bytes = 0_u64;
    let mut estimated_read_tokens = 0_usize;
    let pre_read_budget = effective
        .max_tokens
        .map(|tokens| tokens.saturating_mul(2).max(1));
    for file in discovered {
        if should_skip_lockfile(&file.relative, &effective) {
            report.omitted_files += 1;
            push_omitted(
                &mut report,
                &file.relative,
                "lockfile omitido por defecto (active include_lockfiles para incluirlo)",
            );
            continue;
        }
        if file.bytes > effective.max_file_bytes {
            report.oversized_files += 1;
            report.omitted_files += 1;
            push_omitted(
                &mut report,
                &file.relative,
                format!("supera max_file_bytes={}", effective.max_file_bytes),
            );
            continue;
        }
        if reserved_bytes.saturating_add(file.bytes) > effective.max_total_bytes {
            report.omitted_files += 1;
            push_omitted(
                &mut report,
                &file.relative,
                format!("supera max_total_bytes={}", effective.max_total_bytes),
            );
            push_report_warning(
                &mut report,
                format!(
                    "{} omitido por el límite agregado max_total_bytes={} bytes",
                    file.relative, effective.max_total_bytes
                ),
            );
            continue;
        }
        if let Some(budget) = pre_read_budget
            && estimated_read_tokens >= budget
        {
            report.omitted_files += 1;
            push_omitted(
                &mut report,
                &file.relative,
                "excede el tope de pre-lectura de max_tokens",
            );
            continue;
        }
        reserved_bytes = reserved_bytes.saturating_add(file.bytes);
        estimated_read_tokens =
            estimated_read_tokens.saturating_add(estimated_tokens_for_bytes(file.bytes));
        candidates.push(file);
    }

    // Read, redact, optionally compress, and tokenize in parallel.
    let outcomes: Vec<PrepareOutcome> = candidates
        .par_iter()
        .map(|file| read_and_prepare(file, root, &effective, &secret_scanner, token_counter))
        .collect();

    let mut loaded = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        match outcome {
            PrepareOutcome::Loaded(file) => {
                if file.lfs_pointer {
                    push_report_warning(
                        &mut report,
                        format!(
                            "{} es un puntero LFS; el contenido real no se descargó ni se incluye en el contexto",
                            file.discovered.relative
                        ),
                    );
                }
                loaded.push(file);
            }
            PrepareOutcome::Oversized(path) => {
                report.oversized_files += 1;
                report.omitted_files += 1;
                push_omitted(
                    &mut report,
                    &path,
                    "supera max_file_bytes o cambió de tamaño",
                );
            }
            PrepareOutcome::Sensitive(path) => {
                report.omitted_files += 1;
                push_omitted(
                    &mut report,
                    &path,
                    "archivo sensible (secretos/credenciales)",
                );
            }
            PrepareOutcome::Binary(path) => {
                report.binary_files += 1;
                report.omitted_files += 1;
                push_omitted(&mut report, &path, "archivo binario");
                push_report_warning(&mut report, format!("archivo binario omitido: {path}"));
            }
            PrepareOutcome::InvalidUtf8(path) => {
                report.binary_files += 1;
                report.omitted_files += 1;
                push_omitted(&mut report, &path, "UTF-8 inválido");
                push_report_warning(&mut report, format!("UTF-8 inválido omitido: {path}"));
            }
            PrepareOutcome::Error(err) => {
                report.omitted_files += 1;
                push_omitted(&mut report, "(desconocido)", err.to_string());
                push_report_warning(&mut report, err.to_string());
            }
        }
    }
    // Rank by relevance before spending the token budget, so a tight budget keeps
    // manifests, entrypoints and source files instead of whichever paths sort first.
    // Ties fall back to path order, keeping selection deterministic.
    loaded.sort_by(|a, b| {
        relevance_score(b)
            .cmp(&relevance_score(a))
            .then_with(|| a.discovered.relative.cmp(&b.discovered.relative))
    });

    let mut budget = effective.max_tokens.unwrap_or(usize::MAX);
    let mut selected = Vec::with_capacity(loaded.len());
    for file in loaded {
        if file.tokens > budget {
            report.omitted_files += 1;
            push_omitted(
                &mut report,
                &file.discovered.relative,
                "excede el presupuesto de tokens",
            );
            continue;
        }
        budget = budget.saturating_sub(file.tokens);
        report.included_files += 1;
        report.total_bytes = report.total_bytes.saturating_add(file.discovered.bytes);
        report.estimated_tokens = report.estimated_tokens.saturating_add(file.tokens);
        if file.redacted {
            report.redacted_files += 1;
        }
        report.files.push(FileAudit {
            path: camino::Utf8PathBuf::from(file.discovered.relative.clone()),
            bytes: file.discovered.bytes,
            lines: file.lines,
            tokens: file.tokens,
            language: file.language.clone(),
        });
        selected.push(file);
    }
    // Render and audit in path order for readable, reproducible output; only the
    // budget allocation depends on relevance.
    selected.sort_by(|a, b| a.discovered.relative.cmp(&b.discovered.relative));
    report
        .files
        .sort_by(|a, b| a.path.as_str().cmp(b.path.as_str()));

    let metadata = metadata_from_resolved(&resolved, effective.mode, effective.deterministic);
    tracing::info!(
        repo = %metadata.name,
        mode = ?effective.mode,
        included_files = report.included_files,
        omitted_files = report.omitted_files,
        redacted_files = report.redacted_files,
        estimated_tokens = report.estimated_tokens,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "repository analysis completed"
    );

    Ok(PreparedRepository {
        metadata,
        report,
        selected,
        effective,
    })
}

fn render_prepared(mut prepared: PreparedRepository) -> Result<PackResult> {
    let tree = if prepared.effective.include_tree {
        let paths: Vec<&str> = prepared
            .report
            .files
            .iter()
            .map(|f| f.path.as_str())
            .collect();
        build_tree(&paths)
    } else {
        String::new()
    };
    let mut rendered: Vec<OwnedRenderFile> = prepared
        .selected
        .into_iter()
        .map(|file| OwnedRenderFile {
            path: file.discovered.relative,
            language: file.language,
            content: file.content,
            lines: file.lines,
            tokens: file.tokens,
            redacted: file.redacted,
        })
        .collect();
    let content = format::render(
        prepared.effective.format,
        &prepared.metadata,
        &prepared.report,
        &tree,
        &mut rendered,
    );
    let rendered_tokens = TokenCounter::for_model(&prepared.effective.model).count(&content);
    prepared.report.rendered_tokens = rendered_tokens;
    let content_tokens = prepared.report.estimated_tokens;
    if let Some(limit) = prepared.effective.max_rendered_tokens {
        if rendered_tokens > limit {
            let message = format!(
                "el documento renderizado ({rendered_tokens} tokens incluyendo árbol/marcado) supera max_rendered_tokens={limit} (contenido={content_tokens} tokens)"
            );
            if prepared.effective.fail_over_budget {
                return Err(Error::LimitExceeded(message));
            }
            push_report_warning(&mut prepared.report, message);
        }
    } else if let Some(limit) = prepared.effective.max_tokens
        && rendered_tokens > limit
    {
        push_report_warning(
            &mut prepared.report,
            format!(
                "el documento renderizado ({rendered_tokens} tokens incluyendo árbol/marcado) supera max_tokens={limit} (contenido={content_tokens} tokens)"
            ),
        );
    }
    Ok(PackResult {
        content,
        report: prepared.report,
        metadata: prepared.metadata,
    })
}

fn render_prepared_split(
    mut prepared: PreparedRepository,
    max_tokens_per_chunk: usize,
    split_by: SplitMetric,
) -> Result<SplitPackResult> {
    let mut groups: Vec<Vec<&LoadedFile>> = Vec::new();
    let mut current: Vec<&LoadedFile> = Vec::new();

    for file in &prepared.selected {
        if file.tokens > max_tokens_per_chunk {
            push_report_warning(
                &mut prepared.report,
                format!(
                    "{} ({} tokens de contenido) supera el presupuesto de {} tokens por parte; se colocó en su propia parte",
                    file.discovered.relative, file.tokens, max_tokens_per_chunk
                ),
            );
        }
        let over_budget = if current.is_empty() {
            false
        } else {
            match split_by {
                SplitMetric::Content => {
                    let tokens: usize = current.iter().map(|file| file.tokens).sum();
                    tokens.saturating_add(file.tokens) > max_tokens_per_chunk
                }
                SplitMetric::Rendered => {
                    let mut candidate = current.clone();
                    candidate.push(file);
                    render_chunk_group(&prepared, &candidate).rendered_tokens > max_tokens_per_chunk
                }
            }
        };
        if over_budget {
            groups.push(std::mem::take(&mut current));
        }
        current.push(file);
    }
    if !current.is_empty() || groups.is_empty() {
        groups.push(current);
    }

    let total = groups.len();
    let mut chunks = Vec::with_capacity(total);
    for (idx, group) in groups.into_iter().enumerate() {
        let chunk = render_chunk_group(&prepared, &group);
        if chunk.rendered_tokens > max_tokens_per_chunk {
            push_report_warning(
                &mut prepared.report,
                format!(
                    "la parte {}/{} renderiza {} tokens (incluyendo árbol/marcado), por encima del presupuesto de {} tokens",
                    idx + 1,
                    total,
                    chunk.rendered_tokens,
                    max_tokens_per_chunk
                ),
            );
        }
        chunks.push(PackChunk {
            index: idx + 1,
            total,
            content: chunk.content,
            included_files: chunk.report.included_files,
            estimated_tokens: chunk.report.estimated_tokens,
            rendered_tokens: chunk.rendered_tokens,
            total_bytes: chunk.report.total_bytes,
            files: chunk.file_paths,
        });
    }

    Ok(SplitPackResult {
        chunks,
        report: prepared.report,
        metadata: prepared.metadata,
    })
}

struct RenderedChunk {
    content: String,
    report: PackReport,
    file_paths: Vec<String>,
    rendered_tokens: usize,
}

fn render_chunk_group(prepared: &PreparedRepository, group: &[&LoadedFile]) -> RenderedChunk {
    let mut chunk_report = PackReport {
        model: prepared.report.model.clone(),
        ..PackReport::default()
    };
    let mut file_paths = Vec::with_capacity(group.len());
    let mut rendered: Vec<RenderFile<'_>> = Vec::with_capacity(group.len());
    for file in group {
        chunk_report.included_files += 1;
        chunk_report.total_bytes = chunk_report
            .total_bytes
            .saturating_add(file.discovered.bytes);
        chunk_report.estimated_tokens = chunk_report.estimated_tokens.saturating_add(file.tokens);
        if file.redacted {
            chunk_report.redacted_files += 1;
        }
        chunk_report.files.push(FileAudit {
            path: camino::Utf8PathBuf::from(file.discovered.relative.clone()),
            bytes: file.discovered.bytes,
            lines: file.lines,
            tokens: file.tokens,
            language: file.language.clone(),
        });
        file_paths.push(file.discovered.relative.clone());
        rendered.push(RenderFile {
            path: &file.discovered.relative,
            language: &file.language,
            content: &file.content,
            lines: file.lines,
            tokens: file.tokens,
            redacted: file.redacted,
        });
    }
    let tree = if prepared.effective.include_tree {
        let paths: Vec<&str> = file_paths.iter().map(String::as_str).collect();
        build_tree(&paths)
    } else {
        String::new()
    };
    let content = format::render(
        prepared.effective.format,
        &prepared.metadata,
        &chunk_report,
        &tree,
        &mut rendered,
    );
    let rendered_tokens = TokenCounter::for_model(&prepared.effective.model).count(&content);
    RenderedChunk {
        content,
        report: chunk_report,
        file_paths,
        rendered_tokens,
    }
}

fn build_audit_report(prepared: PreparedRepository) -> AuditReport {
    let mut languages: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for file in &prepared.report.files {
        let entry = languages.entry(file.language.clone()).or_default();
        entry.0 += 1;
        entry.1 += file.tokens;
    }
    let by_language = languages
        .into_iter()
        .map(|(name, (count, tokens))| (name, count, tokens))
        .collect();
    AuditReport {
        repository: prepared.metadata,
        totals: prepared.report,
        by_language,
    }
}

fn discover_filtered_files(
    root: &Path,
    effective: &PackConfig,
) -> Result<(Vec<DiscoveredFile>, Vec<String>, Vec<String>)> {
    let changed_filter = if let Some(base) = effective.changed_since.as_deref() {
        validate_diff_base(base)?;
        Some(
            changed_files_since_with_options(root, base, effective.find_renames)?
                .into_iter()
                .collect::<std::collections::BTreeSet<String>>(),
        )
    } else {
        None
    };
    let (discovered, walk_warnings, sensitive_files) = discover_files(root, effective)?;
    let filtered = match changed_filter {
        Some(changed) => discovered
            .into_iter()
            .filter(|file| changed.contains(file.relative.as_str()))
            .collect(),
        None => discovered,
    };
    Ok((filtered, walk_warnings, sensitive_files))
}

fn should_skip_lockfile(relative: &str, config: &PackConfig) -> bool {
    if config.include_lockfiles || !is_lockfile_name(relative) {
        return false;
    }
    let name = relative
        .rsplit('/')
        .next()
        .unwrap_or(relative)
        .to_ascii_lowercase();
    !config.include_patterns.iter().any(|pattern| {
        let lower = pattern.to_ascii_lowercase();
        lower.contains(&name) || lower.ends_with(".lock")
    })
}

fn get_project_tree_inner(
    source: &str,
    revision: Option<String>,
    input: ConfigInput,
) -> Result<ProjectTree> {
    let started = Instant::now();
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    let effective = input.resolve(project_config.as_ref())?;
    let (files, warnings, _sensitive) = discover_filtered_files(&resolved.path, &effective)?;
    let total_bytes = files
        .iter()
        .fold(0_u64, |total, file| total.saturating_add(file.bytes));
    let mut languages = BTreeMap::<String, usize>::new();
    for file in &files {
        *languages
            .entry(language_from_path(&file.absolute))
            .or_default() += 1;
    }
    let paths = files
        .iter()
        .map(|f| f.relative.as_str())
        .collect::<Vec<_>>();
    let tree = build_tree(&paths);
    let repository = metadata_from_resolved(&resolved, PackMode::Full, effective.deterministic);
    tracing::info!(
        repo = %repository.name,
        file_count = files.len(),
        total_bytes,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "project tree generated"
    );
    Ok(ProjectTree {
        repository,
        tree,
        file_count: files.len(),
        total_bytes,
        languages: languages.into_iter().collect(),
        warnings,
    })
}

fn push_report_warning(report: &mut PackReport, warning: String) {
    const MAX_WARNINGS: usize = 256;
    if report.warnings.len() < MAX_WARNINGS - 1 {
        report.warnings.push(warning);
    } else if report.warnings.len() == MAX_WARNINGS - 1 {
        report
            .warnings
            .push("Se omitieron advertencias adicionales por el límite de reporte.".into());
    }
}

fn push_omitted(report: &mut PackReport, path: impl Into<String>, reason: impl Into<String>) {
    const MAX_OMITTED: usize = 512;
    if report.omitted.len() >= MAX_OMITTED {
        if !report.omitted_truncated {
            report.omitted_truncated = true;
            push_report_warning(
                report,
                format!("lista de archivos omitidos truncada en {MAX_OMITTED} entradas"),
            );
        }
        return;
    }
    report.omitted.push(crate::OmittedFile {
        path: path.into(),
        reason: reason.into(),
    });
}

fn merge_overrides_with_project(
    overrides: &PackOverrides,
    project_config: Option<&crate::ProjectConfig>,
) -> PackConfig {
    let defaults = PackConfig::default();
    let Some(project) = project_config else {
        return PackConfig {
            mode: overrides.mode.unwrap_or(defaults.mode),
            format: overrides.format.unwrap_or(defaults.format),
            max_tokens: overrides.max_tokens,
            max_rendered_tokens: overrides.max_rendered_tokens,
            fail_over_budget: overrides
                .fail_over_budget
                .unwrap_or(defaults.fail_over_budget),
            max_file_bytes: overrides.max_file_bytes.unwrap_or(defaults.max_file_bytes),
            max_total_bytes: overrides
                .max_total_bytes
                .unwrap_or(defaults.max_total_bytes),
            max_files: overrides.max_files.unwrap_or(defaults.max_files),
            include_patterns: overrides.include_patterns.clone().unwrap_or_default(),
            exclude_patterns: overrides.exclude_patterns.clone().unwrap_or_default(),
            include_ignored: overrides
                .include_ignored
                .unwrap_or(defaults.include_ignored),
            redact_secrets: overrides.redact_secrets.unwrap_or(defaults.redact_secrets),
            include_tree: overrides.include_tree.unwrap_or(defaults.include_tree),
            model: overrides.model.clone().unwrap_or(defaults.model),
            deterministic: overrides.deterministic.unwrap_or(defaults.deterministic),
            changed_since: overrides.changed_since.clone(),
            find_renames: overrides.find_renames.unwrap_or(defaults.find_renames),
            include_lockfiles: overrides
                .include_lockfiles
                .unwrap_or(defaults.include_lockfiles),
        };
    };

    // Build effective config from operator overrides, project config, and defaults.
    // Security controls (include_ignored, redact_secrets) are never delegated to project config.
    build_effective_config(
        overrides.mode,
        overrides.format,
        overrides.max_tokens,
        overrides.max_rendered_tokens,
        overrides.fail_over_budget,
        overrides.max_file_bytes,
        overrides.max_total_bytes,
        overrides.max_files,
        overrides.include_patterns.clone().filter(|v| !v.is_empty()),
        overrides.exclude_patterns.clone().filter(|v| !v.is_empty()),
        overrides.include_ignored,
        overrides.redact_secrets,
        overrides.include_tree,
        overrides.model.clone(),
        overrides.deterministic,
        overrides.changed_since.clone(),
        overrides.find_renames,
        overrides.include_lockfiles,
        &project.pack,
        &defaults,
    )
}

/// Apply project config as defaults to an operator-provided PackConfig.
fn apply_project_config(
    mut effective: PackConfig,
    project_config: &crate::ProjectConfig,
) -> PackConfig {
    let defaults = PackConfig::default();
    let project = &project_config.pack;

    // Fill empty/unset fields from project config, with caps at built-in defaults.
    if effective.include_patterns.is_empty() {
        effective.include_patterns = project.include_patterns.clone();
    }
    if effective.exclude_patterns.is_empty() {
        effective.exclude_patterns = project.exclude_patterns.clone();
    }
    if effective.max_tokens.is_none() {
        effective.max_tokens = project.max_tokens;
    }
    if effective.max_rendered_tokens.is_none() {
        effective.max_rendered_tokens = project.max_rendered_tokens;
    }
    if effective.max_file_bytes == defaults.max_file_bytes {
        effective.max_file_bytes = project.max_file_bytes.min(defaults.max_file_bytes);
    }
    if effective.max_total_bytes == defaults.max_total_bytes {
        effective.max_total_bytes = project.max_total_bytes.min(defaults.max_total_bytes);
    }
    if effective.max_files == defaults.max_files {
        effective.max_files = project.max_files.min(defaults.max_files);
    }
    if effective.mode == PackMode::Full {
        effective.mode = project.mode;
    }
    if effective.format == crate::OutputFormat::Xml {
        effective.format = project.format;
    }
    if effective.model == defaults.model {
        effective.model = project.model.clone();
    }
    if !effective.include_lockfiles {
        effective.include_lockfiles = project.include_lockfiles;
    }
    // Security controls: project config can only restrict, not expand.
    effective.include_tree = effective.include_tree && project.include_tree;
    // include_ignored and redact_secrets are never delegated to project config.
    effective
}

/// Core config merging logic shared by merge_overrides_with_project and apply_project_config.
/// All resource limits are capped at built-in safe defaults. Security controls are never
/// delegated to project config.
#[allow(clippy::too_many_arguments)]
fn build_effective_config(
    op_mode: Option<PackMode>,
    op_format: Option<OutputFormat>,
    op_max_tokens: Option<usize>,
    op_max_rendered_tokens: Option<usize>,
    op_fail_over_budget: Option<bool>,
    op_max_file_bytes: Option<u64>,
    op_max_total_bytes: Option<u64>,
    op_max_files: Option<usize>,
    op_include_patterns: Option<Vec<String>>,
    op_exclude_patterns: Option<Vec<String>>,
    op_include_ignored: Option<bool>,
    op_redact_secrets: Option<bool>,
    op_include_tree: Option<bool>,
    op_model: Option<String>,
    op_deterministic: Option<bool>,
    op_changed_since: Option<String>,
    op_find_renames: Option<bool>,
    op_include_lockfiles: Option<bool>,
    project: &PackConfig,
    defaults: &PackConfig,
) -> PackConfig {
    // Operator values win; project config provides defaults; capped at built-in defaults.
    let mode = op_mode.unwrap_or(project.mode);
    let format = op_format.unwrap_or(project.format);
    let max_tokens = op_max_tokens.or(project.max_tokens);
    let max_rendered_tokens = op_max_rendered_tokens.or(project.max_rendered_tokens);
    let fail_over_budget = op_fail_over_budget.unwrap_or(defaults.fail_over_budget);
    let max_file_bytes =
        op_max_file_bytes.unwrap_or_else(|| project.max_file_bytes.min(defaults.max_file_bytes));
    let max_total_bytes =
        op_max_total_bytes.unwrap_or_else(|| project.max_total_bytes.min(defaults.max_total_bytes));
    let max_files = op_max_files.unwrap_or_else(|| project.max_files.min(defaults.max_files));
    let include_patterns = op_include_patterns.unwrap_or_else(|| project.include_patterns.clone());
    let exclude_patterns = op_exclude_patterns.unwrap_or_else(|| project.exclude_patterns.clone());
    // Security controls: operator wins, then defaults; project config never sets these.
    let include_ignored = op_include_ignored.unwrap_or(defaults.include_ignored);
    let redact_secrets = op_redact_secrets.unwrap_or(defaults.redact_secrets);
    let include_tree = op_include_tree.unwrap_or(project.include_tree);
    let model = op_model.unwrap_or_else(|| project.model.clone());
    // Determinism and diffing are operator/CLI concerns.
    let deterministic = op_deterministic.unwrap_or(defaults.deterministic);
    let changed_since = op_changed_since;
    let find_renames = op_find_renames.unwrap_or(defaults.find_renames);
    let include_lockfiles = op_include_lockfiles.unwrap_or(project.include_lockfiles);

    PackConfig {
        mode,
        format,
        max_tokens,
        max_rendered_tokens,
        fail_over_budget,
        max_file_bytes,
        max_total_bytes,
        max_files,
        include_patterns,
        exclude_patterns,
        include_ignored,
        redact_secrets,
        include_tree,
        model,
        deterministic,
        changed_since,
        find_renames,
        include_lockfiles,
    }
}

pub fn read_filtered_file(
    root: &Path,
    requested: &Path,
    max_bytes: u64,
    redact: bool,
) -> Result<String> {
    const MAX_READ_BYTES: u64 = 10 * 1024 * 1024;
    if max_bytes == 0 || max_bytes > MAX_READ_BYTES {
        return Err(Error::LimitExceeded(
            "max_bytes para lectura individual debe estar entre 1 byte y 10 MiB".into(),
        ));
    }
    let canonical = ensure_within_root(root, requested)?;
    if is_sensitive_path(&canonical) {
        return Err(Error::Processing(
            "lectura bloqueada: archivo sensible".into(),
        ));
    }
    let metadata = fs::metadata(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidPath(canonical));
    }
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    let file = fs::File::open(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    let mut bytes = Vec::with_capacity(metadata.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| crate::error::io_error(&canonical, e))?;
    if bytes.len() as u64 > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    if is_binary(&bytes) {
        return Err(Error::Processing(
            "archivo binario; no se devuelve contenido".into(),
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::Processing("el archivo no contiene UTF-8 válido".into()))?;
    if redact && !is_template_file(&canonical) {
        let custom_patterns = crate::load_project_config(root)?
            .map(|config| config.secrets.custom_patterns)
            .unwrap_or_default();
        Ok(SecretScanner::new(&custom_patterns)?
            .redact(&text)
            .0
            .into_owned())
    } else {
        Ok(text)
    }
}

/// Searches repository text and returns redacted matching lines.
///
/// Each candidate file is redacted *before* regex matching so queries cannot probe
/// redacted secrets as an oracle, and match columns align with the returned snippet.
pub fn search_repository(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    options: SearchOptions,
) -> Result<SearchResult> {
    let started = Instant::now();
    if options.query.trim().is_empty() {
        return Err(Error::Processing(
            "la consulta de búsqueda no puede estar vacía".into(),
        ));
    }
    if options.query.len() > 1024 {
        return Err(Error::LimitExceeded(
            "la consulta de búsqueda supera 1024 bytes".into(),
        ));
    }
    let max_results = options.max_results.clamp(1, 1000);
    let context_lines = options.context_lines.min(10);
    if options.max_scanned_bytes == Some(0) {
        return Err(Error::LimitExceeded(
            "max_scanned_bytes debe ser mayor que cero".into(),
        ));
    }
    if options.timeout_ms == Some(0) {
        return Err(Error::LimitExceeded(
            "timeout_ms debe ser mayor que cero".into(),
        ));
    }
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    // Canonicalize the root once to avoid repeated canonicalization.
    let canonical_root = resolved
        .path
        .canonicalize()
        .map_err(|e| crate::error::io_error(&resolved.path, e))?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;
    let (discovered, mut warnings, _sensitive) =
        discover_filtered_files(&resolved.path, &effective)?;
    let files: Vec<DiscoveredFile> = discovered
        .into_iter()
        .filter(|file| !should_skip_lockfile(&file.relative, &effective))
        .collect();

    let pattern_text = if options.is_regex {
        options.query.clone()
    } else {
        regex::escape(&options.query)
    };
    let pattern = RegexBuilder::new(&pattern_text)
        .case_insensitive(!options.case_sensitive)
        .size_limit(1 << 20)
        .build()
        .map_err(|err| Error::Processing(format!("expresión regular inválida: {err}")))?;

    let mut matches = Vec::new();
    let mut file_counts = Vec::new();
    let mut files_scanned = 0_usize;
    let mut files_matched = 0_usize;
    let mut total_matches = 0_usize;
    let mut scanned_bytes = 0_u64;
    let mut truncated = false;
    let mut scan_limited = false;
    let mut skipped_offset = 0_usize;
    // A caller may lower (never raise) the aggregate scan budget; the timeout is checked
    // between batches so parallel scanning can finish the current batch deterministically.
    let scan_budget = options
        .max_scanned_bytes
        .unwrap_or(effective.max_total_bytes)
        .min(effective.max_total_bytes);
    let deadline = options
        .timeout_ms
        .map(|ms| started + Duration::from_millis(ms));

    'chunks: for chunk in files.chunks(64) {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            scan_limited = true;
            warnings.push(format!(
                "búsqueda detenida por timeout_ms={}",
                options.timeout_ms.unwrap_or_default()
            ));
            break 'chunks;
        }
        // Check byte budget sequentially across the batch, then scan/redact in parallel.
        let mut batch = Vec::with_capacity(chunk.len());
        for file in chunk {
            if scanned_bytes.saturating_add(file.bytes) > scan_budget {
                scan_limited = true;
                warnings.push(format!(
                    "búsqueda detenida por max_scanned_bytes={scan_budget} bytes"
                ));
                break;
            }
            scanned_bytes = scanned_bytes.saturating_add(file.bytes);
            batch.push(file);
        }

        let scanned: Vec<_> = batch
            .par_iter()
            .map(|file| {
                let Ok(canonical) = ensure_within_root_canonical(&canonical_root, &file.absolute)
                else {
                    return None;
                };
                if is_sensitive_path(&canonical) {
                    return None;
                }
                let text = read_utf8_bounded(&canonical, effective.max_file_bytes)?;
                let (redacted_cow, _) = scanner.redact(&text);
                let mut hit_indices = Vec::new();
                for (idx, line) in redacted_cow.lines().enumerate() {
                    if let Some(found) = pattern.find(line) {
                        let column = line[..found.start()].chars().count() + 1;
                        hit_indices.push((idx, column, clip_search_line(line.trim_end())));
                    }
                }
                let context_lines_buf = if context_lines > 0 && !hit_indices.is_empty() {
                    redacted_cow
                        .lines()
                        .map(|l| clip_search_line(l.trim_end()))
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                Some((file.relative.clone(), context_lines_buf, hit_indices))
            })
            .collect();

        for item in scanned.into_iter().flatten() {
            let (rel_path, safe_lines, hit_indices) = item;
            files_scanned += 1;
            if hit_indices.is_empty() {
                continue;
            }
            files_matched += 1;
            total_matches += hit_indices.len();

            match options.mode {
                SearchMode::FilesWithMatches | SearchMode::Count => {
                    if skipped_offset < options.offset {
                        skipped_offset += 1;
                    } else if file_counts.len() < max_results {
                        file_counts.push(SearchFileCount {
                            path: rel_path,
                            matches: hit_indices.len(),
                        });
                    } else {
                        truncated = true;
                        if options.mode == SearchMode::FilesWithMatches {
                            break 'chunks;
                        }
                    }
                }
                SearchMode::Content => {
                    for (line_idx, column, snippet) in hit_indices {
                        if skipped_offset < options.offset {
                            skipped_offset += 1;
                            continue;
                        }
                        if matches.len() >= max_results {
                            truncated = true;
                            break 'chunks;
                        }
                        let before_context = if context_lines > 0 {
                            let start = line_idx.saturating_sub(context_lines);
                            safe_lines[start..line_idx].to_vec()
                        } else {
                            Vec::new()
                        };
                        let after_context = if context_lines > 0 {
                            let end = (line_idx + 1 + context_lines).min(safe_lines.len());
                            safe_lines[line_idx + 1..end].to_vec()
                        } else {
                            Vec::new()
                        };
                        matches.push(SearchMatch {
                            path: rel_path.clone(),
                            line: line_idx + 1,
                            column,
                            text: snippet,
                            before_context,
                            after_context,
                        });
                    }
                }
            }
        }
        if truncated || scan_limited || batch.len() < chunk.len() {
            break 'chunks;
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            scan_limited = true;
            warnings.push(format!(
                "búsqueda detenida por timeout_ms={}",
                options.timeout_ms.unwrap_or_default()
            ));
            break 'chunks;
        }
    }

    let repository = metadata_from_resolved(&resolved, PackMode::Full, effective.deterministic);
    tracing::info!(
        repo = %repository.name,
        files_scanned,
        files_matched,
        matches = matches.len(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "repository search completed"
    );
    Ok(SearchResult {
        repository,
        query: options.query,
        is_regex: options.is_regex,
        case_sensitive: options.case_sensitive,
        mode: options.mode,
        offset: options.offset,
        matches,
        file_counts,
        total_matches,
        truncated,
        scan_limited,
        bytes_scanned: scanned_bytes,
        files_scanned,
        files_matched,
        warnings,
    })
}

fn clip_search_line(line: &str) -> String {
    if line.chars().count() > 400 {
        let mut clipped = line.chars().take(400).collect::<String>();
        clipped.push('…');
        clipped
    } else {
        line.to_owned()
    }
}

/// Lists discovered repository files without loading their content.
pub fn list_repository_files(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    limit: usize,
) -> Result<FileList> {
    if limit == 0 {
        return Err(Error::Processing(
            "el límite de listado debe ser mayor que cero".into(),
        ));
    }
    let limit = limit.min(100_000);
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let (files, warnings, _sensitive) = discover_filtered_files(&resolved.path, &effective)?;
    let total_bytes = files
        .iter()
        .fold(0_u64, |total, file| total.saturating_add(file.bytes));
    let truncated = files.len() > limit;
    let entries = files
        .iter()
        .take(limit)
        .map(|file| FileEntry {
            path: file.relative.clone(),
            bytes: file.bytes,
            language: language_from_path(&file.absolute),
        })
        .collect();
    let repository = metadata_from_resolved(&resolved, PackMode::Full, effective.deterministic);
    Ok(FileList {
        repository,
        files: entries,
        total_files: files.len(),
        total_bytes,
        truncated,
        warnings,
    })
}

/// Converts a canonicalized file path inside `root` into a clean POSIX-style relative path.
pub fn relativize_to_root(root: &Path, canonical: &Path) -> String {
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    canonical
        .strip_prefix(&canonical_root)
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| {
            canonical
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| ".".to_owned())
        })
}

/// Reads a bounded, redacted line range from a single file under `root`.
/// Uses streaming to read only up to `end_line` with a byte cap, avoiding loading
/// the entire file when only a small range is requested.
pub fn read_file_range(
    root: &Path,
    requested: &Path,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> Result<FileSlice> {
    const MAX_LINE_SPAN: usize = 5_000;
    if start_line == 0 {
        return Err(Error::Processing(
            "start_line debe ser mayor o igual a 1".into(),
        ));
    }
    let span = end_line
        .checked_sub(start_line)
        .ok_or_else(|| Error::Processing("end_line debe ser mayor o igual a start_line".into()))?;
    if span >= MAX_LINE_SPAN {
        return Err(Error::LimitExceeded(format!(
            "el rango solicitado supera {MAX_LINE_SPAN} líneas"
        )));
    }

    let canonical = ensure_within_root(root, requested)?;
    let metadata = fs::metadata(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidPath(canonical));
    }
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }

    // First, count total lines efficiently by reading the file once
    let total_lines = count_lines_fast(&canonical, max_bytes)?;

    let file = fs::File::open(&canonical).map_err(|e| crate::error::io_error(&canonical, e))?;
    let mut reader = std::io::BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut lines = Vec::new();
    let mut bytes_read = 0_usize;
    let mut line_buffer = String::new();

    // Stream lines up to end_line
    for line_num in 1..=end_line {
        line_buffer.clear();
        let bytes_this_line = reader
            .read_line(&mut line_buffer)
            .map_err(|e| crate::error::io_error(&canonical, e))?;
        if bytes_this_line == 0 {
            // EOF reached
            break;
        }
        bytes_read += bytes_this_line;

        if bytes_read as u64 > max_bytes {
            return Err(Error::LimitExceeded(format!(
                "rango solicitado supera el límite de {max_bytes} bytes"
            )));
        }

        if line_num >= start_line {
            lines.push(line_buffer.trim_end_matches(['\n', '\r']).to_owned());
        }
    }

    // If we haven't reached end_line, the file is shorter
    let actual_end = total_lines.min(end_line);
    let truncated = actual_end > 0 && actual_end < total_lines;
    let next_start_line = truncated.then_some(actual_end + 1);

    let content = lines.join("\n");

    // Redact secrets from the extracted content
    let custom_patterns = crate::load_project_config(root)?
        .map(|config| config.secrets.custom_patterns)
        .unwrap_or_default();
    let redacted = SecretScanner::new(&custom_patterns)?
        .redact(&content)
        .0
        .into_owned();

    Ok(FileSlice {
        path: relativize_to_root(root, &canonical),
        start_line,
        end_line: actual_end,
        total_lines,
        content: redacted,
        truncated,
        next_start_line,
    })
}

/// Efficiently counts lines in a file up to max_bytes.
fn count_lines_fast(path: &Path, max_bytes: u64) -> Result<usize> {
    let metadata = fs::metadata(path).map_err(|e| crate::error::io_error(path, e))?;
    if metadata.len() > max_bytes {
        return Err(Error::LimitExceeded(format!(
            "archivo supera el límite de {max_bytes} bytes"
        )));
    }
    let file = fs::File::open(path).map_err(|e| crate::error::io_error(path, e))?;
    let mut reader = std::io::BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut count = 0_usize;
    let mut buf = vec![0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| crate::error::io_error(path, e))?;
        if n == 0 {
            break;
        }
        count += buf[..n].iter().filter(|&&b| b == b'\n').count();
    }
    Ok(count)
}

/// Reads one file from a local directory or remote Git repository safely.
pub fn read_repo_file(
    source: &str,
    revision: Option<String>,
    path: &str,
    max_bytes: u64,
    redact: bool,
) -> Result<String> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    read_filtered_file(&resolved.path, Path::new(path), max_bytes, redact)
}

/// Reads a bounded line range from a file inside a local or remote Git repository.
pub fn read_repo_file_range(
    source: &str,
    revision: Option<String>,
    path: &str,
    start_line: usize,
    end_line: usize,
    max_bytes: u64,
) -> Result<FileSlice> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    read_file_range(
        &resolved.path,
        Path::new(path),
        start_line,
        end_line,
        max_bytes,
    )
}

/// Reads multiple files or line ranges in a single repository resolution, keeping total
/// returned bytes bounded and isolating per-file errors cleanly.
pub fn read_repo_files_batch(
    source: &str,
    revision: Option<String>,
    requests: &[BatchFileRequest],
    max_total_bytes: u64,
) -> Result<BatchReadResult> {
    const MAX_BATCH_FILES: usize = 50;
    const MAX_PER_FILE_BYTES: u64 = 1_048_576;
    if requests.is_empty() {
        return Err(Error::Processing(
            "la lista de archivos a leer no puede estar vacía".into(),
        ));
    }
    if requests.len() > MAX_BATCH_FILES {
        return Err(Error::LimitExceeded(format!(
            "el lote supera el máximo de {MAX_BATCH_FILES} archivos por llamada"
        )));
    }
    let max_total_bytes = max_total_bytes.clamp(1, 10 * 1024 * 1024);
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    // Canonicalize the root once to avoid repeated canonicalization.
    let canonical_root = resolved
        .path
        .canonicalize()
        .map_err(|e| crate::error::io_error(&resolved.path, e))?;
    let repository = metadata_from_resolved(&resolved, PackMode::Full, false);

    let mut files = Vec::with_capacity(requests.len());
    let mut total_bytes = 0_u64;
    let mut warnings = Vec::new();

    for req in requests {
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        if remaining == 0 {
            warnings.push(format!(
                "límite agregado de {max_total_bytes} bytes alcanzado; se omitieron lecturas restantes"
            ));
            files.push(BatchFileItem {
                path: req.path.clone(),
                start_line: req.start_line.unwrap_or(1),
                end_line: 0,
                total_lines: 0,
                truncated: false,
                next_start_line: None,
                content: None,
                error: Some("límite agregado de bytes excedido".into()),
            });
            continue;
        }
        let per_file_cap = MAX_PER_FILE_BYTES.min(remaining);
        let req_path = Path::new(&req.path);
        let outcome = match (req.start_line, req.end_line) {
            (Some(s), Some(e)) => read_file_range(&resolved.path, req_path, s, e, per_file_cap),
            (None, Some(e)) => read_file_range(&resolved.path, req_path, 1, e, per_file_cap),
            (Some(s), None) => {
                let end = s.saturating_add(4_999);
                read_file_range(&resolved.path, req_path, s, end, per_file_cap)
            }
            (None, None) => read_filtered_file(&resolved.path, req_path, per_file_cap, true)
                .and_then(|content| {
                    let total_lines = content.lines().count();
                    let canonical = ensure_within_root_canonical(&canonical_root, req_path)?;
                    Ok(FileSlice {
                        path: relativize_to_root(&resolved.path, &canonical),
                        start_line: 1,
                        end_line: total_lines,
                        total_lines,
                        content,
                        truncated: false,
                        next_start_line: None,
                    })
                }),
        };

        match outcome {
            Ok(slice) => {
                total_bytes = total_bytes.saturating_add(slice.content.len() as u64);
                files.push(BatchFileItem {
                    path: slice.path,
                    start_line: slice.start_line,
                    end_line: slice.end_line,
                    total_lines: slice.total_lines,
                    truncated: slice.truncated,
                    next_start_line: slice.next_start_line,
                    content: Some(slice.content),
                    error: None,
                });
            }
            Err(err) => {
                files.push(BatchFileItem {
                    path: req.path.clone(),
                    start_line: req.start_line.unwrap_or(1),
                    end_line: 0,
                    total_lines: 0,
                    truncated: false,
                    next_start_line: None,
                    content: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(BatchReadResult {
        repository,
        files,
        total_bytes,
        warnings,
    })
}

/// Extracts symbols from a single file in a local or remote Git repository with relative path output.
pub fn outline_repo_file(
    source: &str,
    revision: Option<String>,
    path: &str,
    max_bytes: u64,
) -> Result<SymbolOutline> {
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let req_path = Path::new(path);
    let content = read_filtered_file(&resolved.path, req_path, max_bytes, true)?;
    let canonical = ensure_within_root(&resolved.path, req_path)?;
    let mut outline = extract_symbols_outline(&canonical, &content);
    outline.path = relativize_to_root(&resolved.path, &canonical);
    Ok(outline)
}

/// Extracts symbol outlines across multiple files (or filtered directory/glob) in a local or remote repository.
pub fn outline_repository(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    limit: usize,
) -> Result<OutlineBatchResult> {
    if limit == 0 {
        return Err(Error::Processing(
            "el límite de archivos para outline debe ser mayor que cero".into(),
        ));
    }
    let limit = limit.clamp(1, 200);
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    // Canonicalize the root once to avoid repeated canonicalization.
    let canonical_root = resolved
        .path
        .canonicalize()
        .map_err(|e| crate::error::io_error(&resolved.path, e))?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;
    let (discovered, warnings, _sensitive) = discover_filtered_files(&resolved.path, &effective)?;

    let candidates: Vec<DiscoveredFile> = discovered
        .into_iter()
        .filter(|file| !should_skip_lockfile(&file.relative, &effective))
        .collect();
    let truncated = candidates.len() > limit;
    let selected: Vec<_> = candidates.into_iter().take(limit).collect();

    let outlines: Vec<SymbolOutline> = selected
        .par_iter()
        .filter_map(|file| {
            let canonical = ensure_within_root_canonical(&canonical_root, &file.absolute).ok()?;
            if is_sensitive_path(&canonical) {
                return None;
            }
            let raw = read_utf8_bounded(&canonical, effective.max_file_bytes)?;
            let (safe, _) = scanner.redact(&raw);
            let mut outline = extract_symbols_outline(&canonical, &safe);
            outline.path = file.relative.clone();
            Some(outline)
        })
        .collect();

    let repository =
        metadata_from_resolved(&resolved, PackMode::Compressed, effective.deterministic);
    Ok(OutlineBatchResult {
        repository,
        files: outlines,
        truncated,
        warnings,
    })
}

/// Computes a redacted, bounded unified Git diff for a local or remote repository.
pub fn diff_repository(
    source: &str,
    revision: Option<String>,
    base: Option<&str>,
    max_bytes: usize,
    deterministic: bool,
) -> Result<DiffResult> {
    let max_bytes = max_bytes.clamp(1024, 1024 * 1024);
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;
    let collected = collect_git_diff(&resolved.path, base, max_bytes, &scanner)?;
    let repository = metadata_from_resolved(&resolved, PackMode::Full, deterministic);
    Ok(DiffResult {
        repository,
        base: base.map(ToOwned::to_owned),
        files: collected.files,
        patch: collected.patch,
        truncated: collected.truncated,
        redacted: collected.redacted,
        warnings: collected.warnings,
    })
}

/// Reads a file only if it stays within `max_bytes`, is not binary and is valid UTF-8.
fn read_utf8_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes || is_binary(&bytes) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

pub fn outline_file(path: &Path, source: &str) -> SymbolOutline {
    extract_symbols_outline(path, source)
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
    let (mut content, redacted) = if config.redact_secrets {
        let (cow, changed) = secret_scanner.redact(&text);
        if changed {
            (cow.into_owned(), true)
        } else {
            (text, false)
        }
    } else {
        (text, false)
    };
    if config.mode == PackMode::Compressed {
        content = compress_source(&canonical, &content);
    }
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

/// A Git LFS working-tree placeholder (`.gitattributes` filter output), not the real file.
/// Keeping it in the context is cheap and honest, but the report must say it was not fetched.
fn is_lfs_pointer(text: &str) -> bool {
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

fn is_binary(bytes: &[u8]) -> bool {
    // A prefix can end halfway through a multi-byte UTF-8 character. Check NULs here;
    // the complete byte vector is validated with String::from_utf8 immediately after.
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
            "max_tokens debe ser mayor que cero".into(),
        ));
    }
    if config.max_rendered_tokens == Some(0) {
        return Err(Error::LimitExceeded(
            "max_rendered_tokens debe ser mayor que cero".into(),
        ));
    }
    Ok(())
}

fn metadata_from_resolved(
    resolved: &crate::ResolvedRepository,
    mode: PackMode,
    deterministic: bool,
) -> RepositoryMetadata {
    RepositoryMetadata {
        name: resolved.name.clone(),
        source: resolved.source_label.clone(),
        revision: resolved.revision.clone(),
        commit: resolved.commit.clone(),
        branch: resolved.branch.clone(),
        analyzed_at: if deterministic {
            String::new()
        } else {
            Timestamp::now().to_string()
        },
        mode,
    }
}

/// Heuristic priority used to allocate a limited token budget.
///
/// This is intentionally deterministic and cheap: manifests and READMEs at the root,
/// language entrypoints and source files dominate; tests, vendored code, lock files and
/// generated/minified artifacts are deprioritized.
fn estimated_tokens_for_bytes(bytes: u64) -> usize {
    // Conservative pre-read estimate: most source text is 3-4 bytes per token. The
    // 2x max_tokens budget keeps this from becoming a hard limit on the real count.
    (bytes as usize).div_ceil(4)
}

fn metadata_relevance(file: &DiscoveredFile) -> i64 {
    path_relevance(&file.relative, &language_from_path(&file.absolute), 0)
}

fn relevance_score(file: &LoadedFile) -> i64 {
    path_relevance(&file.discovered.relative, &file.language, file.tokens)
}

fn path_relevance(path: &str, language: &str, tokens: usize) -> i64 {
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
        "setup.py",
        "setup.cfg",
        "makefile",
        "dockerfile",
        "docker-compose.yml",
        "compose.yml",
    ];
    const ENTRYPOINTS: &[&str] = &[
        "main.rs",
        "lib.rs",
        "mod.rs",
        "main.py",
        "__main__.py",
        "app.py",
        "manage.py",
        "index.js",
        "index.ts",
        "index.tsx",
        "main.go",
        "main.java",
        "program.cs",
        "main.c",
        "main.cpp",
        "main.kt",
        "main.swift",
    ];

    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let depth = lower.matches('/').count() as i64;
    let mut score = 0_i64;

    if !lower.contains('/') {
        if ROOT_DOCS.contains(&name) {
            score += 450;
        } else if MANIFESTS.contains(&name) {
            score += 400;
        }
    }
    if ENTRYPOINTS.contains(&name) {
        score += 300;
    }
    score += match language {
        "Rust" | "Python" | "JavaScript" | "TypeScript" | "Go" | "Java" | "Kotlin" | "C#" | "C"
        | "C++" | "PHP" | "Ruby" | "Swift" => 120,
        "Markdown" => 70,
        "TOML" | "YAML" | "JSON" | "XML" | "Shell" | "PowerShell" | "SQL" => 30,
        _ => 0,
    };
    score -= depth * 12;
    if lower.split('/').any(|segment| {
        matches!(
            segment,
            "test"
                | "tests"
                | "spec"
                | "specs"
                | "fixtures"
                | "examples"
                | "vendor"
                | "third_party"
                | "third-party"
                | "generated"
                | "migrations"
                | "assets"
        )
    }) {
        score -= 90;
    }
    if matches!(
        name,
        "cargo.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "poetry.lock"
            | "composer.lock"
            | "gemfile.lock"
    ) {
        score -= 300;
    }
    if name.ends_with(".min.js")
        || name.ends_with(".min.css")
        || name.ends_with(".map")
        || name.ends_with(".snap")
    {
        score -= 250;
    }
    // Gently prefer token-efficient files when every other signal ties.
    score -= (tokens / 2000) as i64;
    score
}

fn language_from_path(path: &Path) -> String {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "rs" => "Rust",
        "ts" | "tsx" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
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
        "sql" => "SQL",
        "md" | "markdown" => "Markdown",
        "json" | "jsonc" => "JSON",
        "toml" => "TOML",
        "yaml" | "yml" => "YAML",
        "sh" | "bash" | "zsh" => "Shell",
        "ps1" => "PowerShell",
        "html" | "htm" => "HTML",
        "css" | "scss" => "CSS",
        "xml" => "XML",
        _ => "Text",
    }
    .to_owned()
}

#[derive(Default)]
struct TreeNode {
    dirs: BTreeMap<String, TreeNode>,
    files: Vec<String>,
}

impl TreeNode {
    fn insert(&mut self, path: &str) {
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        let mut current = self;
        while let Some(part) = parts.next() {
            if parts.peek().is_some() {
                current = current.dirs.entry(part.to_owned()).or_default();
            } else {
                current.files.push(part.to_owned());
            }
        }
    }

    fn render(&self, depth: usize, out: &mut Vec<String>) {
        let indent = "  ".repeat(depth);
        for (dir_name, child) in &self.dirs {
            out.push(format!("{indent}{dir_name}/"));
            child.render(depth + 1, out);
        }
        let mut files = self.files.clone();
        files.sort();
        files.dedup();
        for file_name in files {
            out.push(format!("{indent}{file_name}"));
        }
    }
}

fn build_tree(paths: &[&str]) -> String {
    let mut root = TreeNode::default();
    for path in paths {
        root.insert(path);
    }
    let mut lines = Vec::new();
    root.render(0, &mut lines);
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_local_repo_respects_secret_redaction() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("src")).unwrap();
        fs::write(
            temp.path().join("src/main.rs"),
            "fn main() { let api_key = \"do-not-leak-this-secret\"; }",
        )
        .unwrap();
        fs::write(temp.path().join(".env"), "TOKEN=supersecret").unwrap();
        let result =
            pack_repository(temp.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
        assert!(result.content.contains("[REDACTED:SECRET]"));
        assert!(!result.content.contains("do-not-leak-this-secret"));
        assert!(!result.content.contains("supersecret"));
    }

    #[test]
    fn pack_warns_about_submodules_and_lfs_pointers() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join(".gitmodules"),
            "[submodule \"vendor\"]\n\tpath = vendor\n\turl = https://example.com/vendor.git\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("model.bin"),
            "version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef\nsize 42\n",
        )
        .unwrap();
        let result =
            pack_repository(temp.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
        assert!(
            result
                .report
                .warnings
                .iter()
                .any(|warning| warning.contains("submódulos")),
            "warnings: {:?}",
            result.report.warnings
        );
        assert!(
            result
                .report
                .warnings
                .iter()
                .any(|warning| warning.contains("puntero LFS") && warning.contains("model.bin")),
            "warnings: {:?}",
            result.report.warnings
        );
    }

    #[test]
    fn lfs_pointer_detection_requires_the_spec_header_and_oid() {
        assert!(is_lfs_pointer(
            "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 1\n"
        ));
        assert!(is_lfs_pointer(
            "\u{feff}version https://hawser.github.com/spec/v1\noid sha256:abc\nsize 1\n"
        ));
        assert!(!is_lfs_pointer(
            "version https://example.com/spec/v1\noid sha256:abc\n"
        ));
        assert!(!is_lfs_pointer(
            "version https://git-lfs.github.com/spec/v1\nsize 1\n"
        ));
        assert!(!is_lfs_pointer("regular file\n"));
    }

    #[test]
    fn pack_honors_token_budget() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "a ".repeat(1000)).unwrap();
        let config = PackConfig {
            max_tokens: Some(10),
            ..PackConfig::default()
        };
        let result = pack_repository(temp.path().to_str().unwrap(), None, config).unwrap();
        assert_eq!(result.report.included_files, 0);
        assert_eq!(result.report.omitted_files, 1);
    }

    #[test]
    fn explicit_overrides_can_override_project_mode_and_format() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("repocontext.toml"),
            "[pack]\nmode = \"compressed\"\nformat = \"markdown\"\nexclude_patterns = [\"repocontext.toml\"]\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("lib.rs"),
            "pub fn run() { let keep_body_in_full_mode = 99; }\n",
        )
        .unwrap();

        let overrides = PackOverrides {
            mode: Some(PackMode::Full),
            format: Some(crate::OutputFormat::Xml),
            ..PackOverrides::default()
        };
        let result =
            pack_repository_with_overrides(temp.path().to_str().unwrap(), None, overrides).unwrap();
        assert_eq!(result.metadata.mode, PackMode::Full);
        assert!(result.content.starts_with("<?xml"));
        assert!(result.content.contains("keep_body_in_full_mode"));
    }

    #[test]
    fn build_tree_groups_directories_and_files_cleanly() {
        let tree = build_tree(&["a/b.rs", "a/b/c.rs", "a/b_extra.rs", "Cargo.toml"]);
        assert_eq!(tree, "a/\n  b/\n    c.rs\n  b.rs\n  b_extra.rs\nCargo.toml");
    }

    #[test]
    fn token_budget_prefers_relevant_files_over_path_order() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("aaaaaaaa.rs"),
            format!(
                "fn low_priority_marker() {{}}\n{}",
                "// filler\n".repeat(400)
            ),
        )
        .unwrap();
        let overrides = PackOverrides {
            max_tokens: Some(60),
            include_tree: Some(false),
            ..PackOverrides::default()
        };
        let result =
            pack_repository_with_overrides(temp.path().to_str().unwrap(), None, overrides).unwrap();
        assert!(result.content.contains("[package]"), "{}", result.content);
        assert!(!result.content.contains("low_priority_marker"));
        assert!(
            result
                .report
                .omitted
                .iter()
                .any(|entry| entry.path == "aaaaaaaa.rs")
        );
    }

    #[test]
    fn search_is_case_insensitive_and_redacts_matches() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join("src")).unwrap();
        fs::write(
            temp.path().join("src/lib.rs"),
            "fn main() {\n    let api_key = \"do-not-leak-this-secret\";\n}\n",
        )
        .unwrap();
        fs::write(temp.path().join(".env"), "API_KEY=hidden").unwrap();

        let result = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "api_key".into(),
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].path, "src/lib.rs");
        assert_eq!(result.matches[0].line, 2);
        assert!(result.matches[0].text.contains("[REDACTED:SECRET]"));
        assert!(!result.matches[0].text.contains("do-not-leak-this-secret"));
    }

    #[test]
    fn search_supports_regex_and_truncates_deterministically() {
        let temp = tempfile::tempdir().unwrap();
        let body = (0..10)
            .map(|i| format!("widget_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(temp.path().join("data.txt"), body).unwrap();
        let result = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: r"widget_\d+ = \d+".into(),
                is_regex: true,
                max_results: 3,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(result.matches.len(), 3);
        assert!(result.truncated);
        assert_eq!(result.matches[0].line, 1);
        assert_eq!(result.matches[2].line, 3);
    }

    #[test]
    fn search_rejects_invalid_regex() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "x").unwrap();
        let error = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "(".into(),
                is_regex: true,
                ..SearchOptions::default()
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("expresión regular inválida"));
    }

    #[test]
    fn list_repository_files_is_bounded_and_reports_totals() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["a.rs", "b.rs", "c.rs"] {
            fs::write(temp.path().join(name), "fn main() {}").unwrap();
        }
        let result = list_repository_files(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            2,
        )
        .unwrap();
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.total_files, 3);
        assert!(result.truncated);
        assert_eq!(result.files[0].language, "Rust");
    }

    #[test]
    fn read_filtered_file_blocks_git_internal_state() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir_all(temp.path().join(".git")).unwrap();
        fs::write(
            temp.path().join(".git/config"),
            "[http]\n\textraheader = AUTHORIZATION: Basic dXNlcjpzdXBlcnNlY3JldA==\n",
        )
        .unwrap();
        let error = read_filtered_file(temp.path(), Path::new(".git/config"), 4096, true)
            .expect_err("reading .git/config must be blocked");
        assert!(matches!(error, Error::Processing(_)), "unexpected: {error}");
        assert!(error.to_string().contains("sensible"));
    }

    #[test]
    fn read_file_range_returns_requested_lines_and_flags_truncation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("src.rs");
        fs::write(&path, "line1\nline2\nline3\nline4\n").unwrap();
        let slice = read_file_range(temp.path(), &path, 2, 3, 1_048_576).unwrap();
        assert_eq!(slice.path, "src.rs");
        assert_eq!(slice.start_line, 2);
        assert_eq!(slice.end_line, 3);
        assert_eq!(slice.total_lines, 4);
        assert_eq!(slice.content, "line2\nline3");
        assert!(slice.truncated);
    }

    #[test]
    fn read_file_range_rejects_excessive_spans() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("src.rs");
        fs::write(&path, "line\n").unwrap();
        let error = read_file_range(temp.path(), &path, 1, 10_000, 1_048_576).unwrap_err();
        assert!(matches!(error, Error::LimitExceeded(_)));
    }

    #[test]
    fn pack_split_partitions_files_on_token_boundaries() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "alpha ".repeat(40)).unwrap();
        fs::write(temp.path().join("b.txt"), "beta ".repeat(40)).unwrap();
        fs::write(temp.path().join("c.txt"), "gamma ".repeat(40)).unwrap();

        let split = pack_repository_split_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides {
                format: Some(crate::OutputFormat::Json),
                deterministic: Some(true),
                ..PackOverrides::default()
            },
            60,
        )
        .unwrap();
        assert_eq!(split.chunks.len(), 3);
        assert_eq!(split.report.included_files, 3);
        for (idx, chunk) in split.chunks.iter().enumerate() {
            assert_eq!(chunk.index, idx + 1);
            assert_eq!(chunk.total, 3);
            assert_eq!(chunk.included_files, 1);
            let parsed: serde_json::Value = serde_json::from_str(&chunk.content).unwrap();
            assert_eq!(parsed["files"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn pack_split_keeps_single_oversized_file_with_warning() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("big.txt"), "word ".repeat(200)).unwrap();
        let split = pack_repository_split_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            20,
        )
        .unwrap();
        assert_eq!(split.chunks.len(), 1);
        assert_eq!(split.chunks[0].files, vec!["big.txt"]);
        assert!(
            split
                .report
                .warnings
                .iter()
                .any(|w| w.contains("big.txt") && w.contains("presupuesto"))
        );
    }

    #[test]
    fn pack_split_rejects_zero_chunk_budget() {
        let temp = tempfile::tempdir().unwrap();
        let err = pack_repository_split_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            0,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn pack_split_rendered_metric_bounds_rendered_chunks() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["a.rs", "b.rs", "c.rs"] {
            fs::write(
                temp.path().join(name),
                "fn main() { println!(\"hello\"); }\n".repeat(8),
            )
            .unwrap();
        }

        let split = pack_repository_split_with_metric(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides {
                format: Some(crate::OutputFormat::Json),
                deterministic: Some(true),
                ..PackOverrides::default()
            },
            80,
            SplitMetric::Rendered,
        )
        .unwrap();

        assert!(split.chunks.len() >= 2);
        assert_eq!(split.report.included_files, 3);
        let mut paths = Vec::new();
        for chunk in &split.chunks {
            assert!(chunk.rendered_tokens > 0);
            if chunk.included_files > 1 {
                assert!(
                    chunk.rendered_tokens <= 80,
                    "parte {}/{} renderiza {} tokens con presupuesto 80",
                    chunk.index,
                    chunk.total,
                    chunk.rendered_tokens
                );
            }
            paths.extend(chunk.files.clone());
        }
        paths.sort();
        assert_eq!(paths, vec!["a.rs", "b.rs", "c.rs"]);
    }

    #[test]
    fn pack_warns_or_fails_when_rendered_budget_is_exceeded() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("big.txt"), "word ".repeat(200)).unwrap();

        let warned = pack_repository_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides {
                max_rendered_tokens: Some(10),
                ..PackOverrides::default()
            },
        )
        .unwrap();
        assert!(
            warned
                .report
                .warnings
                .iter()
                .any(|w| w.contains("max_rendered_tokens"))
        );

        let err = pack_repository_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides {
                max_rendered_tokens: Some(10),
                fail_over_budget: Some(true),
                ..PackOverrides::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::LimitExceeded(_)));
    }

    #[test]
    fn search_stops_at_scan_byte_budget_without_reporting_truncation() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "noise ".repeat(100)).unwrap();
        fs::write(temp.path().join("z.txt"), "needle\n").unwrap();

        let limited = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "needle".into(),
                max_scanned_bytes: Some(1),
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(limited.scan_limited);
        assert!(!limited.truncated);
        assert_eq!(limited.bytes_scanned, 0);
        assert!(limited.matches.is_empty());
        assert!(
            limited
                .warnings
                .iter()
                .any(|w| w.contains("max_scanned_bytes"))
        );

        let complete = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "needle".into(),
                max_scanned_bytes: Some(1_000_000),
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(!complete.scan_limited);
        assert_eq!(complete.matches.len(), 1);
    }

    #[test]
    fn search_rejects_zero_scan_budget_and_timeout() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("a.txt"), "needle\n").unwrap();

        let zero_bytes = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "needle".into(),
                max_scanned_bytes: Some(0),
                ..SearchOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(zero_bytes, Error::LimitExceeded(_)));

        let zero_timeout = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "needle".into(),
                timeout_ms: Some(0),
                ..SearchOptions::default()
            },
        )
        .unwrap_err();
        assert!(matches!(zero_timeout, Error::LimitExceeded(_)));
    }

    #[test]
    fn search_redacts_before_matching_and_supports_modes_context_and_offset() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("app.rs"),
            "fn init() {}\nlet api_key = \"top-secret-probe-999\";\nfn run() {}\nfn stop() {}\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("other.rs"),
            "fn helper() {}\nfn run() {}\n",
        )
        .unwrap();

        // Probing the secret literal directly must NOT match after pre-search redaction.
        let probe = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "top-secret-probe-999".into(),
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(probe.matches.len(), 0);
        assert_eq!(probe.total_matches, 0);

        // Context lines and offset work cleanly.
        let with_ctx = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn run".into(),
                context_lines: 1,
                offset: 1,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert_eq!(with_ctx.matches.len(), 1);
        assert_eq!(with_ctx.matches[0].path, "other.rs");
        assert_eq!(with_ctx.matches[0].before_context, vec!["fn helper() {}"]);

        // FilesWithMatches returns file counts without line snippets.
        let files_only = search_repository(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn run".into(),
                mode: SearchMode::FilesWithMatches,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(files_only.matches.is_empty());
        assert_eq!(files_only.file_counts.len(), 2);
        assert_eq!(files_only.total_matches, 2);
    }

    #[test]
    fn lockfiles_are_excluded_by_default_and_can_be_opted_in() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("Cargo.lock"),
            "[[package]]\nname = \"demo\"\n",
        )
        .unwrap();
        fs::write(temp.path().join("lib.rs"), "pub fn ok() {}\n").unwrap();

        let default_pack = pack_repository_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides::default(),
        )
        .unwrap();
        assert_eq!(default_pack.report.included_files, 1);
        assert!(!default_pack.content.contains("[[package]]"));
        assert!(
            default_pack
                .report
                .omitted
                .iter()
                .any(|o| o.path == "Cargo.lock")
        );
        assert!(default_pack.report.rendered_tokens > 0);

        let opted_in = pack_repository_with_overrides(
            temp.path().to_str().unwrap(),
            None,
            PackOverrides {
                include_lockfiles: Some(true),
                ..PackOverrides::default()
            },
        )
        .unwrap();
        assert_eq!(opted_in.report.included_files, 2);
        assert!(opted_in.content.contains("[[package]]"));
    }

    #[test]
    fn read_file_range_handles_empty_file_and_next_start_line() {
        let temp = tempfile::tempdir().unwrap();
        let empty = temp.path().join("empty.txt");
        fs::write(&empty, "").unwrap();
        let slice_empty = read_file_range(temp.path(), &empty, 1, 10, 1024).unwrap();
        assert_eq!(slice_empty.total_lines, 0);
        assert_eq!(slice_empty.end_line, 0);
        assert!(!slice_empty.truncated);
        assert_eq!(slice_empty.next_start_line, None);

        let multi = temp.path().join("multi.txt");
        fs::write(&multi, "a\nb\nc\nd\n").unwrap();
        let slice_mid = read_file_range(temp.path(), &multi, 1, 2, 1024).unwrap();
        assert!(slice_mid.truncated);
        assert_eq!(slice_mid.next_start_line, Some(3));
    }

    #[test]
    fn batch_read_and_diff_repository_work_safely() {
        let temp = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(temp.path())
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{:?}", out);
        };
        fs::write(
            temp.path().join("a.rs"),
            "pub fn one() {}\npub fn two() {}\n",
        )
        .unwrap();
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.test"]);
        git(&["config", "user.name", "test"]);
        git(&["add", "-A"]);
        git(&["commit", "-qm", "init"]);

        fs::write(
            temp.path().join("a.rs"),
            "pub fn one() {}\npub fn two() { let api_key = \"diff-secret-value-1234\"; }\n",
        )
        .unwrap();
        fs::write(temp.path().join(".env"), "SECRET=never-show-in-diff\n").unwrap();

        let batch = read_repo_files_batch(
            temp.path().to_str().unwrap(),
            None,
            &[
                BatchFileRequest {
                    path: "a.rs".into(),
                    start_line: Some(1),
                    end_line: Some(1),
                },
                BatchFileRequest {
                    path: ".env".into(),
                    start_line: None,
                    end_line: None,
                },
            ],
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(batch.files[0].content.as_deref(), Some("pub fn one() {}"));
        assert!(batch.files[1].error.is_some());

        let diff = diff_repository(temp.path().to_str().unwrap(), None, None, 65536, true).unwrap();
        assert!(diff.redacted);
        assert!(diff.patch.contains("[REDACTED:SECRET]"));
        assert!(!diff.patch.contains("diff-secret-value-1234"));
        assert!(!diff.patch.contains("never-show-in-diff"));
        assert!(!diff.files.iter().any(|f| f.path == ".env"));
    }
}

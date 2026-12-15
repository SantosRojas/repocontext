use std::{collections::BTreeMap, path::Path, time::Instant};

#[cfg(test)]
use std::fs;

use rayon::prelude::*;

use crate::{
    DiffResult, Error, FileEntry, FileList, OutlineBatchResult, PackConfig, PackMode,
    PackOverrides, PackResult, ProjectTree, Result, SplitMetric, SplitPackResult, SymbolOutline,
    compress::extract_symbols_outline,
    embeddings::rerank_by_semantic_similarity,
    git::{RepoSource, collect_git_diff, resolve_source},
    security::{
        SecretScanner, ensure_within_root, ensure_within_root_canonical, is_sensitive_path,
    },
    walker::DiscoveredFile,
};

mod audit;
mod prepare;
mod read;
mod render;
mod search;

pub use audit::{audit_repository, audit_repository_with_overrides};
#[allow(unused_imports)]
pub use prepare::{
    ConfigInput, DryRunResult, LoadedFile, PreparedRepository, build_effective_config,
    discover_filtered_files, is_binary, is_lfs_pointer, language_from_path,
    load_project_config_for_walk, metadata_from_resolved, pack_repository_dry_run,
    prepare_repository, push_report_warning, relativize_to_root, should_skip_lockfile,
};
pub use read::{
    read_file_range, read_filtered_file, read_repo_file, read_repo_file_range,
    read_repo_files_batch, read_utf8_bounded,
};
use render::{build_tree, render_prepared, render_prepared_split};
pub use search::search_repository;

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
    let operator_explicit_includes = overrides.include_patterns.is_some();
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let (files, warnings, _sensitive) =
        discover_filtered_files(&resolved.path, &effective, operator_explicit_includes)?;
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

/// Packs a repository into a single context document (XML, Markdown, text, or JSON).
pub fn pack_repository(
    source: &str,
    revision: Option<String>,
    config: PackConfig,
) -> Result<PackResult> {
    let prepared = prepare_repository(source, revision, ConfigInput::Direct(config))?;
    render_prepared(prepared)
}

/// Packs a repository into a single context document using operator overrides.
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

/// Packs a repository into multiple self-contained chunks with a custom split metric.
pub fn pack_repository_split_with_metric(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
    max_tokens_per_chunk: usize,
    split_by: SplitMetric,
) -> Result<SplitPackResult> {
    if max_tokens_per_chunk == 0 {
        return Err(Error::Config(
            "max_tokens_per_chunk must be greater than zero".into(),
        ));
    }
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;
    render_prepared_split(prepared, max_tokens_per_chunk, split_by)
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
    let operator_explicit_includes = overrides.include_patterns.is_some();
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;
    let (discovered, warnings, _sensitive) =
        discover_filtered_files(&resolved.path, &effective, operator_explicit_includes)?;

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

/// Gets a project tree without loading file contents, for a local or remote repository.
pub fn get_project_tree(
    source: &str,
    revision: Option<String>,
    config: PackConfig,
) -> Result<ProjectTree> {
    get_project_tree_inner(source, revision, ConfigInput::Direct(config))
}

/// Gets a project tree without loading file contents, for a local or remote repository with overrides.
pub fn get_project_tree_with_overrides(
    source: &str,
    revision: Option<String>,
    overrides: PackOverrides,
) -> Result<ProjectTree> {
    get_project_tree_inner(source, revision, ConfigInput::Overrides(overrides))
}

fn get_project_tree_inner(
    source: &str,
    revision: Option<String>,
    input: ConfigInput,
) -> Result<ProjectTree> {
    let started = Instant::now();
    let resolved = resolve_source(RepoSource::parse(source, revision)?)?;
    let project_config = load_project_config_for_walk(&resolved.path)?;
    // Extract flag before moving input
    let operator_explicit_includes =
        matches!(&input, ConfigInput::Overrides(o) if o.include_patterns.is_some());
    let effective = input.resolve(project_config.as_ref())?;
    let (mut files, mut warnings, _sensitive) =
        discover_filtered_files(&resolved.path, &effective, operator_explicit_includes)?;
    if effective.semantic && !files.is_empty() {
        let query = effective.focus.as_deref().unwrap_or("important code");
        let max_embed = files.len().min(100);
        if let Err(error) =
            rerank_by_semantic_similarity(&mut files, query, &resolved.path, &effective, max_embed)
        {
            warnings.push(format!("reranking semántico falló: {error}"));
        }
    }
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
pub fn outline_file(path: &Path, source: &str) -> SymbolOutline {
    extract_symbols_outline(path, source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BatchFileRequest, SearchMode, SearchOptions};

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
    fn search_inverted_index_prefilters_redacts_and_invalidates() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("app.rs"),
            "fn init() {}\nlet api_key = \"top-secret-probe-999\";\nfn run() {}\n",
        )
        .unwrap();
        fs::write(temp.path().join("other.rs"), "fn helper() {}\n").unwrap();
        let source = temp.path().to_str().unwrap();

        // First indexed query builds the persistent index from redacted content
        // and must not reveal the secret either in results or on disk.
        let probe = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "top-secret-probe-999".into(),
                use_index: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(probe.index_prefiltered);
        assert!(probe.index_used);
        assert!(probe.matches.is_empty());
        assert_eq!(probe.files_scanned, 0);
        let index_path = temp.path().join(".repocontext.search-index");
        assert!(index_path.exists());
        let persisted = fs::read_to_string(&index_path).unwrap();
        assert!(!persisted.contains("top-secret-probe-999"));
        assert!(!persisted.contains("fn helper"));

        let walked = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn run".into(),
                ..SearchOptions::default()
            },
        )
        .unwrap();
        let indexed = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn run".into(),
                use_index: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(indexed.index_prefiltered);
        assert_eq!(indexed.matches.len(), walked.matches.len());
        assert_eq!(indexed.matches[0].path, "app.rs");
        assert_eq!(indexed.files_scanned, 1);
        // Internal index files are never treated as repository content.
        assert_eq!(walked.files_scanned, 2);

        // Regex and short queries fall back to the exact scan.
        let regex = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: r"fn (run|helper)".into(),
                is_regex: true,
                use_index: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(!regex.index_prefiltered);
        assert_eq!(regex.matches.len(), 2);

        let short = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn".into(),
                use_index: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(!short.index_prefiltered);
        assert_eq!(short.matches.len(), 3);

        // Modified content invalidates the index and new matches are found.
        fs::write(
            temp.path().join("other.rs"),
            "fn helper() {}\nfn run() {}\n",
        )
        .unwrap();
        let refreshed = search_repository(
            source,
            None,
            PackOverrides::default(),
            SearchOptions {
                query: "fn run".into(),
                use_index: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
        assert!(refreshed.index_prefiltered);
        assert_eq!(refreshed.files_matched, 2);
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

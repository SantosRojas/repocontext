use std::time::{Duration, Instant};

use rayon::prelude::*;
use regex::RegexBuilder;

use crate::{
    Error, PackMode, PackOverrides, Result, SearchFileCount, SearchMatch, SearchMode,
    SearchOptions, SearchResult,
    embeddings::rerank_by_semantic_similarity,
    git::{RepoSource, resolve_source},
    index::{get_files_with_cross_session_index, get_files_with_index},
    index_search::{SearchIndex, get_or_build_search_index, redaction_fingerprint},
    security::{SecretScanner, ensure_within_root_canonical, is_sensitive_path},
    walker::DiscoveredFile,
};

use super::{
    ConfigInput, discover_filtered_files, load_project_config_for_walk, metadata_from_resolved,
    read_utf8_bounded, should_skip_lockfile,
};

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
    let operator_explicit_includes = overrides.include_patterns.is_some();
    let effective = ConfigInput::Overrides(overrides).resolve(project_config.as_ref())?;
    let custom_patterns = project_config
        .as_ref()
        .map(|config| config.secrets.custom_patterns.clone())
        .unwrap_or_default();
    let scanner = SecretScanner::new(&custom_patterns)?;

    // Use index if requested (priority: cross-session > repo-local > walk)
    let mut warnings = Vec::new();
    let (files, mut index_used) = if options.use_cross_session_index {
        let (files, used) = get_files_with_cross_session_index(&resolved.path, &effective, true)?;
        // Apply lockfile filter
        let files: Vec<DiscoveredFile> = files
            .into_iter()
            .filter(|file| !should_skip_lockfile(&file.relative, &effective))
            .collect();
        (files, used)
    } else if options.use_index {
        let (files, used) = get_files_with_index(&resolved.path, &effective, true)?;
        // Apply lockfile filter
        let files: Vec<DiscoveredFile> = files
            .into_iter()
            .filter(|file| !should_skip_lockfile(&file.relative, &effective))
            .collect();
        (files, used)
    } else {
        let (discovered, mut walk_warnings, _sensitive) =
            discover_filtered_files(&resolved.path, &effective, operator_explicit_includes)?;
        warnings.append(&mut walk_warnings);
        let files: Vec<DiscoveredFile> = discovered
            .into_iter()
            .filter(|file| !should_skip_lockfile(&file.relative, &effective))
            .collect();
        (files, false)
    };

    let mut files = files;
    // Inverted search index candidate prefilter for eligible literal queries.
    // It only narrows candidate paths; files are still redacted and matched
    // exactly below, preserving scan budgets, timeouts, and redaction semantics.
    let mut index_prefiltered = false;
    if !options.is_regex
        && SearchIndex::can_prefilter(&options.query)
        && (options.use_index || options.use_cross_session_index)
    {
        let fingerprint = redaction_fingerprint(&custom_patterns);
        match get_or_build_search_index(
            &resolved.path,
            &files,
            effective.max_file_bytes,
            &scanner,
            &fingerprint,
            options.use_cross_session_index,
        ) {
            Ok(index) => {
                if let Some(candidates) = index.prefilter_candidates(&options.query) {
                    files.retain(|file| candidates.contains(&file.relative));
                    index_prefiltered = true;
                    index_used = true;
                }
            }
            Err(error) => warnings.push(format!(
                "índice de búsqueda invertido no disponible: {error}"
            )),
        }
    }

    // Semantic reranking: re-rank files by semantic similarity to query
    if options.semantic && !files.is_empty() {
        let max_embed = files.len().min(100); // Bound embedding work to the first 100 files
        if let Err(e) = rerank_by_semantic_similarity(
            &mut files,
            &options.query,
            &resolved.path,
            &effective,
            max_embed,
        ) {
            warnings.push(format!("reranking semántico falló: {e}"));
        }
    }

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
        index_used,
        index_prefiltered,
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

use std::collections::BTreeMap;

use crate::{
    Error, FileAudit, PackChunk, PackReport, PackResult, Result, SplitMetric, SplitPackResult,
    format::{self, OwnedRenderFile, RenderFile},
    tokens::TokenCounter,
};

use super::{LoadedFile, PreparedRepository, push_report_warning};

pub(super) fn render_prepared(mut prepared: PreparedRepository) -> Result<PackResult> {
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
            push_report_warning(&mut prepared.report.warnings, message);
        }
    } else if let Some(limit) = prepared.effective.max_tokens
        && rendered_tokens > limit
    {
        push_report_warning(
            &mut prepared.report.warnings,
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

pub(super) fn render_prepared_split(
    mut prepared: PreparedRepository,
    max_tokens_per_chunk: usize,
    split_by: SplitMetric,
) -> Result<SplitPackResult> {
    let mut groups: Vec<Vec<&LoadedFile>> = Vec::new();
    let mut current: Vec<&LoadedFile> = Vec::new();

    for file in &prepared.selected {
        if file.tokens > max_tokens_per_chunk {
            push_report_warning(
                &mut prepared.report.warnings,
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
                &mut prepared.report.warnings,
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

pub(super) fn build_tree(paths: &[&str]) -> String {
    let mut root = TreeNode::default();
    for path in paths {
        root.insert(path);
    }
    let mut lines = Vec::new();
    root.render(0, &mut lines);
    lines.join("\n")
}

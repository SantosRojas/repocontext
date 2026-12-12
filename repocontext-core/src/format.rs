use std::fmt::Write as _;

use serde::Serialize;

use crate::model::{OutputFormat, PackMode, PackReport, RepositoryMetadata};

pub(crate) struct RenderFile<'a> {
    pub path: &'a str,
    pub language: &'a str,
    pub content: &'a str,
    pub lines: usize,
    pub tokens: usize,
    pub redacted: bool,
}

pub(crate) fn render(
    format: OutputFormat,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &[RenderFile<'_>],
) -> String {
    match format {
        OutputFormat::Xml => render_xml(metadata, report, tree, files),
        OutputFormat::Markdown => render_markdown(metadata, report, tree, files),
        OutputFormat::Text => render_text(metadata, report, tree, files),
        OutputFormat::Json => render_json(metadata, report, tree, files),
    }
}

fn estimated_capacity(tree: &str, files: &[RenderFile<'_>], overhead_per_file: usize) -> usize {
    let content_bytes: usize = files
        .iter()
        .fold(0usize, |acc, f| acc.saturating_add(f.content.len()));
    let overhead = files
        .len()
        .saturating_mul(overhead_per_file)
        .saturating_add(tree.len())
        .saturating_add(512);
    content_bytes
        .saturating_add(overhead)
        .min(128 * 1024 * 1024)
}

fn render_xml(
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &[RenderFile<'_>],
) -> String {
    let mut out = String::with_capacity(estimated_capacity(tree, files, 160));
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repository-context>\n");
    out.push_str("  <metadata name=\"");
    xml_escape_into(&mut out, &metadata.name);
    out.push_str("\" source=\"");
    xml_escape_into(&mut out, &metadata.source);
    out.push_str("\" analyzed_at=\"");
    xml_escape_into(&mut out, &metadata.analyzed_at);
    let _ = write!(
        out,
        "\" mode=\"{}\" files=\"{}\" omitted=\"{}\" tokens=\"{}\"",
        mode_name(metadata.mode),
        report.included_files,
        report.omitted_files,
        report.estimated_tokens
    );
    if let Some(commit) = metadata.commit.as_deref() {
        out.push_str(" commit=\"");
        xml_escape_into(&mut out, commit);
        out.push('"');
    }
    if let Some(branch) = metadata.branch.as_deref() {
        out.push_str(" branch=\"");
        xml_escape_into(&mut out, branch);
        out.push('"');
    }
    if let Some(revision) = metadata.revision.as_deref() {
        out.push_str(" revision=\"");
        xml_escape_into(&mut out, revision);
        out.push('"');
    }
    out.push_str(" />\n");
    if !tree.is_empty() {
        out.push_str("  <directory-tree>\n");
        xml_escape_into(&mut out, tree);
        out.push_str("\n  </directory-tree>\n");
    }
    out.push_str("  <files>\n");
    for file in files {
        out.push_str("    <file path=\"");
        xml_escape_into(&mut out, file.path);
        let _ = writeln!(
            out,
            "\" lines=\"{}\" tokens=\"{}\" redacted=\"{}\">",
            file.lines, file.tokens, file.redacted
        );
        // XML escaping is used instead of CDATA because source code may itself contain
        // the CDATA terminator. This remains well-formed for arbitrary UTF-8 text.
        out.push_str("      <content>");
        xml_escape_into(&mut out, file.content);
        out.push_str("</content>\n    </file>\n");
    }
    out.push_str("  </files>\n</repository-context>\n");
    out
}

fn render_markdown(
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &[RenderFile<'_>],
) -> String {
    let mut out = String::with_capacity(estimated_capacity(tree, files, 128));
    let _ = write!(
        out,
        "# Repository context: {}\n\n- Source: `{}`\n- Analyzed: `{}`\n- Mode: `{}`\n- Commit: `{}`\n- Included files: {}\n- Omitted files: {}\n- Estimated tokens: {}\n\n",
        markdown_escape_inline(&metadata.name),
        markdown_escape_inline(&metadata.source),
        markdown_escape_inline(&metadata.analyzed_at),
        mode_name(metadata.mode),
        markdown_escape_inline(metadata.commit.as_deref().unwrap_or("unknown")),
        report.included_files,
        report.omitted_files,
        report.estimated_tokens
    );
    if !tree.is_empty() {
        out.push_str("## Project tree\n\n```text\n");
        out.push_str(tree);
        out.push_str("\n```\n\n");
    }
    out.push_str("## Files\n\n");
    for file in files {
        let _ = write!(
            out,
            "### `{}`\n\n<!-- lines: {}, tokens: {}, redacted: {} -->\n\n",
            file.path, file.lines, file.tokens, file.redacted
        );
        let fence = markdown_fence(file.content);
        let lang = markdown_lang_for_path(file.path);
        let _ = writeln!(out, "{fence}{lang}");
        out.push_str(file.content);
        if !file.content.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&fence);
        out.push_str("\n\n");
    }
    out
}

fn render_text(
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &[RenderFile<'_>],
) -> String {
    let mut out = String::with_capacity(estimated_capacity(tree, files, 96));
    let _ = write!(
        out,
        "REPOSITORY: {}\nSOURCE: {}\nANALYZED: {}\nMODE: {}\nCOMMIT: {}\nFILES: {} (omitted: {})\nTOKENS: {}\n\n",
        text_escape(&metadata.name),
        text_escape(&metadata.source),
        text_escape(&metadata.analyzed_at),
        mode_name(metadata.mode),
        text_escape(metadata.commit.as_deref().unwrap_or("unknown")),
        report.included_files,
        report.omitted_files,
        report.estimated_tokens
    );
    if !tree.is_empty() {
        out.push_str("PROJECT TREE\n------------\n");
        out.push_str(tree);
        out.push_str("\n\n");
    }
    for file in files {
        let _ = writeln!(
            out,
            "\n===== FILE: {} | lines={} | tokens={} | redacted={} =====",
            file.path, file.lines, file.tokens, file.redacted
        );
        out.push_str(file.content);
        if !file.content.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[derive(Serialize)]
struct JsonPackPayload<'a> {
    metadata: &'a RepositoryMetadata,
    report: &'a PackReport,
    #[serde(skip_serializing_if = "str::is_empty")]
    tree: &'a str,
    files: Vec<JsonPackFile<'a>>,
}

#[derive(Serialize)]
struct JsonPackFile<'a> {
    path: &'a str,
    language: &'a str,
    lines: usize,
    tokens: usize,
    redacted: bool,
    content: &'a str,
}

fn render_json(
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &[RenderFile<'_>],
) -> String {
    let payload = JsonPackPayload {
        metadata,
        report,
        tree,
        files: files
            .iter()
            .map(|file| JsonPackFile {
                path: file.path,
                language: file.language,
                lines: file.lines,
                tokens: file.tokens,
                redacted: file.redacted,
                content: file.content,
            })
            .collect(),
    };
    let mut rendered =
        serde_json::to_string_pretty(&payload).expect("JsonPackPayload is always serializable");
    rendered.push('\n');
    rendered
}

/// Streams XML 1.0 escaping directly into `out` in contiguous slices without
/// allocating an intermediate String per file.
fn xml_escape_into(out: &mut String, input: &str) {
    let mut last = 0usize;
    for (idx, ch) in input.char_indices() {
        let replacement = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            _ if is_xml10_char(ch) => continue,
            _ => "\u{FFFD}",
        };
        if last < idx {
            out.push_str(&input[last..idx]);
        }
        out.push_str(replacement);
        last = idx + ch.len_utf8();
    }
    if last < input.len() {
        out.push_str(&input[last..]);
    }
}

fn is_xml10_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Escape text for use inside markdown backticks/code fences or inline code.
/// Replaces backticks with their Unicode fullwidth variant to avoid breaking fences.
fn markdown_escape_inline(input: &str) -> String {
    input.replace(['\n', '\r'], " ").replace('`', "\u{FF60}")
}

/// Escape text for plain text output. Replaces newlines with spaces.
fn text_escape(input: &str) -> String {
    input.replace(['\n', '\r'], " ")
}

fn markdown_fence(content: &str) -> String {
    let mut longest = 0usize;
    let mut current = 0usize;
    for byte in content.bytes() {
        if byte == b'`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    "`".repeat(longest.max(2) + 1)
}

fn markdown_lang_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .filter(|_| path.contains('.'))
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "rs" => "rust",
        "ts" => "typescript",
        "tsx" => "tsx",
        "js" | "mjs" | "cjs" => "javascript",
        "jsx" => "jsx",
        "py" | "pyi" => "python",
        "go" => "go",
        "java" => "java",
        "kt" | "kts" => "kotlin",
        "cs" => "csharp",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" => "cpp",
        "php" => "php",
        "rb" => "ruby",
        "swift" => "swift",
        "sql" => "sql",
        "md" | "markdown" => "markdown",
        "json" | "jsonc" => "json",
        "toml" => "toml",
        "yaml" | "yml" => "yaml",
        "sh" | "bash" | "zsh" => "bash",
        "ps1" => "powershell",
        "html" | "htm" => "html",
        "css" => "css",
        "scss" => "scss",
        "xml" | "svg" => "xml",
        _ => "text",
    }
}

fn mode_name(mode: PackMode) -> &'static str {
    match mode {
        PackMode::Full => "full",
        PackMode::Compressed => "compressed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PackMode, RepositoryMetadata};

    #[test]
    fn xml_escapes_cdata_terminator_and_markup() {
        let metadata = RepositoryMetadata {
            name: "repo<&".into(),
            source: "local".into(),
            revision: None,
            commit: None,
            branch: None,
            analyzed_at: "now".into(),
            mode: PackMode::Full,
        };
        let report = PackReport::default();
        let file = RenderFile {
            path: "a<&.rs",
            language: "Rust",
            content: "let x = \"</content>]]>\";\x01",
            lines: 1,
            tokens: 8,
            redacted: false,
        };
        let output = render(OutputFormat::Xml, &metadata, &report, "", &[file]);
        assert!(output.contains("&lt;/content&gt;]]&gt;"));
        assert!(output.contains("repo&lt;&amp;"));
        assert!(output.contains('\u{FFFD}'));
        assert!(!output.contains('\x01'));
    }

    #[test]
    fn markdown_uses_language_tag_and_widens_fence_when_needed() {
        let metadata = RepositoryMetadata {
            name: "demo".into(),
            source: "local".into(),
            revision: None,
            commit: Some("abc123".into()),
            branch: Some("main".into()),
            analyzed_at: "now".into(),
            mode: PackMode::Full,
        };
        let report = PackReport::default();
        let file = RenderFile {
            path: "docs/example.md",
            language: "Markdown",
            content: "```rust\nfn main() {}\n```\n",
            lines: 3,
            tokens: 10,
            redacted: false,
        };
        let output = render(
            OutputFormat::Markdown,
            &metadata,
            &report,
            "docs/\n  example.md",
            &[file],
        );
        assert!(output.contains("````markdown\n"));
        assert!(output.contains("````\n"));
    }

    #[test]
    fn json_format_emits_valid_structured_document() {
        let metadata = RepositoryMetadata {
            name: "demo".into(),
            source: "./demo".into(),
            revision: None,
            commit: Some("abc123".into()),
            branch: Some("main".into()),
            analyzed_at: String::new(),
            mode: PackMode::Full,
        };
        let report = PackReport {
            included_files: 1,
            estimated_tokens: 10,
            model: "cl100k_base".into(),
            ..PackReport::default()
        };
        let file = RenderFile {
            path: "src/lib.rs",
            language: "Rust",
            content: "pub fn ok() {}\n",
            lines: 1,
            tokens: 10,
            redacted: false,
        };
        let output = render(
            OutputFormat::Json,
            &metadata,
            &report,
            "src/\n  lib.rs",
            &[file],
        );
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["metadata"]["name"], "demo");
        assert_eq!(parsed["report"]["included_files"], 1);
        assert_eq!(parsed["files"][0]["path"], "src/lib.rs");
        assert_eq!(parsed["files"][0]["language"], "Rust");
        assert_eq!(parsed["files"][0]["content"], "pub fn ok() {}\n");
    }

    #[test]
    fn markdown_escape_inline_replaces_backticks_and_newlines() {
        assert_eq!(markdown_escape_inline("hello`world"), "hello\u{FF60}world");
        assert_eq!(markdown_escape_inline("line1\nline2"), "line1 line2");
        // \r\n becomes two spaces since both are replaced
        assert_eq!(markdown_escape_inline("hello\r\nworld"), "hello  world");
    }

    #[test]
    fn text_escape_replaces_newlines() {
        assert_eq!(text_escape("line1\nline2"), "line1 line2");
        // \r\n becomes two spaces since both are replaced
        assert_eq!(text_escape("hello\r\nworld"), "hello  world");
    }

    #[test]
    fn markdown_metadata_escapes_backticks_and_newlines() {
        let metadata = RepositoryMetadata {
            name: "repo`name".into(),
            source: "source\nwith\nnewlines".into(),
            revision: None,
            commit: Some("commit`hash".into()),
            branch: Some("main".into()),
            analyzed_at: "2024-01-01T00:00:00Z".into(),
            mode: PackMode::Full,
        };
        let report = PackReport::default();
        let output = render(OutputFormat::Markdown, &metadata, &report, "", &[]);
        assert!(output.contains("repo\u{FF60}name"));
        assert!(output.contains("source with newlines"));
        assert!(output.contains("commit\u{FF60}hash"));
    }

    #[test]
    fn text_metadata_escapes_newlines() {
        let metadata = RepositoryMetadata {
            name: "repo".into(),
            source: "source\nwith\nnewlines".into(),
            revision: None,
            commit: Some("commit".into()),
            branch: Some("main".into()),
            analyzed_at: "2024-01-01T00:00:00Z".into(),
            mode: PackMode::Full,
        };
        let report = PackReport::default();
        let output = render(OutputFormat::Text, &metadata, &report, "", &[]);
        assert!(output.contains("SOURCE: source with newlines"));
        // Check that metadata section (first 7 lines) has no literal newlines in values
        let metadata_section = output.lines().take(7).collect::<Vec<_>>().join("\n");
        assert!(metadata_section.contains("SOURCE: source with newlines"));
        assert!(!metadata_section.contains("SOURCE: source\nwith\nnewlines"));
    }
}

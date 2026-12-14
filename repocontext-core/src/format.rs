use std::io;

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

/// An owned render input used when contents can be released as soon as each file
/// has been written, keeping the peak memory close to one copy of the payload.
pub(crate) struct OwnedRenderFile {
    pub path: String,
    pub language: String,
    pub content: String,
    pub lines: usize,
    pub tokens: usize,
    pub redacted: bool,
}

/// Uniform access to borrowed and owned render inputs.
pub(crate) trait PackFile {
    fn view(&self) -> RenderFile<'_>;
    fn release(&mut self) {}
}

impl PackFile for RenderFile<'_> {
    fn view(&self) -> RenderFile<'_> {
        RenderFile {
            path: self.path,
            language: self.language,
            content: self.content,
            lines: self.lines,
            tokens: self.tokens,
            redacted: self.redacted,
        }
    }
}

impl PackFile for OwnedRenderFile {
    fn view(&self) -> RenderFile<'_> {
        RenderFile {
            path: &self.path,
            language: &self.language,
            content: &self.content,
            lines: self.lines,
            tokens: self.tokens,
            redacted: self.redacted,
        }
    }

    fn release(&mut self) {
        // Drop the allocation instead of keeping every file body alive while the
        // rendered document grows.
        self.content = String::new();
    }
}

pub(crate) fn render<F: PackFile>(
    format: OutputFormat,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> String {
    let mut sink =
        StringSink::with_capacity(estimated_capacity(tree, files, overhead_per_file(format)));
    write_pack(&mut sink, format, metadata, report, tree, files)
        .expect("rendering into a String cannot fail");
    sink.into_string()
}

fn overhead_per_file(format: OutputFormat) -> usize {
    match format {
        OutputFormat::Xml => 160,
        OutputFormat::Markdown => 128,
        OutputFormat::Text => 96,
        OutputFormat::Json => 256,
        OutputFormat::Jsonl => 256,
    }
}

/// Upper bound for the upfront render reservation. The sink still grows if the
/// document is larger, but a single allocation never claims more than this.
const MAX_RENDER_RESERVE: usize = 128 * 1024 * 1024;

fn estimated_capacity<F: PackFile>(tree: &str, files: &[F], overhead_per_file: usize) -> usize {
    let content_bytes: usize = files
        .iter()
        .fold(0usize, |acc, f| acc.saturating_add(f.view().content.len()));
    let overhead = files
        .len()
        .saturating_mul(overhead_per_file)
        .saturating_add(tree.len())
        .saturating_add(512);
    content_bytes
        .saturating_add(overhead)
        .min(MAX_RENDER_RESERVE)
}

/// Streams the rendered document into `writer`. Formats other than JSON release
/// each file body as soon as it has been written.
pub(crate) fn write_pack<W: io::Write, F: PackFile>(
    writer: &mut W,
    format: OutputFormat,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    match format {
        OutputFormat::Xml => write_xml(writer, metadata, report, tree, files),
        OutputFormat::Markdown => write_markdown(writer, metadata, report, tree, files),
        OutputFormat::Text => write_text(writer, metadata, report, tree, files),
        OutputFormat::Json => write_json(writer, metadata, report, tree, files),
        OutputFormat::Jsonl => write_jsonl(writer, metadata, report, tree, files),
    }
}

fn write_xml<W: io::Write, F: PackFile>(
    out: &mut W,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    out.write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repository-context>\n")?;
    out.write_all(b"  <metadata name=\"")?;
    xml_escape_into(out, &metadata.name)?;
    out.write_all(b"\" source=\"")?;
    xml_escape_into(out, &metadata.source)?;
    out.write_all(b"\" analyzed_at=\"")?;
    xml_escape_into(out, &metadata.analyzed_at)?;
    write!(
        out,
        "\" mode=\"{}\" files=\"{}\" omitted=\"{}\" tokens=\"{}\"",
        mode_name(metadata.mode),
        report.included_files,
        report.omitted_files,
        report.estimated_tokens
    )?;
    if let Some(commit) = metadata.commit.as_deref() {
        out.write_all(b" commit=\"")?;
        xml_escape_into(out, commit)?;
        out.write_all(b"\"")?;
    }
    if let Some(branch) = metadata.branch.as_deref() {
        out.write_all(b" branch=\"")?;
        xml_escape_into(out, branch)?;
        out.write_all(b"\"")?;
    }
    if let Some(revision) = metadata.revision.as_deref() {
        out.write_all(b" revision=\"")?;
        xml_escape_into(out, revision)?;
        out.write_all(b"\"")?;
    }
    out.write_all(b" />\n")?;
    if !tree.is_empty() {
        out.write_all(b"  <directory-tree>\n")?;
        xml_escape_into(out, tree)?;
        out.write_all(b"\n  </directory-tree>\n")?;
    }
    out.write_all(b"  <files>\n")?;
    for file in files.iter_mut() {
        let view = file.view();
        out.write_all(b"    <file path=\"")?;
        xml_escape_into(out, view.path)?;
        writeln!(
            out,
            "\" lines=\"{}\" tokens=\"{}\" redacted=\"{}\">",
            view.lines, view.tokens, view.redacted
        )?;
        // XML escaping is used instead of CDATA because source code may itself contain
        // the CDATA terminator. This remains well-formed for arbitrary UTF-8 text.
        out.write_all(b"      <content>")?;
        xml_escape_into(out, view.content)?;
        out.write_all(b"</content>\n    </file>\n")?;
        file.release();
    }
    out.write_all(b"  </files>\n</repository-context>\n")
}

fn write_markdown<W: io::Write, F: PackFile>(
    out: &mut W,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    write!(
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
    )?;
    if !tree.is_empty() {
        out.write_all(b"## Project tree\n\n```text\n")?;
        out.write_all(tree.as_bytes())?;
        out.write_all(b"\n```\n\n")?;
    }
    out.write_all(b"## Files\n\n")?;
    for file in files.iter_mut() {
        let view = file.view();
        write!(
            out,
            "### `{}`\n\n<!-- lines: {}, tokens: {}, redacted: {} -->\n\n",
            view.path, view.lines, view.tokens, view.redacted
        )?;
        let fence = markdown_fence(view.content);
        let lang = markdown_lang_for_path(view.path);
        writeln!(out, "{fence}{lang}")?;
        out.write_all(view.content.as_bytes())?;
        if !view.content.ends_with('\n') {
            out.write_all(b"\n")?;
        }
        out.write_all(fence.as_bytes())?;
        out.write_all(b"\n\n")?;
        file.release();
    }
    Ok(())
}

fn write_text<W: io::Write, F: PackFile>(
    out: &mut W,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    write!(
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
    )?;
    if !tree.is_empty() {
        out.write_all(b"PROJECT TREE\n------------\n")?;
        out.write_all(tree.as_bytes())?;
        out.write_all(b"\n\n")?;
    }
    for file in files.iter_mut() {
        let view = file.view();
        writeln!(
            out,
            "\n===== FILE: {} | lines={} | tokens={} | redacted={} =====",
            view.path, view.lines, view.tokens, view.redacted
        )?;
        out.write_all(view.content.as_bytes())?;
        if !view.content.ends_with('\n') {
            out.write_all(b"\n")?;
        }
        file.release();
    }
    Ok(())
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

fn write_json<W: io::Write, F: PackFile>(
    out: &mut W,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    {
        let payload = JsonPackPayload {
            metadata,
            report,
            tree,
            files: files
                .iter()
                .map(|file| {
                    let view = file.view();
                    JsonPackFile {
                        path: view.path,
                        language: view.language,
                        lines: view.lines,
                        tokens: view.tokens,
                        redacted: view.redacted,
                        content: view.content,
                    }
                })
                .collect(),
        };
        serde_json::to_writer_pretty(&mut *out, &payload).map_err(io::Error::other)?;
    }
    for file in files.iter_mut() {
        file.release();
    }
    out.write_all(b"\n")
}

/// Write JSONL (one JSON object per line) for streaming consumption.
/// Each line is a complete JSON object representing a file.
fn write_jsonl<W: io::Write, F: PackFile>(
    out: &mut W,
    metadata: &RepositoryMetadata,
    report: &PackReport,
    tree: &str,
    files: &mut [F],
) -> io::Result<()> {
    // First line: metadata + report + tree (header)
    let header = JsonlHeader {
        metadata,
        report,
        tree,
    };
    serde_json::to_writer(&mut *out, &header).map_err(io::Error::other)?;
    out.write_all(b"\n")?;

    // Then one line per file
    for file in files.iter_mut() {
        let view = file.view();
        let record = JsonlFileRecord {
            path: view.path,
            language: view.language,
            lines: view.lines,
            tokens: view.tokens,
            redacted: view.redacted,
            content: view.content,
        };
        serde_json::to_writer(&mut *out, &record).map_err(io::Error::other)?;
        out.write_all(b"\n")?;
        file.release();
    }

    Ok(())
}

#[derive(Serialize)]
struct JsonlHeader<'a> {
    metadata: &'a RepositoryMetadata,
    report: &'a PackReport,
    tree: &'a str,
}

#[derive(Serialize)]
struct JsonlFileRecord<'a> {
    path: &'a str,
    language: &'a str,
    lines: usize,
    tokens: usize,
    redacted: bool,
    content: &'a str,
}

/// Incremental UTF-8 sink so `render` can keep returning a `String` while the
/// renderers write through `io::Write` without an intermediate byte buffer.
#[derive(Default)]
struct StringSink {
    text: String,
    pending: Vec<u8>,
}

impl StringSink {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            text: String::with_capacity(capacity),
            pending: Vec::new(),
        }
    }

    fn into_string(self) -> String {
        debug_assert!(self.pending.is_empty());
        self.text
    }
}

impl io::Write for StringSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        match std::str::from_utf8(&self.pending) {
            Ok(text) => {
                self.text.push_str(text);
                self.pending.clear();
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if valid > 0 {
                    let text = std::str::from_utf8(&self.pending[..valid])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;
                    self.text.push_str(text);
                    self.pending.drain(..valid);
                }
                if err.error_len().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid UTF-8 in rendered output",
                    ));
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete UTF-8 in rendered output",
            ))
        }
    }
}

/// Streams XML 1.0 escaping directly into `out` in contiguous slices without
/// allocating an intermediate String per file.
fn xml_escape_into<W: io::Write>(out: &mut W, input: &str) -> io::Result<()> {
    let mut last = 0usize;
    for (idx, ch) in input.char_indices() {
        let replacement = match ch {
            '&' => Some("&amp;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            '"' => Some("&quot;"),
            '\'' => Some("&apos;"),
            _ if is_xml10_char(ch) => None,
            _ => Some("\u{FFFD}"),
        };
        let Some(replacement) = replacement else {
            continue;
        };
        out.write_all(&input.as_bytes()[last..idx])?;
        out.write_all(replacement.as_bytes())?;
        last = idx + ch.len_utf8();
    }
    out.write_all(&input.as_bytes()[last..])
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
        let output = render(OutputFormat::Xml, &metadata, &report, "", &mut [file]);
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
            &mut [file],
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
            &mut [file],
        );
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["metadata"]["name"], "demo");
        assert_eq!(parsed["report"]["included_files"], 1);
        assert_eq!(parsed["files"][0]["path"], "src/lib.rs");
        assert_eq!(parsed["files"][0]["language"], "Rust");
        assert_eq!(parsed["files"][0]["content"], "pub fn ok() {}\n");
    }

    #[test]
    fn render_reservation_is_capped() {
        let file = RenderFile {
            path: "a.rs",
            language: "Rust",
            content: "fn a() {}",
            lines: 1,
            tokens: 3,
            redacted: false,
        };
        let files = [file];
        assert_eq!(
            estimated_capacity("tree", &files, usize::MAX / 2),
            MAX_RENDER_RESERVE
        );
    }

    #[test]
    fn json_streaming_matches_pretty_serialization() {
        let metadata = RepositoryMetadata {
            name: "demo".into(),
            source: "./demo".into(),
            revision: None,
            commit: None,
            branch: None,
            analyzed_at: "now".into(),
            mode: PackMode::Full,
        };
        let report = PackReport::default();
        let content = "fn héllo() { let s = \"<&>\"; }\n";
        let file = RenderFile {
            path: "src/héllo.rs",
            language: "Rust",
            content,
            lines: 1,
            tokens: 12,
            redacted: false,
        };
        let output = render(
            OutputFormat::Json,
            &metadata,
            &report,
            "src/\n  héllo.rs",
            &mut [file],
        );
        let payload = JsonPackPayload {
            metadata: &metadata,
            report: &report,
            tree: "src/\n  héllo.rs",
            files: vec![JsonPackFile {
                path: "src/héllo.rs",
                language: "Rust",
                lines: 1,
                tokens: 12,
                redacted: false,
                content,
            }],
        };
        let mut expected = serde_json::to_string_pretty(&payload).unwrap();
        expected.push('\n');
        assert_eq!(output, expected);
    }

    #[test]
    fn streaming_render_releases_owned_contents() {
        for format in [
            OutputFormat::Xml,
            OutputFormat::Markdown,
            OutputFormat::Text,
            OutputFormat::Json,
        ] {
            let metadata = RepositoryMetadata {
                name: "demo".into(),
                source: "./demo".into(),
                revision: None,
                commit: None,
                branch: None,
                analyzed_at: "now".into(),
                mode: PackMode::Full,
            };
            let report = PackReport::default();
            let mut files = vec![OwnedRenderFile {
                path: "src/lib.rs".into(),
                language: "Rust".into(),
                content: "pub fn ok() {}\n".into(),
                lines: 1,
                tokens: 5,
                redacted: false,
            }];
            let output = render(format, &metadata, &report, "", &mut files);
            assert!(output.contains("pub fn ok()"));
            assert!(
                files[0].content.is_empty(),
                "{format:?} kept the file body alive"
            );
        }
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
        let output =
            render::<RenderFile<'_>>(OutputFormat::Markdown, &metadata, &report, "", &mut []);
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
        let output = render::<RenderFile<'_>>(OutputFormat::Text, &metadata, &report, "", &mut []);
        assert!(output.contains("SOURCE: source with newlines"));
        // Check that metadata section (first 7 lines) has no literal newlines in values
        let metadata_section = output.lines().take(7).collect::<Vec<_>>().join("\n");
        assert!(metadata_section.contains("SOURCE: source with newlines"));
        assert!(!metadata_section.contains("SOURCE: source\nwith\nnewlines"));
    }
}

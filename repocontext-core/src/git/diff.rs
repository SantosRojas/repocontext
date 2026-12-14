//! Changed-file discovery and bounded, redacted diff collection.

use std::{fs, path::Path, time::Duration};

use crate::{
    Error, Result,
    model::DiffFileEntry,
    security::{SecretScanner, ensure_within_root, is_sensitive_path},
};

use super::remote::{run_git_stdout, run_git_stdout_bounded};

/// Hard cap for Git path listings (`diff --name-only`, `ls-files`).
const GIT_PATH_LIST_LIMIT: usize = 8 * 1024 * 1024;
/// Extra bytes accepted beyond the rendered diff budget so filtering/redaction can
/// trim the patch without losing content that would still fit.
const GIT_DIFF_READ_MARGIN: usize = 64 * 1024;

/// Returns repository-relative paths changed since `base`, including untracked files.
///
/// Used by `--changed-since` / diff packing. The base is passed as a single argument
/// terminated by `--`, and rejected if it starts with `-` or contains whitespace/control
/// characters, so it cannot inject Git options.
pub fn changed_files_since(root: &Path, base: &str) -> Result<Vec<String>> {
    changed_files_since_with_options(root, base, false)
}

/// Variant of [`changed_files_since`] that can opt into Git rename detection.
///
/// Rename detection only affects how the diff is reported; the returned set
/// stays sorted (`BTreeSet`), so ordering is stable in both modes.
pub fn changed_files_since_with_options(
    root: &Path,
    base: &str,
    find_renames: bool,
) -> Result<Vec<String>> {
    validate_diff_base(base)?;
    let timeout = Duration::from_secs(60);
    let rename_flag = if find_renames {
        "--find-renames"
    } else {
        "--no-renames"
    };
    let diff = run_git_stdout_bounded(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "-z",
            rename_flag,
            "--diff-filter=ACMRTUXB",
            base,
            "--",
        ],
        timeout,
        GIT_PATH_LIST_LIMIT,
    )?;
    if diff.truncated {
        return Err(Error::LimitExceeded(format!(
            "la lista de archivos cambiados supera {GIT_PATH_LIST_LIMIT} bytes; reduzca el rango del diff"
        )));
    }
    let mut changed: std::collections::BTreeSet<String> = split_nul_paths(&diff.bytes);

    // Untracked files are useful context in local reviews and are excluded from `git diff`.
    if let Ok(untracked) = run_git_stdout_bounded(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ],
        timeout,
        GIT_PATH_LIST_LIMIT,
    ) {
        if untracked.truncated {
            return Err(Error::LimitExceeded(format!(
                "la lista de archivos no rastreados supera {GIT_PATH_LIST_LIMIT} bytes"
            )));
        }
        changed.extend(split_nul_paths(&untracked.bytes));
    }
    Ok(changed.into_iter().collect())
}

pub(crate) struct CollectedGitDiff {
    pub files: Vec<DiffFileEntry>,
    pub patch: String,
    pub truncated: bool,
    pub redacted: bool,
    pub warnings: Vec<String>,
}

pub(crate) fn collect_git_diff(
    root: &Path,
    base: Option<&str>,
    max_bytes: usize,
    scanner: &SecretScanner,
) -> Result<CollectedGitDiff> {
    if let Some(rev) = base {
        validate_diff_base(rev)?;
    }
    let timeout = Duration::from_secs(60);
    let effective_base = match base {
        Some(rev) => Some(rev.to_owned()),
        None => {
            if run_git_stdout(root, &["rev-parse", "--verify", "HEAD"], timeout).is_some() {
                Some("HEAD".to_owned())
            } else {
                None
            }
        }
    };

    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut patch = String::new();
    let mut truncated = false;
    let mut redacted = false;
    let mut sensitive_omitted = std::collections::BTreeSet::new();

    if let Some(ref rev) = effective_base {
        let status_output = run_git_stdout_bounded(
            root,
            &[
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-status",
                "-z",
                rev,
                "--",
            ],
            timeout,
            GIT_PATH_LIST_LIMIT,
        )?;
        if status_output.truncated {
            warnings.push(format!(
                "lista de archivos del diff truncada al superar {GIT_PATH_LIST_LIMIT} bytes"
            ));
        }
        let status_bytes = if status_output.truncated {
            complete_prefix(&status_output.bytes, 0)
        } else {
            &status_output.bytes
        };
        for entry in parse_name_status_z(status_bytes) {
            if is_sensitive_path(Path::new(&entry.path))
                || entry
                    .old_path
                    .as_deref()
                    .is_some_and(|old| is_sensitive_path(Path::new(old)))
            {
                sensitive_omitted.insert(entry.path);
                continue;
            }
            files.push(entry);
        }

        let patch_limit = max_bytes.saturating_add(GIT_DIFF_READ_MARGIN);
        let raw_patch = run_git_stdout_bounded(
            root,
            &[
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-color",
                "--no-ext-diff",
                "--unified=3",
                rev,
                "--",
            ],
            timeout,
            patch_limit,
        )?;
        let raw_bytes = if raw_patch.truncated {
            // Never redact a partial trailing line: cutting mid-secret could leave a
            // fragment that no pattern recognizes. Drop it instead.
            complete_prefix(&raw_patch.bytes, b'\n')
        } else {
            &raw_patch.bytes
        };
        let raw_text = String::from_utf8_lossy(raw_bytes);
        let filtered_patch = filter_sensitive_diff_sections(&raw_text);
        let (safe_patch, was_redacted) = scanner.redact(&filtered_patch);
        redacted |= was_redacted;
        append_bounded_patch(&mut patch, &safe_patch, max_bytes, &mut truncated);
        truncated |= raw_patch.truncated;
    }

    if let Ok(untracked_output) = run_git_stdout_bounded(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ],
        timeout,
        GIT_PATH_LIST_LIMIT,
    ) {
        if untracked_output.truncated {
            warnings.push(format!(
                "lista de archivos no rastreados truncada al superar {GIT_PATH_LIST_LIMIT} bytes"
            ));
        }
        let untracked_bytes = if untracked_output.truncated {
            complete_prefix(&untracked_output.bytes, 0)
        } else {
            &untracked_output.bytes
        };
        for rel in split_nul_paths(untracked_bytes) {
            if is_sensitive_path(Path::new(&rel)) {
                sensitive_omitted.insert(rel);
                continue;
            }
            files.push(DiffFileEntry {
                status: "??".to_owned(),
                path: rel.clone(),
                old_path: None,
            });
            if !truncated
                && let Ok(canonical) = ensure_within_root(root, Path::new(&rel))
                && let Ok(meta) = fs::metadata(&canonical)
                && meta.is_file()
                && meta.len() <= 256 * 1024
                && let Ok(bytes) = fs::read(&canonical)
                && !bytes.contains(&0)
                && let Ok(text) = String::from_utf8(bytes)
            {
                let (safe_text, was_redacted) = scanner.redact(&text);
                redacted |= was_redacted;
                let mut section = format!("--- /dev/null\n+++ b/{rel}\n");
                for line in safe_text.lines() {
                    section.push('+');
                    section.push_str(line);
                    section.push('\n');
                }
                append_bounded_patch(&mut patch, &section, max_bytes, &mut truncated);
            }
        }
    }

    for path in sensitive_omitted {
        warnings.push(format!("diff de archivo sensible omitido: {path}"));
    }

    Ok(CollectedGitDiff {
        files,
        patch,
        truncated,
        redacted,
        warnings,
    })
}

/// Keep only the prefix ending at the last `separator` byte.
fn complete_prefix(bytes: &[u8], separator: u8) -> &[u8] {
    match bytes.iter().rposition(|byte| *byte == separator) {
        Some(position) => &bytes[..=position],
        None => &[],
    }
}

fn split_nul_paths(bytes: &[u8]) -> std::collections::BTreeSet<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).trim().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_name_status_z(bytes: &[u8]) -> Vec<DiffFileEntry> {
    let mut parts = bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).replace('\\', "/"));
    let mut entries = Vec::new();
    while let Some(status) = parts.next() {
        let code = status.chars().next().unwrap_or('M');
        if matches!(code, 'R' | 'C') {
            if let (Some(old_path), Some(new_path)) = (parts.next(), parts.next()) {
                entries.push(DiffFileEntry {
                    status,
                    path: new_path,
                    old_path: Some(old_path),
                });
            }
        } else if let Some(path) = parts.next() {
            entries.push(DiffFileEntry {
                status,
                path,
                old_path: None,
            });
        }
    }
    entries
}

fn filter_sensitive_diff_sections(patch: &str) -> String {
    let mut out = String::with_capacity(patch.len());
    let mut include_section = true;
    for line in patch.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            include_section = !diff_header_mentions_sensitive(rest);
        }
        if include_section {
            out.push_str(line);
        }
    }
    out
}

fn diff_header_mentions_sensitive(rest: &str) -> bool {
    for token in rest.split_whitespace() {
        let trimmed = token.trim_matches('"');
        let path = trimmed
            .strip_prefix("a/")
            .or_else(|| trimmed.strip_prefix("b/"))
            .unwrap_or(trimmed);
        if is_sensitive_path(Path::new(path)) {
            return true;
        }
    }
    false
}

fn append_bounded_patch(dst: &mut String, chunk: &str, max_bytes: usize, truncated: &mut bool) {
    if chunk.is_empty() || *truncated {
        return;
    }
    if !dst.is_empty() && !dst.ends_with('\n') {
        dst.push('\n');
    }
    let remaining = max_bytes.saturating_sub(dst.len());
    if chunk.len() <= remaining {
        dst.push_str(chunk);
    } else {
        let mut cutoff = remaining;
        while cutoff > 0 && !chunk.is_char_boundary(cutoff) {
            cutoff -= 1;
        }
        dst.push_str(&chunk[..cutoff]);
        dst.push_str("\n... [diff truncated]\n");
        *truncated = true;
    }
}

pub(crate) fn validate_diff_base(base: &str) -> Result<()> {
    let trimmed = base.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::Git(
            "referencia base inválida para --changed-since".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn collect_git_diff_truncates_large_patches_without_failing() {
        let repo = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| {
            let output = Command::new("git")
                .current_dir(repo.path())
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        fs::write(repo.path().join("big.txt"), "old\n").unwrap();
        run(&["init", "-q"]);
        run(&["config", "user.email", "test@example.test"]);
        run(&["config", "user.name", "test"]);
        run(&["add", "-A"]);
        run(&["commit", "-qm", "init"]);
        fs::write(
            repo.path().join("big.txt"),
            format!("{}\n", "x".repeat(2 * 1024 * 1024)),
        )
        .unwrap();

        let scanner = SecretScanner::new(&[]).unwrap();
        let diff = collect_git_diff(repo.path(), None, 4096, &scanner).unwrap();
        assert!(diff.truncated);
        assert!(diff.patch.starts_with("diff --git "), "{}", diff.patch);
        assert!(
            diff.patch.len() <= 4096 + "\n... [diff truncated]\n".len(),
            "patch retained {} bytes",
            diff.patch.len()
        );
    }

    #[test]
    fn complete_prefix_drops_partial_trailing_record() {
        assert_eq!(complete_prefix(b"a\0b\0c", 0), b"a\0b\0");
        assert_eq!(complete_prefix(b"line\npartial", b'\n'), b"line\n");
        assert_eq!(complete_prefix(b"no separator", b'\n'), b"");
    }

    #[test]
    fn diff_base_rejects_option_injection_and_whitespace() {
        assert!(validate_diff_base("main").is_ok());
        assert!(validate_diff_base("v1.2.3").is_ok());
        assert!(validate_diff_base("HEAD~3").is_ok());
        assert!(validate_diff_base("--upload-pack=evil").is_err());
        assert!(validate_diff_base("main; rm -rf /").is_err());
        assert!(validate_diff_base("").is_err());
    }
}

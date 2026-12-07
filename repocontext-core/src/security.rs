use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use regex::{Regex, RegexSet};

use crate::{Error, Result};

const DEFAULT_SENSITIVE_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "credentials",
    "credentials.json",
    "service-account.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "kubeconfig",
    "application_default_credentials.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".dockercfg",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".htpasswd",
    ".envrc",
];

pub(crate) const SENSITIVE_DIRECTORIES: &[&str] = &[
    ".ssh",
    ".aws",
    ".azure",
    ".gnupg",
    ".kube",
    ".terraform",
    ".vault",
    ".docker",
];

#[derive(Clone, Copy)]
enum PatternBehavior {
    FullMatch,
    PreserveDelimiters { skip_code_expressions: bool },
}

struct BuiltinSpec {
    pattern: &'static str,
    behavior: PatternBehavior,
}

const BUILTIN_SPECS: &[BuiltinSpec] = &[
    BuiltinSpec {
        pattern: r"-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----[\s\S]*?-----END (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r#"(?i)(authorization\s*[:=]\s*\\?["']?bearer\s+)[A-Za-z0-9._~+/=-]{12,}(\\?["']?\s*)"#,
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: true,
        },
    },
    // Quoted secret assignments (supports regular and JSON/string-escaped quotes like \"...\").
    BuiltinSpec {
        pattern: r#"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|aws_secret_access_key|password|passwd|secret)\s*[:=]\s*\\?["'])([^"'\r\n\\]{8,})(\\?["'])"#,
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: true,
        },
    },
    // Unquoted secret assignments (e.g. .env, INI, YAML). Skips obvious code expressions/types.
    BuiltinSpec {
        pattern: r#"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|aws_secret_access_key|password|passwd|secret)\s*[:=]\s*)([^\s"'`,;)}\]]{8,})()"#,
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: true,
        },
    },
    BuiltinSpec {
        pattern: r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bglpat-[A-Za-z0-9_-]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bxoxe(?:\.\d+)?-[A-Za-z0-9-]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bnpm_[A-Za-z0-9]{30,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bpypi-[A-Za-z0-9_-]{40,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bhf_[A-Za-z0-9]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bgsk_[A-Za-z0-9]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bsk-[A-Za-z0-9_-]{20,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\bAIza[0-9A-Za-z_-]{30,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        behavior: PatternBehavior::FullMatch,
    },
    BuiltinSpec {
        pattern: r"(?i)(postgres(?:ql)?://[^:/\s]+:)[^@\s]+(@)",
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: false,
        },
    },
    BuiltinSpec {
        pattern: r"(?i)(mongodb(?:\+srv)?://[^:/\s]+:)[^@\s]+(@)",
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: false,
        },
    },
    BuiltinSpec {
        pattern: r"(?i)((?:mysql|mariadb|rediss?|amqps?)://[^:/\s]+:)[^@\s]+(@)",
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: false,
        },
    },
    BuiltinSpec {
        pattern: r#"(?i)(https?://[^:/\s"']+:)[^@\s"']+(@)"#,
        behavior: PatternBehavior::PreserveDelimiters {
            skip_code_expressions: false,
        },
    },
];

struct BuiltinPatterns {
    regexes: Vec<(Regex, PatternBehavior)>,
    set: RegexSet,
}

static DEFAULT_SECRET_REGEXES: OnceLock<BuiltinPatterns> = OnceLock::new();

fn builtin_patterns() -> &'static BuiltinPatterns {
    DEFAULT_SECRET_REGEXES.get_or_init(|| {
        let regexes = BUILTIN_SPECS
            .iter()
            .map(|spec| {
                (
                    Regex::new(spec.pattern).expect("built-in secret pattern must compile"),
                    spec.behavior,
                )
            })
            .collect();
        let set = RegexSet::new(BUILTIN_SPECS.iter().map(|spec| spec.pattern))
            .expect("built-in secret regex set must compile");
        BuiltinPatterns { regexes, set }
    })
}

pub(crate) struct SecretScanner {
    // When no custom patterns exist, we borrow the process-wide RegexSet directly
    // and avoid re-compiling any expressions per repository scan.
    custom_set: Option<RegexSet>,
    patterns: Vec<(Regex, PatternBehavior)>,
}

impl SecretScanner {
    pub(crate) fn new(custom_patterns: &[String]) -> Result<Self> {
        let builtins = builtin_patterns();
        let mut patterns = builtins.regexes.clone();

        if custom_patterns.is_empty() {
            return Ok(Self {
                custom_set: None,
                patterns,
            });
        }

        for pattern in custom_patterns {
            let regex = Regex::new(pattern).map_err(|error| {
                Error::Config(format!("expresión de secreto inválida: {error}"))
            })?;
            if regex
                .find("")
                .is_some_and(|matched| matched.start() == matched.end())
            {
                return Err(Error::Config(
                    "las expresiones personalizadas de secretos no pueden coincidir con texto vacío"
                        .into(),
                ));
            }
            // Custom expressions redact the complete match. Never infer that capture
            // groups are safe: a user pattern may capture part of the secret itself.
            patterns.push((regex, PatternBehavior::FullMatch));
        }

        let all_sources = BUILTIN_SPECS
            .iter()
            .map(|spec| spec.pattern)
            .chain(custom_patterns.iter().map(String::as_str));
        let custom_set = RegexSet::new(all_sources)
            .map_err(|error| Error::Config(format!("expresión de secreto inválida: {error}")))?;

        Ok(Self {
            custom_set: Some(custom_set),
            patterns,
        })
    }

    pub(crate) fn redact<'a>(&self, content: &'a str) -> (Cow<'a, str>, bool) {
        const PLACEHOLDER: &str = "[REDACTED:SECRET_DENSITY_LIMIT]";

        // Single linear-time multi-pattern prefilter: skip allocation and per-pattern
        // capture scans completely for clean files (the common case).
        let prefilter = self
            .custom_set
            .as_ref()
            .unwrap_or_else(|| &builtin_patterns().set);
        let initial_matches = prefilter.matches(content);
        if !initial_matches.matched_any() {
            return (Cow::Borrowed(content), false);
        }

        // Custom expressions are repository-controlled. Bound expansion so patterns such
        // as `.` cannot multiply a large source file into an unbounded MCP response.
        let max_output = content.len().saturating_mul(2).saturating_add(1024);
        let mut output = content.to_owned();
        let mut changed = false;

        for idx in initial_matches.iter() {
            let (regex, behavior) = &self.patterns[idx];
            let mut next = String::with_capacity(output.len().min(max_output));
            let mut last_end = 0usize;
            let mut matched_any = false;
            for captures in regex.captures_iter(&output) {
                let Some(matched) = captures.get(0) else {
                    continue;
                };
                // Zero-width matches are ignored defensively; configuration validation also
                // rejects expressions that can match the empty string.
                if matched.start() == matched.end() || matched.start() < last_end {
                    continue;
                }
                if matched.as_str().contains("[REDACTED:SECRET") {
                    continue;
                }
                if let PatternBehavior::PreserveDelimiters {
                    skip_code_expressions: true,
                } = behavior
                {
                    let candidate = extract_secret_candidate(&captures, matched.as_str());
                    if is_non_secret_code_expression(candidate) {
                        continue;
                    }
                }
                next.push_str(&output[last_end..matched.start()]);
                match behavior {
                    PatternBehavior::PreserveDelimiters { .. } => {
                        if let Some(prefix) = captures.get(1) {
                            next.push_str(prefix.as_str());
                        }
                        next.push_str("[REDACTED:SECRET]");
                        // Preserve trailing quote/delimiter whether placed in group 2 (when 3
                        // capture groups are absent) or group 3 (quoted assignment pattern).
                        let suffix = captures.get(3).or_else(|| {
                            if captures.len() == 3 {
                                captures.get(2)
                            } else {
                                None
                            }
                        });
                        if let Some(suffix) = suffix {
                            next.push_str(suffix.as_str());
                        }
                    }
                    PatternBehavior::FullMatch => {
                        next.push_str("[REDACTED:SECRET]");
                    }
                }
                if next.len() > max_output {
                    return (Cow::Owned(PLACEHOLDER.to_owned()), true);
                }
                last_end = matched.end();
                matched_any = true;
            }
            if matched_any {
                next.push_str(&output[last_end..]);
                if next.len() > max_output {
                    return (Cow::Owned(PLACEHOLDER.to_owned()), true);
                }
                output = next;
                changed = true;
            }
        }

        if changed {
            (Cow::Owned(output), true)
        } else {
            (Cow::Borrowed(content), false)
        }
    }
}

fn extract_secret_candidate<'a>(captures: &regex::Captures<'a>, full_match: &'a str) -> &'a str {
    if captures.len() >= 4
        && let Some(secret) = captures.get(2)
    {
        return secret.as_str();
    }
    if let Some(prefix) = captures.get(1) {
        let rest = &full_match[prefix.as_str().len()..];
        let suffix_len = captures.get(2).map_or(0, |m| m.as_str().len());
        if rest.len() >= suffix_len {
            return &rest[..rest.len() - suffix_len];
        }
    }
    full_match
}

fn is_non_secret_code_expression(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.starts_with("[REDACTED:") {
        return true;
    }
    // Template placeholders such as `${API_KEY}`, `$ENV_VAR`, `<YOUR_TOKEN>`, or `{{secret}}`.
    if trimmed.starts_with("${")
        || trimmed.starts_with('$')
        || trimmed.starts_with("{{")
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
    {
        return true;
    }
    // Common typed signatures or runtime lookups (`Option<String>`, `env::var(...)`, `os.getenv(...)`).
    if trimmed.contains("::")
        || trimmed.contains('(')
        || trimmed.contains(')')
        || trimmed.contains('<')
        || trimmed.contains('>')
        || trimmed.contains("${")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("env.")
        || lower.starts_with("process.env")
        || lower.starts_with("os.environ")
        || lower.starts_with("os.getenv")
        || lower.starts_with("config.")
        || lower.starts_with("settings.")
        || lower.starts_with("self.")
        || lower.starts_with("this.")
        || lower.starts_with("props.")
        || lower.starts_with("args.")
}

pub(crate) fn is_sensitive_path(path: &Path) -> bool {
    if path.components().any(|component| {
        let value = component.as_os_str().to_string_lossy().to_ascii_lowercase();
        SENSITIVE_DIRECTORIES
            .iter()
            .any(|directory| value == *directory)
    }) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    if DEFAULT_SENSITIVE_NAMES.iter().any(|n| lower == *n) {
        return true;
    }
    // `.env` files usually hold live secrets, but committed templates such as
    // `.env.example` / `.env.sample` / `.env.template` / `.env.dist` are safe and
    // useful context, so they are intentionally allowed.
    if let Some(suffix) = lower.strip_prefix(".env.") {
        let is_template = ["example", "sample", "template", "dist"]
            .iter()
            .any(|kind| suffix == *kind || suffix.starts_with(&format!("{kind}.")));
        if !is_template {
            return true;
        }
    }
    [
        ".pem",
        ".key",
        ".p8",
        ".p12",
        ".pfx",
        ".keystore",
        ".jks",
        ".kdbx",
        ".tfstate",
        ".tfstate.backup",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
        || lower.ends_with("_rsa")
        || lower.ends_with("_ed25519")
        || lower.ends_with("_ecdsa")
}

pub(crate) fn ensure_within_root(root: &Path, requested: &Path) -> Result<PathBuf> {
    let canonical_root = root
        .canonicalize()
        .map_err(|e| crate::error::io_error(root, e))?;
    let relative: PathBuf = if requested.is_absolute() {
        strip_root_prefix(&canonical_root, root, requested)
            .ok_or_else(|| Error::PathOutsideRoot(requested.to_path_buf()))?
    } else {
        requested.to_path_buf()
    };
    if relative.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err(Error::PathOutsideRoot(requested.to_path_buf()));
    }
    let mut current = canonical_root.clone();
    for component in relative.components() {
        current.push(component);
        let metadata =
            std::fs::symlink_metadata(&current).map_err(|e| crate::error::io_error(&current, e))?;
        if metadata.file_type().is_symlink() {
            return Err(Error::SymlinkNotAllowed(current));
        }
    }
    let canonical = current
        .canonicalize()
        .map_err(|e| crate::error::io_error(&current, e))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(Error::PathOutsideRoot(canonical));
    }
    Ok(canonical)
}

/// Computes the relative path from `root` to an absolute `requested` path without
/// following symlinks, handling Windows `\\?\` verbatim prefixes and un-canonicalized
/// root aliases (such as macOS `/var` -> `/private/var`).
fn strip_root_prefix(
    canonical_root: &Path,
    original_root: &Path,
    requested: &Path,
) -> Option<PathBuf> {
    if let Ok(rel) = requested.strip_prefix(canonical_root) {
        return Some(rel.to_path_buf());
    }
    if original_root.is_absolute()
        && let Ok(rel) = requested.strip_prefix(original_root)
    {
        return Some(rel.to_path_buf());
    }
    // On Windows, `canonicalize()` returns `\\?\C:\...` while callers usually pass `C:\...`.
    let canonical_str = canonical_root.to_string_lossy();
    if let Some(stripped) = canonical_str.strip_prefix(r"\\?\")
        && let Ok(rel) = requested.strip_prefix(Path::new(stripped))
    {
        return Some(rel.to_path_buf());
    }

    // Windows paths are case-insensitive: callers may pass the same absolute path with
    // different casing (e.g. a lower-cased drive letter), which `strip_prefix` rejects.
    #[cfg(windows)]
    {
        if let Some(rel) = strip_prefix_ignore_ascii_case(canonical_root, requested) {
            return Some(rel);
        }
        if original_root.is_absolute()
            && let Some(rel) = strip_prefix_ignore_ascii_case(original_root, requested)
        {
            return Some(rel);
        }
        if let Some(stripped) = canonical_str.strip_prefix(r"\\?\")
            && let Some(rel) = strip_prefix_ignore_ascii_case(Path::new(stripped), requested)
        {
            return Some(rel);
        }
    }
    None
}

#[cfg(windows)]
fn strip_prefix_ignore_ascii_case(root: &Path, requested: &Path) -> Option<PathBuf> {
    let root_components: Vec<_> = root.components().collect();
    let requested_components: Vec<_> = requested.components().collect();
    if requested_components.len() < root_components.len() {
        return None;
    }
    for (root_part, requested_part) in root_components.iter().zip(requested_components.iter()) {
        if !root_part
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&requested_part.as_os_str().to_string_lossy())
        {
            return None;
        }
    }
    let mut relative = PathBuf::new();
    for component in &requested_components[root_components.len()..] {
        relative.push(component);
    }
    Some(relative)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secrets() {
        let scanner = SecretScanner::new(&[]).unwrap();
        let synthetic_gh = ["ghp_", "0123456789abcdef", "ghijklmnop"].concat();
        let input = format!("api_key=super-secret-value {synthetic_gh}");
        let (value, changed) = scanner.redact(&input);
        assert!(changed);
        assert!(!value.contains("super-secret-value"));
        assert!(!value.contains(&synthetic_gh));
    }

    #[test]
    fn redacts_40_char_aws_secret_and_temp_key() {
        let scanner = SecretScanner::new(&[]).unwrap();
        let synthetic_id = ["ASIA", "0000TEST", "DUMMY001"].concat();
        let synthetic_secret = ["0000111122223333", "4444555566667777", "88889999"].concat();
        let input = format!(
            "AWS_ACCESS_KEY_ID={synthetic_id}\naws_secret_access_key = \"{synthetic_secret}\""
        );
        let (value, changed) = scanner.redact(&input);
        assert!(changed);
        assert!(!value.contains(&synthetic_id));
        assert!(!value.contains(&synthetic_secret));
        assert!(value.contains("aws_secret_access_key = \"[REDACTED:SECRET]\""));
    }

    #[test]
    fn redacts_escaped_quoted_secrets_and_does_not_corrupt_code_types() {
        let scanner = SecretScanner::new(&[]).unwrap();
        let synthetic_secret = ["0000111122223333", "4444555566667777", "88889999"].concat();
        let escaped = format!(r#"aws_secret_access_key = \"{synthetic_secret}\""#);
        let (redacted, changed) = scanner.redact(&escaped);
        assert!(changed);
        assert!(!redacted.contains(&synthetic_secret));

        let safe_code = "pub struct Config {\n    pub password: Option<String>,\n    pub api_key: String,\n}\nlet key = env::var(\"MY_API_KEY\")?;\nlet secret = config.get_secret();\n";
        let (code_out, code_changed) = scanner.redact(safe_code);
        assert!(!code_changed, "unexpected redaction in: {code_out}");
        assert_eq!(code_out, safe_code);
    }

    #[test]
    fn clean_text_takes_zero_copy_fast_path() {
        let scanner = SecretScanner::new(&[]).unwrap();
        let input = "pub fn add(a: i32, b: i32) -> i32 { a + b }";
        let (value, changed) = scanner.redact(input);
        assert!(!changed);
        assert!(matches!(value, Cow::Borrowed(_)));
    }

    #[test]
    fn custom_patterns_redact_full_match_including_capture_groups() {
        let scanner = SecretScanner::new(&[r"(TOKEN=)([A-Za-z0-9_-]{12,})".to_owned()]).unwrap();
        let (value, changed) = scanner.redact("TOKEN=abcdefghijklmnop");
        assert!(changed);
        assert!(!value.contains("abcdefghijklmnop"));
        assert!(!value.contains("TOKEN="));
    }

    #[test]
    fn custom_empty_match_patterns_are_rejected() {
        assert!(SecretScanner::new(&[".*".to_owned()]).is_err());
    }

    #[test]
    fn redaction_expansion_is_bounded_for_hostile_patterns() {
        let scanner = SecretScanner::new(&[".".to_owned()]).unwrap();
        let payload = "x".repeat(20_000);
        let (value, changed) = scanner.redact(&payload);
        assert!(changed);
        assert!(value.contains("SECRET_DENSITY_LIMIT"));
        assert!(value.len() < 128);
    }

    #[test]
    fn excludes_sensitive_files_and_directories() {
        assert!(is_sensitive_path(Path::new("/repo/.env.production")));
        assert!(is_sensitive_path(Path::new("/repo/server.pem")));
        assert!(is_sensitive_path(Path::new("/repo/terraform.tfstate")));
        assert!(is_sensitive_path(Path::new("/repo/.aws/config")));
        assert!(is_sensitive_path(Path::new("/repo/secrets.yaml")));
        assert!(!is_sensitive_path(Path::new("/repo/src/main.rs")));
    }

    #[test]
    fn allows_committed_env_templates_but_blocks_live_env_files() {
        assert!(!is_sensitive_path(Path::new("/repo/.env.example")));
        assert!(!is_sensitive_path(Path::new("/repo/.env.sample")));
        assert!(!is_sensitive_path(Path::new("/repo/.env.template")));
        assert!(!is_sensitive_path(Path::new("/repo/.env.dist")));
        assert!(is_sensitive_path(Path::new("/repo/.env")));
        assert!(is_sensitive_path(Path::new("/repo/.env.local")));
        assert!(is_sensitive_path(Path::new("/repo/.env.production")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_absolute_paths_allow_different_ascii_case() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        let file = temp.path().join("src/lib.rs");
        std::fs::write(&file, "pub fn ok() {}").unwrap();

        let upper = PathBuf::from(file.to_string_lossy().to_uppercase());
        let resolved = ensure_within_root(temp.path(), &upper).unwrap();
        assert!(
            resolved
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("src\\lib.rs")
                || resolved
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with("src/lib.rs")
        );
    }

    #[test]
    fn blocks_traversal() {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        let result = ensure_within_root(temp.path(), outside.path());
        assert!(matches!(result, Err(Error::PathOutsideRoot(_))));
    }

    #[test]
    fn allows_absolute_and_relative_paths_within_root() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        let file = temp.path().join("src/lib.rs");
        std::fs::write(&file, "pub fn ok() {}").unwrap();

        let by_abs = ensure_within_root(temp.path(), &file).unwrap();
        let by_rel = ensure_within_root(temp.path(), Path::new("src/lib.rs")).unwrap();
        assert_eq!(by_abs, by_rel);
    }
}

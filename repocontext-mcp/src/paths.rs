//! Root discovery, source validation, and file resolution within allowed roots.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::McpServer;

#[derive(Debug, Serialize)]
pub(crate) struct RootSummary {
    pub(crate) index: usize,
    pub(crate) name: String,
    /// Opaque identifier for the root; absolute path is not exposed to callers.
    pub(crate) root_id: String,
}

impl McpServer {
    pub(crate) fn root_summaries(&self) -> Vec<RootSummary> {
        self.allowed_roots
            .iter()
            .enumerate()
            .map(|(index, root)| {
                let name = root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(".")
                    .to_owned();
                // Opaque root identifier: directory name with a short hash of the canonical path
                // so callers can distinguish roots without exposing absolute paths.
                let canonical = root.canonicalize().unwrap_or_else(|_| root.clone());
                let hash = blake3::hash(canonical.to_string_lossy().as_bytes());
                let root_id = format!("{}-{}", name, &hash.to_hex()[..8]);
                RootSummary {
                    index,
                    name,
                    root_id,
                }
            })
            .collect()
    }

    pub(crate) fn default_source(&self) -> Result<String, String> {
        self.allowed_roots
            .first()
            .map(|p| p.to_string_lossy().into_owned())
            .ok_or_else(|| "no allowed roots configured".into())
    }

    pub(crate) fn validate_source(&self, source: &str) -> Result<String, String> {
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err("empty source".into());
        }
        if trimmed.starts_with("https://")
            || trimmed.starts_with("ssh://")
            || is_scp_source(trimmed)
        {
            return Ok(trimmed.to_owned());
        }
        let requested = PathBuf::from(trimmed);
        if requested.is_absolute() {
            let canonical = requested
                .canonicalize()
                .map_err(|e| format!("local path unavailable: {e}"))?;
            if !canonical.is_dir() {
                return Err("local source must be a directory".into());
            }
            if !self
                .allowed_roots
                .iter()
                .any(|root| canonical.starts_with(root))
            {
                return Err("access denied: path is outside --allow-root".into());
            }
            return Ok(canonical.to_string_lossy().into_owned());
        }

        // Allow referring to an allowed root directly by its directory basename if unambiguous.
        if !trimmed.contains(['/', '\\']) && trimmed != "." {
            let matching_roots: Vec<&PathBuf> = self
                .allowed_roots
                .iter()
                .filter(|root| {
                    root.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| name.eq_ignore_ascii_case(trimmed))
                })
                .collect();
            if matching_roots.len() == 1 {
                return Ok(matching_roots[0].to_string_lossy().into_owned());
            }
        }

        // For relative paths, search across authorized roots.
        let mut matches = Vec::new();
        for root in self.allowed_roots.iter() {
            let candidate = root.join(&requested);
            let Ok(canonical) = candidate.canonicalize() else {
                continue;
            };
            if canonical.is_dir() && canonical.starts_with(root) {
                matches.push(canonical);
            }
        }
        if matches.len() == 1 || (trimmed == "." && !matches.is_empty()) {
            return Ok(matches[0].to_string_lossy().into_owned());
        }
        if matches.len() > 1 {
            // Do not expose absolute paths in errors; only root names.
            let options = matches
                .iter()
                .map(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("?")
                        .to_owned()
                })
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "ambiguous relative source '{trimmed}' matches multiple allowed roots ({options}); pass the explicit path or root name"
            ));
        }
        Err(format!(
            "access denied or directory not found inside --allow-root: {trimmed}"
        ))
    }

    pub(crate) fn resolve_file(&self, input: &str) -> Result<(PathBuf, PathBuf), String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("empty file path".into());
        }
        let requested = PathBuf::from(trimmed);

        if requested.is_absolute() {
            for root in self.allowed_roots.iter() {
                if path_is_lexically_under_root(&requested, root)
                    && fs::symlink_metadata(&requested).is_ok()
                {
                    return Ok((root.clone(), requested));
                }
            }
            if let Ok(meta) = fs::symlink_metadata(&requested)
                && !meta.file_type().is_symlink()
                && let Ok(canonical) = requested.canonicalize()
                && let Some(root) = self
                    .allowed_roots
                    .iter()
                    .find(|root| canonical.starts_with(root))
            {
                return Ok((root.clone(), requested));
            }
            return Err(format!(
                "file not found or outside allowed roots: {trimmed}"
            ));
        }

        let mut found = Vec::new();
        for root in self.allowed_roots.iter() {
            let candidate = root.join(&requested);
            // Use symlink_metadata so broken or valid symlinks are discovered and rejected
            // explicitly by core's `SymlinkNotAllowed` instead of silently skipped.
            if fs::symlink_metadata(&candidate).is_ok() {
                found.push((root.clone(), candidate));
            }
        }
        if found.len() == 1 {
            return Ok(found.remove(0));
        }
        if found.len() > 1 {
            let candidates = found
                .iter()
                .map(|(_, path)| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "ambiguous relative path '{trimmed}' exists in multiple allowed roots ({candidates}); specify `source` or pass an absolute path"
            ));
        }
        Err(format!("file not found inside allowed roots: {trimmed}"))
    }
}

fn is_scp_source(value: &str) -> bool {
    let Some((user, rest)) = value.split_once('@') else {
        return false;
    };
    !user.is_empty() && !rest.contains("://") && rest.contains(':') && !value.contains(' ')
}

fn path_is_lexically_under_root(candidate: &Path, canonical_root: &Path) -> bool {
    if candidate.starts_with(canonical_root) {
        return true;
    }
    let root_str = canonical_root.to_string_lossy();
    if let Some(stripped) = root_str.strip_prefix(r"\\?\")
        && candidate.starts_with(Path::new(stripped))
    {
        return true;
    }
    #[cfg(windows)]
    {
        if components_start_with_ignore_ascii_case(candidate, canonical_root) {
            return true;
        }
        if let Some(stripped) = root_str.strip_prefix(r"\\?\")
            && components_start_with_ignore_ascii_case(candidate, Path::new(stripped))
        {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn components_start_with_ignore_ascii_case(candidate: &Path, root: &Path) -> bool {
    let root_components: Vec<_> = root.components().collect();
    let candidate_components: Vec<_> = candidate.components().collect();
    if candidate_components.len() < root_components.len() {
        return false;
    }
    root_components
        .iter()
        .zip(candidate_components.iter())
        .all(|(root_part, candidate_part)| {
            root_part
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&candidate_part.as_os_str().to_string_lossy())
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::McpServer;
    use repocontext_core::read_filtered_file;

    #[cfg(windows)]
    #[test]
    fn lexical_root_check_is_case_insensitive_on_windows() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("src").join("lib.rs");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "fn main() {}").unwrap();
        let canonical_root = root.path().canonicalize().unwrap();
        let lower = PathBuf::from(file.to_string_lossy().to_lowercase());
        assert!(path_is_lexically_under_root(&lower, &canonical_root));
    }

    #[test]
    fn multi_root_resolve_file_selects_matching_root_for_absolute_paths_and_flags_ambiguity() {
        let root_a = tempfile::tempdir().unwrap();
        let root_b = tempfile::tempdir().unwrap();
        let file_a = root_a.path().join("shared.rs");
        let file_b = root_b.path().join("hello.rs");
        let file_b_shared = root_b.path().join("shared.rs");
        fs::write(&file_a, "pub fn a() {}\n").unwrap();
        fs::write(&file_b, "pub fn hi() {}\n").unwrap();
        fs::write(&file_b_shared, "pub fn b() {}\n").unwrap();

        let server = McpServer::new(vec![
            root_a.path().to_path_buf(),
            root_b.path().to_path_buf(),
        ])
        .unwrap();
        // Order preserved.
        assert_eq!(
            server.allowed_roots[0],
            root_a.path().canonicalize().unwrap()
        );
        assert_eq!(
            server.allowed_roots[1],
            root_b.path().canonicalize().unwrap()
        );

        let (matched_root, matched_path) = server.resolve_file(file_b.to_str().unwrap()).unwrap();
        assert_eq!(matched_root, root_b.path().canonicalize().unwrap());
        let content = read_filtered_file(&matched_root, &matched_path, 1024, true).unwrap();
        assert!(content.contains("pub fn hi()"));

        // Ambiguous relative path across both roots must fail explicitly rather than guessing.
        assert!(server.resolve_file("shared.rs").is_err());
    }
}

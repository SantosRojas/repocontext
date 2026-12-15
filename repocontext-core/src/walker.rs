use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use ignore::{
    WalkBuilder, WalkParallel, WalkState,
    gitignore::{Gitignore, GitignoreBuilder},
};

use crate::{
    Error, PackConfig, Result,
    security::{SENSITIVE_DIRECTORIES, is_sensitive_path},
};

const ALWAYS_SKIPPED_VCS_DIRS: &[&str] = &[".git", ".hg", ".svn"];
const DEFAULT_BUILD_AND_DEP_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".parcel-cache",
    ".turbo",
    "coverage",
];

pub(crate) fn is_lockfile_name(relative_or_name: &str) -> bool {
    let name = relative_or_name
        .rsplit('/')
        .next()
        .unwrap_or(relative_or_name);
    matches!(
        name.to_ascii_lowercase().as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "poetry.lock"
            | "composer.lock"
            | "gemfile.lock"
            | "uv.lock"
            | "bun.lock"
            | "bun.lockb"
            | "pipfile.lock"
            | "flake.lock"
    )
}

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub absolute: PathBuf,
    pub relative: String,
    pub bytes: u64,
}

/// Thread-local accumulator that flushes once into the shared collector on drop,
/// avoiding per-file mutex contention across parallel walker threads.
struct ThreadBatch {
    local_files: Vec<DiscoveredFile>,
    local_errors: Vec<String>,
    local_sensitive: Vec<String>,
    shared_files: Arc<Mutex<Vec<DiscoveredFile>>>,
    shared_errors: Arc<Mutex<Vec<String>>>,
    shared_sensitive: Arc<Mutex<Vec<String>>>,
}

impl Drop for ThreadBatch {
    fn drop(&mut self) {
        if !self.local_files.is_empty() {
            let mut guard = self.shared_files.lock().unwrap_or_else(|e| e.into_inner());
            guard.append(&mut self.local_files);
        }
        if !self.local_errors.is_empty() {
            let mut guard = self.shared_errors.lock().unwrap_or_else(|e| e.into_inner());
            for err in self.local_errors.drain(..) {
                if guard.len() >= 128 {
                    break;
                }
                guard.push(err);
            }
        }
        if !self.local_sensitive.is_empty() {
            let mut guard = self
                .shared_sensitive
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for path in self.local_sensitive.drain(..) {
                if guard.len() >= 512 {
                    break;
                }
                guard.push(path);
            }
        }
    }
}

pub(crate) fn discover_files(
    root: &Path,
    config: &PackConfig,
) -> Result<(Vec<DiscoveredFile>, Vec<String>, Vec<String>)> {
    let root = root
        .canonicalize()
        .map_err(|e| crate::error::io_error(root, e))?;
    let (custom_ignore, mut initial_warnings) = load_custom_ignore(&root);
    let custom_ignore = custom_ignore.map(Arc::new);
    let exclude_set = build_globset(&root, config.exclude_patterns.iter())?;
    let include_set = if config.include_patterns.is_empty() {
        None
    } else {
        Some(build_globset(&root, config.include_patterns.iter())?)
    };

    let files = Arc::new(Mutex::new(Vec::new()));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let sensitive = Arc::new(Mutex::new(Vec::new()));
    let seen_files = Arc::new(AtomicUsize::new(0));
    let limit_exceeded = Arc::new(AtomicBool::new(false));
    let walker: WalkParallel = WalkBuilder::new(&root)
        .hidden(false)
        .require_git(false)
        .git_ignore(!config.include_ignored)
        .git_exclude(!config.include_ignored)
        .git_global(!config.include_ignored)
        .ignore(!config.include_ignored)
        .parents(!config.include_ignored)
        .follow_links(false)
        .threads(
            std::thread::available_parallelism()
                .map_or(2, usize::from)
                .min(8),
        )
        .build_parallel();

    walker.run(|| {
        let root = root.clone();
        let custom_ignore = custom_ignore.clone();
        let exclude_set = exclude_set.clone();
        let include_set = include_set.clone();
        let seen_files = Arc::clone(&seen_files);
        let limit_exceeded = Arc::clone(&limit_exceeded);
        let max_files = config.max_files;
        let mut batch = ThreadBatch {
            local_files: Vec::with_capacity(64),
            local_errors: Vec::new(),
            local_sensitive: Vec::new(),
            shared_files: Arc::clone(&files),
            shared_errors: Arc::clone(&errors),
            shared_sensitive: Arc::clone(&sensitive),
        };
        Box::new(move |entry| match entry {
            Ok(entry) => {
                let path = entry.path();
                if path == root {
                    return WalkState::Continue;
                }
                let Some(kind) = entry.file_type() else {
                    return WalkState::Continue;
                };
                if kind.is_symlink() {
                    return WalkState::Skip;
                }
                if kind.is_dir() {
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default();
                    let lower = name.to_ascii_lowercase();
                    if ALWAYS_SKIPPED_VCS_DIRS.contains(&lower.as_str())
                        || SENSITIVE_DIRECTORIES.contains(&lower.as_str())
                    {
                        return WalkState::Skip;
                    }
                    let relative = path
                        .strip_prefix(&root)
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"));
                    if DEFAULT_BUILD_AND_DEP_DIRS.contains(&lower.as_str()) {
                        let explicitly_included = include_set.as_ref().is_some_and(|set| {
                            relative.as_deref().is_some_and(|rel| {
                                set.is_match(rel) || set.is_match(format!("{rel}/__probe"))
                            })
                        });
                        // Only skip `build`/`dist` unconditionally when at the repository root
                        // or not explicitly targeted, avoiding false skips on e.g. `src/build/`.
                        let root_level = relative.as_deref().is_none_or(|rel| !rel.contains('/'));
                        let name_needs_root_guard = matches!(lower.as_str(), "build" | "dist");
                        if !explicitly_included && (!name_needs_root_guard || root_level) {
                            return WalkState::Skip;
                        }
                    }
                    if custom_ignore
                        .as_ref()
                        .is_some_and(|gi| gi.matched(path, true).is_ignore())
                    {
                        return WalkState::Skip;
                    }
                    if let Some(relative) = relative
                        && (exclude_set.is_match(&relative)
                            || exclude_set.is_match(format!("{relative}/")))
                    {
                        return WalkState::Skip;
                    }
                    return WalkState::Continue;
                }
                if !kind.is_file() {
                    return WalkState::Continue;
                }
                if matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some(".git" | ".repocontext.index" | ".repocontext.search-index")
                ) {
                    return WalkState::Continue;
                }
                if is_sensitive_path(path) {
                    if let Ok(relative_path) = path.strip_prefix(&root) {
                        batch
                            .local_sensitive
                            .push(relative_path.to_string_lossy().replace('\\', "/"));
                    }
                    return WalkState::Continue;
                }
                if custom_ignore
                    .as_ref()
                    .is_some_and(|gi| gi.matched_path_or_any_parents(path, false).is_ignore())
                {
                    return WalkState::Continue;
                }
                let relative_path = match path.strip_prefix(&root) {
                    Ok(p) => p,
                    Err(_) => return WalkState::Continue,
                };
                let relative = relative_path.to_string_lossy().replace('\\', "/");
                if exclude_set.is_match(&relative) {
                    return WalkState::Continue;
                }
                if include_set
                    .as_ref()
                    .is_some_and(|set| !set.is_match(&relative))
                {
                    return WalkState::Continue;
                }
                // Use symlink_metadata (lstat) to avoid following a symlink swapped in after walk.
                match fs::symlink_metadata(path) {
                    Ok(meta) if meta.is_file() => {
                        let previous = seen_files.fetch_add(1, Ordering::Relaxed);
                        if previous >= max_files {
                            limit_exceeded.store(true, Ordering::Relaxed);
                            return WalkState::Quit;
                        }
                        batch.local_files.push(DiscoveredFile {
                            absolute: path.to_path_buf(),
                            relative,
                            bytes: meta.len(),
                        });
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if batch.local_errors.len() < 128 {
                            batch
                                .local_errors
                                .push(format!("{}: {err}", path.display()));
                        }
                    }
                }
                WalkState::Continue
            }
            Err(err) => {
                if batch.local_errors.len() < 128 {
                    batch.local_errors.push(err.to_string());
                }
                WalkState::Continue
            }
        })
    });

    let mut files = std::mem::take(&mut *files.lock().unwrap_or_else(|e| e.into_inner()));
    let walk_errors = std::mem::take(&mut *errors.lock().unwrap_or_else(|e| e.into_inner()));
    let mut sensitive_files =
        std::mem::take(&mut *sensitive.lock().unwrap_or_else(|e| e.into_inner()));
    initial_warnings.extend(walk_errors);
    files.sort_by(|a, b| a.relative.cmp(&b.relative));
    sensitive_files.sort();
    sensitive_files.dedup();
    if limit_exceeded.load(Ordering::Relaxed) {
        return Err(Error::LimitExceeded(format!(
            "el repositorio supera el límite de {} archivos; ajuste max_files",
            config.max_files
        )));
    }
    for warning in &initial_warnings {
        tracing::debug!("walker: {warning}");
    }
    Ok((files, initial_warnings, sensitive_files))
}

fn load_custom_ignore(root: &Path) -> (Option<Gitignore>, Vec<String>) {
    const MAX_IGNORE_BYTES: u64 = 64 * 1024;
    let path = root.join(".repocontextignore");
    let Ok(metadata) = fs::symlink_metadata(&path) else {
        return (None, Vec::new());
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > MAX_IGNORE_BYTES
    {
        let msg = "se omitió .repocontextignore: debe ser un archivo regular de hasta 64 KiB";
        tracing::warn!("{msg}");
        return (None, vec![msg.to_owned()]);
    }
    let Ok(file) = fs::File::open(&path) else {
        return (None, Vec::new());
    };
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    if file
        .take(MAX_IGNORE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_IGNORE_BYTES
    {
        let msg = "se omitió .repocontextignore: lectura fallida o límite excedido";
        tracing::warn!("{msg}");
        return (None, vec![msg.to_owned()]);
    }
    let Ok(content) = String::from_utf8(bytes) else {
        let msg = "se omitió .repocontextignore: UTF-8 inválido";
        tracing::warn!("{msg}");
        return (None, vec![msg.to_owned()]);
    };

    let mut builder = GitignoreBuilder::new(root);
    let mut warnings = Vec::new();
    let mut rule_count = 0_usize;
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(512)
    {
        if let Err(err) = builder.add_line(None, line) {
            if warnings.len() < 16 {
                warnings.push(format!(
                    "patrón inválido en .repocontextignore omitido ({line}): {err}"
                ));
            }
        } else {
            rule_count += 1;
        }
    }
    if rule_count == 0 {
        return (None, warnings);
    }
    match builder.build() {
        Ok(gitignore) => (Some(gitignore), warnings),
        Err(err) => {
            warnings.push(format!("no se pudo compilar .repocontextignore: {err}"));
            (None, warnings)
        }
    }
}

fn build_globset<'a>(root: &Path, patterns: impl Iterator<Item = &'a String>) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let trimmed = raw.trim().replace('\\', "/");
        if trimmed.is_empty() {
            continue;
        }
        if let Some(dir_prefix) = trimmed.strip_suffix('/') {
            let expanded = format!("{dir_prefix}/**");
            let glob =
                Glob::new(&expanded).map_err(|e| Error::Config(format!("glob '{raw}': {e}")))?;
            builder.add(glob);
            continue;
        }
        let glob = Glob::new(&trimmed).map_err(|e| Error::Config(format!("glob '{raw}': {e}")))?;
        builder.add(glob);

        // If an agent passes a directory name without wildcards (e.g. `src` or `crates/core`),
        // also match everything under that directory.
        let has_glob_meta = trimmed.contains(['*', '?', '[', '{']);
        if !has_glob_meta && root.join(&trimmed).is_dir() {
            let expanded = format!("{trimmed}/**");
            if let Ok(dir_glob) = Glob::new(&expanded) {
                builder.add(dir_glob);
            }
        }
    }
    builder.build().map_err(|e| Error::Config(e.to_string()))
}

/// Returns `true` when a project-supplied include pattern could match a directory
/// that is skipped by default (`target/`, `node_modules/`, ...).
///
/// Patterns are matched case-insensitively because the default-directory guard in
/// the walker lowercases directory names. Used to drop untrusted `repocontext.toml`
/// includes so a repository cannot re-enable its own build output; operator-supplied
/// includes never pass through this filter.
#[allow(dead_code)]
pub(crate) fn project_include_targets_default_build_dirs(
    root: &Path,
    pattern: &str,
) -> Result<bool> {
    let trimmed = pattern.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Ok(false);
    }
    let mut builder = GlobSetBuilder::new();
    let mut candidates = Vec::new();
    if let Some(dir_prefix) = trimmed.strip_suffix('/') {
        candidates.push(format!("{dir_prefix}/**"));
    } else {
        candidates.push(trimmed.clone());
        // Mirror build_globset: a literal directory name also matches its contents.
        let has_glob_meta = trimmed.contains(['*', '?', '[', '{']);
        if !has_glob_meta && root.join(&trimmed).is_dir() {
            candidates.push(format!("{trimmed}/**"));
        }
    }
    for candidate in &candidates {
        let glob = GlobBuilder::new(candidate)
            .case_insensitive(true)
            .build()
            .map_err(|e| Error::Config(format!("glob '{pattern}': {e}")))?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|e| Error::Config(e.to_string()))?;
    Ok(DEFAULT_BUILD_AND_DEP_DIRS
        .iter()
        .any(|dir| set.is_match(dir) || set.is_match(format!("{dir}/__probe"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repocontextignore_handles_directory_trailing_slash() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::create_dir_all(root.path().join("vendor/pkg")).unwrap();
        fs::write(root.path().join(".repocontextignore"), "vendor/\n*.bak\n").unwrap();
        fs::write(root.path().join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.path().join("src/old.bak"), "backup\n").unwrap();
        fs::write(root.path().join("vendor/pkg/lib.rs"), "pub fn v() {}\n").unwrap();

        let (files, _warnings, _sensitive) =
            discover_files(root.path(), &PackConfig::default()).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.relative.as_str()).collect();
        assert!(rels.contains(&"src/main.rs"));
        assert!(!rels.contains(&"src/old.bak"));
        assert!(!rels.contains(&"vendor/pkg/lib.rs"));
    }

    #[test]
    fn repocontextignore_supports_negation_subdirs_and_anchoring() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("src/nested")).unwrap();
        fs::write(
            root.path().join(".repocontextignore"),
            "*.log\n!src/nested/keep.log\nnotes.tmp\n/root_only.txt\n",
        )
        .unwrap();
        fs::write(root.path().join("drop.log"), "drop").unwrap();
        fs::write(root.path().join("src/nested/drop.log"), "drop").unwrap();
        fs::write(root.path().join("src/nested/keep.log"), "keep").unwrap();
        fs::write(root.path().join("src/nested/notes.tmp"), "drop").unwrap();
        fs::write(root.path().join("root_only.txt"), "drop").unwrap();
        fs::write(root.path().join("src/root_only.txt"), "keep").unwrap();

        let (files, _warnings, _sensitive) =
            discover_files(root.path(), &PackConfig::default()).unwrap();
        let rels: Vec<&str> = files.iter().map(|f| f.relative.as_str()).collect();
        assert!(!rels.contains(&"drop.log"));
        assert!(!rels.contains(&"src/nested/drop.log"));
        assert!(rels.contains(&"src/nested/keep.log"));
        assert!(!rels.contains(&"src/nested/notes.tmp"));
        assert!(!rels.contains(&"root_only.txt"));
        assert!(rels.contains(&"src/root_only.txt"));
    }

    #[test]
    fn walker_expands_directory_patterns_and_preserves_nested_build_dirs() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("src/build")).unwrap();
        fs::create_dir_all(root.path().join("build")).unwrap();
        fs::create_dir_all(root.path().join("docs")).unwrap();
        fs::write(root.path().join("src/build/mod.rs"), "pub fn b() {}\n").unwrap();
        fs::write(root.path().join("build/artifact.js"), "x").unwrap();
        fs::write(root.path().join("docs/guide.md"), "# Guide").unwrap();

        let (all_files, _, _) = discover_files(root.path(), &PackConfig::default()).unwrap();
        let all_rels: Vec<&str> = all_files.iter().map(|f| f.relative.as_str()).collect();
        assert!(all_rels.contains(&"src/build/mod.rs"));
        assert!(!all_rels.contains(&"build/artifact.js"));

        let dir_only_config = PackConfig {
            include_patterns: vec!["src/".to_owned()],
            ..PackConfig::default()
        };
        let (dir_files, _, _) = discover_files(root.path(), &dir_only_config).unwrap();
        let dir_rels: Vec<&str> = dir_files.iter().map(|f| f.relative.as_str()).collect();
        assert_eq!(dir_rels, vec!["src/build/mod.rs"]);
    }
}

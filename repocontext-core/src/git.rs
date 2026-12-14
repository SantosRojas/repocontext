use std::{
    fs::{self, OpenOptions},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use url::{Host, Url};

use crate::{
    Error, Result,
    model::DiffFileEntry,
    security::{SecretScanner, ensure_within_root, is_sensitive_path},
};

/// Hard cap for Git path listings (`diff --name-only`, `ls-files`).
const GIT_PATH_LIST_LIMIT: usize = 8 * 1024 * 1024;
/// Extra bytes accepted beyond the rendered diff budget so filtering/redaction can
/// trim the patch without losing content that would still fit.
const GIT_DIFF_READ_MARGIN: usize = 64 * 1024;
/// Default upper bound for the bare-mirror cache (2 GiB). Overridable with
/// `REPOCONTEXT_GIT_CACHE_MAX_BYTES`; `0` disables the quota.
const DEFAULT_GIT_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum RepoSource {
    Local(PathBuf),
    Remote {
        url: String,
        revision: Option<String>,
    },
}

impl RepoSource {
    pub fn parse(value: impl AsRef<str>, revision: Option<String>) -> Result<Self> {
        let value = value.as_ref().trim();
        if value.is_empty() {
            return Err(Error::InvalidRemote("origen vacío".into()));
        }
        if value.starts_with("https://") || value.starts_with("ssh://") || is_scp_git_url(value) {
            validate_remote_url(value)?;
            Ok(Self::Remote {
                url: value.to_owned(),
                revision,
            })
        } else if value.contains("://") || is_git_remote_helper_url(value) {
            Err(Error::InvalidRemote(
                "solo se permiten HTTPS y SSH; file://, git://, ext:: y helpers remotos están deshabilitados"
                    .into(),
            ))
        } else {
            if revision.is_some() {
                return Err(Error::InvalidArgument(
                    "--ref solo se admite para repositorios remotos; para un checkout local use --changed-since <ref>".into(),
                ));
            }
            Ok(Self::Local(PathBuf::from(value)))
        }
    }
}

#[derive(Debug)]
pub struct ResolvedRepository {
    pub name: String,
    pub path: PathBuf,
    pub source_label: String,
    pub revision: Option<String>,
    pub commit: Option<String>,
    pub branch: Option<String>,
    _temporary: Option<TempDir>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCacheStats {
    pub directory: PathBuf,
    pub mirror_count: usize,
    pub total_bytes: u64,
    /// Effective quota in bytes (`0` means unlimited).
    pub quota_bytes: u64,
}

/// Returns the user-scoped directory where bare Git mirrors are cached.
pub fn git_cache_dir() -> PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("repocontext")
        .join("git-mirrors")
}

/// Returns the configured cache quota in bytes (`0` means unlimited).
pub fn git_cache_quota_bytes() -> u64 {
    match std::env::var("REPOCONTEXT_GIT_CACHE_MAX_BYTES") {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .unwrap_or(DEFAULT_GIT_CACHE_MAX_BYTES),
        Err(_) => DEFAULT_GIT_CACHE_MAX_BYTES,
    }
}

/// Inspects the local Git mirror cache without mutating it.
pub fn git_cache_stats() -> Result<GitCacheStats> {
    git_cache_stats_in(&git_cache_dir())
}

fn git_cache_stats_in(dir: &Path) -> Result<GitCacheStats> {
    let quota_bytes = git_cache_quota_bytes();
    if !dir.exists() {
        return Ok(GitCacheStats {
            directory: dir.to_path_buf(),
            mirror_count: 0,
            total_bytes: 0,
            quota_bytes,
        });
    }
    let mut mirror_count = 0usize;
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir).map_err(|e| crate::error::io_error(dir, e))? {
        let entry = entry.map_err(|e| crate::error::io_error(dir, e))?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            mirror_count += 1;
            total_bytes = total_bytes.saturating_add(dir_size_bytes(&path));
        } else if meta.is_file() {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }
    Ok(GitCacheStats {
        directory: dir.to_path_buf(),
        mirror_count,
        total_bytes,
        quota_bytes,
    })
}

/// Evicts least-recently-used mirrors until the cache fits its configured quota.
/// Returns the number of bytes freed (`0` when the cache is already within budget).
pub fn enforce_git_cache_quota() -> Result<u64> {
    enforce_cache_quota_in(&git_cache_dir(), git_cache_quota_bytes(), None)
}

fn enforce_cache_quota_in(root: &Path, max_bytes: u64, keep: Option<&Path>) -> Result<u64> {
    if max_bytes == 0 || !root.exists() {
        return Ok(0);
    }
    let mut entries: Vec<(SystemTime, PathBuf, u64)> = Vec::new();
    let mut total = 0u64;
    for entry in fs::read_dir(root).map_err(|e| crate::error::io_error(root, e))? {
        let entry = entry.map_err(|e| crate::error::io_error(root, e))?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let size = dir_size_bytes(&path);
        total = total.saturating_add(size);
        entries.push((mirror_last_used(&path), path, size));
    }
    if total <= max_bytes {
        return Ok(0);
    }
    entries.sort_by_key(|(last_used, _, _)| *last_used);
    let mut freed = 0u64;
    for (_, path, size) in entries {
        if total <= max_bytes {
            break;
        }
        if keep.is_some_and(|keep| keep == path.as_path()) {
            continue;
        }
        if try_evict_mirror(&path)? {
            total = total.saturating_sub(size);
            freed = freed.saturating_add(size);
        }
    }
    Ok(freed)
}

fn mirror_last_used(mirror: &Path) -> SystemTime {
    let used = mirror.with_extension("used");
    fs::metadata(&used)
        .and_then(|meta| meta.modified())
        .or_else(|_| fs::metadata(mirror).and_then(|meta| meta.modified()))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn try_evict_mirror(mirror: &Path) -> Result<bool> {
    let lock_path = mirror.with_extension("lock");
    let Ok(lock) = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return Ok(false);
    };
    if lock.try_lock_exclusive().is_err() {
        return Ok(false);
    }
    let removed = fs::remove_dir_all(mirror).is_ok();
    let _ = FileExt::unlock(&lock);
    drop(lock);
    if removed {
        let _ = fs::remove_file(mirror.with_extension("fetched"));
        let _ = fs::remove_file(mirror.with_extension("used"));
        let _ = fs::remove_file(&lock_path);
    }
    Ok(removed)
}

/// Deletes cached Git mirrors and stale lock files in a single traversal,
/// returning the previous cache stats.
pub fn clear_git_cache() -> Result<GitCacheStats> {
    let dir = git_cache_dir();
    let quota_bytes = git_cache_quota_bytes();
    let (mirror_count, total_bytes) = delete_cache_contents(&dir)?;
    Ok(GitCacheStats {
        directory: dir,
        mirror_count,
        total_bytes,
        quota_bytes,
    })
}

fn delete_cache_contents(dir: &Path) -> Result<(usize, u64)> {
    if !dir.exists() {
        return Ok((0, 0));
    }
    let mut mirror_count = 0usize;
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir).map_err(|e| crate::error::io_error(dir, e))? {
        let entry = entry.map_err(|e| crate::error::io_error(dir, e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| crate::error::io_error(&path, e))?;
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&path);
            continue;
        }
        if meta.is_dir() {
            mirror_count += 1;
        }
        remove_path_counting(&path, &mut total_bytes)
            .map_err(|e| crate::error::io_error(&path, e))?;
    }
    Ok((mirror_count, total_bytes))
}

fn remove_path_counting(path: &Path, total: &mut u64) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        *total = total.saturating_add(meta.len());
        return fs::remove_file(path);
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            remove_path_counting(&entry?.path(), total)?;
        }
        fs::remove_dir(path)
    } else {
        *total = total.saturating_add(meta.len());
        fs::remove_file(path)
    }
}

fn dir_size_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Checks that Git is available and meets the minimum version requirement.
/// Returns an error with actionable guidance if Git is not found or too old.
fn check_git_available() -> Result<()> {
    const MIN_GIT_VERSION: &str = "2.30.0"; // First version with `git diff --diff-filter` improvements
    let output = Command::new("git")
        .arg("--version")
        .output()
        .map_err(|e| Error::Git(format!(
            "no se pudo ejecutar 'git --version': {e}. Asegúrese de que Git esté instalado y en el PATH."
        )))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Git(format!(
            "'git --version' falló: {stderr}. Verifique la instalación de Git."
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Parse "git version X.Y.Z" or "git version X.Y.Z.windows.N"
    let version_str = stdout
        .trim_start_matches("git version ")
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(|c: char| c.is_alphabetic() || c == '.');
    let parts: Vec<u32> = version_str
        .split('.')
        .filter_map(|s| s.parse().ok())
        .collect();
    let min_parts: Vec<u32> = MIN_GIT_VERSION
        .split('.')
        .filter_map(|s| s.parse().ok())
        .collect();
    if parts.len() >= 2 && min_parts.len() >= 2 {
        let major_ok =
            parts[0] > min_parts[0] || (parts[0] == min_parts[0] && parts[1] >= min_parts[1]);
        if !major_ok {
            return Err(Error::Git(format!(
                "Git {version_str} detectado; se requiere >= {MIN_GIT_VERSION}. Actualice Git o use una versión compatible."
            )));
        }
    }
    Ok(())
}

pub fn resolve_source(source: RepoSource) -> Result<ResolvedRepository> {
    // Fail fast with actionable message if Git is not available.
    check_git_available()?;
    match source {
        RepoSource::Local(path) => resolve_local(&path),
        RepoSource::Remote { url, revision } => resolve_remote(&url, revision),
    }
}

fn resolve_local(path: &Path) -> Result<ResolvedRepository> {
    let canonical = path
        .canonicalize()
        .map_err(|e| crate::error::io_error(path, e))?;
    if !canonical.is_dir() {
        return Err(Error::InvalidPath(canonical));
    }
    let name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("repository")
        .to_owned();
    let source_label = display_path(&canonical);
    let (commit, branch) = git_metadata(&canonical);
    Ok(ResolvedRepository {
        name,
        path: canonical,
        source_label,
        revision: None,
        commit,
        branch,
        _temporary: None,
    })
}

fn display_path(path: &Path) -> String {
    // Never embed an absolute home directory (and thus the username) in generated
    // context that is sent to an LLM provider. Prefer a path relative to the cwd;
    // otherwise fall back to a relative-looking reference to the directory name.
    if let Ok(cwd) = std::env::current_dir() {
        let cwd = cwd.canonicalize().unwrap_or(cwd);
        if let Ok(relative) = path.strip_prefix(&cwd) {
            if relative.as_os_str().is_empty() {
                return ".".to_owned();
            }
            return format!("./{}", relative.to_string_lossy().replace('\\', "/"));
        }
    }
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(".");
    format!("./{name}")
}

fn resolve_remote(url: &str, revision: Option<String>) -> Result<ResolvedRepository> {
    validate_remote_url(url)?;
    validate_remote_destination(url)?;
    if let Some(ref rev) = revision {
        validate_revision(rev)?;
    }

    // A private template/hooks directory prevents hooks from the user's global Git
    // configuration or init template from running while processing an untrusted remote.
    let temporary = tempfile::Builder::new()
        .prefix("repocontext-")
        .tempdir()
        .map_err(|e| crate::error::io_error(std::env::temp_dir(), e))?;
    let empty_global_config = temporary.path().join("empty.gitconfig");
    fs::write(&empty_global_config, b"")
        .map_err(|e| crate::error::io_error(&empty_global_config, e))?;
    let empty_template = temporary.path().join("empty-template");
    let empty_hooks = temporary.path().join("empty-hooks");
    fs::create_dir_all(&empty_template).map_err(|e| crate::error::io_error(&empty_template, e))?;
    fs::create_dir_all(&empty_hooks).map_err(|e| crate::error::io_error(&empty_hooks, e))?;

    // Bare mirrors are cached by origin (not by user credentials or ref). A process-wide
    // file lock prevents concurrent MCP calls from racing during fetch/update/checkout.
    let cache_root = git_cache_dir();
    fs::create_dir_all(&cache_root).map_err(|e| crate::error::io_error(&cache_root, e))?;
    let cache_key = blake3::hash(url.as_bytes()).to_hex().to_string();
    let mirror = cache_root.join(cache_key);
    let lock_path = mirror.with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| crate::error::io_error(&lock_path, e))?;
    lock.lock_exclusive()
        .map_err(|e| Error::Git(format!("no se pudo bloquear la caché Git: {e}")))?;

    // Keep the mirror lock active for every operation reading or writing `mirror`,
    // and ensure unlock always runs via RAII even on early error returns.
    let result = (|| -> Result<PathBuf> {
        if !mirror.join("HEAD").exists() {
            // Remove any stale/partial mirror left by a previously interrupted clone.
            if mirror.exists() {
                let _ = fs::remove_dir_all(&mirror);
            }
            let mut clone = Command::new("git");
            clone
                .arg("-c")
                .arg(format!("core.hooksPath={}", git_config_path(&empty_hooks)))
                .arg("-c")
                .arg("core.fsmonitor=false")
                .arg("clone")
                .arg("--template")
                .arg(&empty_template)
                .arg("--mirror")
                .arg("--no-recurse-submodules")
                .arg("--")
                .arg(url)
                .arg(&mirror)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GCM_INTERACTIVE", "Never")
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            apply_remote_git_config_policy(&mut clone, &empty_global_config);
            if let Err(error) = run_git(clone, Duration::from_secs(180), "git clone --mirror") {
                let _ = fs::remove_dir_all(&mirror);
                return Err(error);
            }
            touch_mirror_fetch_stamp(&mirror);
        } else if mirror_needs_refresh(&mirror) {
            let mut update = Command::new("git");
            update
                .current_dir(&mirror)
                .arg("-c")
                .arg(format!("core.hooksPath={}", git_config_path(&empty_hooks)))
                .arg("-c")
                .arg("core.fsmonitor=false")
                .args(["remote", "update", "--prune"])
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GCM_INTERACTIVE", "Never")
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            apply_remote_git_config_policy(&mut update, &empty_global_config);
            if let Err(error) = run_git(update, Duration::from_secs(180), "git remote update") {
                // Offline use remains possible when a prior successful mirror exists.
                tracing::warn!(
                    "no se pudo actualizar la caché Git; se utilizará la última copia: {error}"
                );
            } else {
                touch_mirror_fetch_stamp(&mirror);
            }
        }

        let target = temporary.path().join("checkout");
        let mut checkout_clone = isolated_git_command(&empty_hooks, &empty_global_config);
        checkout_clone
            .args([
                "clone",
                "--shared",
                "--dissociate",
                "--no-checkout",
                "--no-tags",
                "--no-recurse-submodules",
            ])
            .arg("--template")
            .arg(&empty_template)
            .arg("--")
            .arg(&mirror)
            .arg(&target);
        run_git(
            checkout_clone,
            Duration::from_secs(60),
            "git clone desde caché",
        )?;

        // If a specific revision was requested, fetch it from the local mirror while
        // still holding the mirror lock so a concurrent `remote update --prune` cannot race.
        if let Some(rev) = revision.as_deref() {
            let mut fetch = isolated_git_command(&empty_hooks, &empty_global_config);
            fetch
                .current_dir(&target)
                .args(["fetch", "--no-tags", "origin", "--", rev]);
            run_git(fetch, Duration::from_secs(90), "git fetch de la referencia")?;
        }
        Ok(target)
    })();

    let _ = FileExt::unlock(&lock);
    let target = result?;

    // Record access for LRU eviction and keep the just-used mirror while trimming.
    touch_mirror_use_stamp(&mirror);
    let _ = enforce_cache_quota_in(&cache_root, git_cache_quota_bytes(), Some(&mirror));

    let checkout_ref = if revision.is_some() {
        "FETCH_HEAD"
    } else {
        "HEAD"
    };
    let mut checkout = isolated_git_command(&empty_hooks, &empty_global_config);
    checkout
        .current_dir(&target)
        .args(["checkout", "--detach", checkout_ref]);
    run_git(checkout, Duration::from_secs(60), "git checkout")?;

    let (commit, branch) = git_metadata(&target);
    Ok(ResolvedRepository {
        name: extract_repo_name_from_url(url),
        path: target,
        source_label: url.to_owned(),
        revision,
        commit,
        branch,
        _temporary: Some(temporary),
    })
}

fn extract_repo_name_from_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let candidate = without_git
        .rsplit(['/', ':'])
        .next()
        .filter(|segment| !segment.is_empty())
        .unwrap_or("repository");
    candidate.to_owned()
}

fn isolated_git_command(empty_hooks: &Path, empty_global_config: &Path) -> Command {
    let mut cmd = Command::new("git");
    // A remote .gitattributes must not activate user/system clean/smudge filters, hooks, or fsmonitor.
    cmd.arg("-c")
        .arg(format!("core.hooksPath={}", git_config_path(empty_hooks)))
        .arg("-c")
        .arg("core.fsmonitor=false")
        .env("GIT_CONFIG_GLOBAL", empty_global_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "Never")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

fn git_config_path(path: &Path) -> String {
    // Git config paths use forward slashes reliably on Windows as well as Unix.
    path.to_string_lossy().replace('\\', "/")
}

fn apply_remote_git_config_policy(command: &mut Command, empty_global_config: &Path) {
    // Global/system Git config can rewrite a checked public URL to file:// or a private
    // endpoint via url.*.insteadOf. Disable it for network operations by default. Operators
    // who explicitly trust their Git config (for example, to use Git Credential Manager)
    // can opt in with REPOCONTEXT_TRUST_GIT_CONFIG=1.
    if std::env::var("REPOCONTEXT_TRUST_GIT_CONFIG").as_deref() == Ok("1") {
        return;
    }
    command
        .env("GIT_CONFIG_GLOBAL", empty_global_config)
        .env("GIT_CONFIG_NOSYSTEM", "1");
}

/// Drain `stderr` completely while retaining only the first `limit` bytes.
///
/// Reading to EOF is required: closing the pipe early makes a verbose Git process fail
/// with `EPIPE` even when the command itself would have succeeded.
fn drain_stderr<R: Read>(mut stream: Option<R>, limit: usize) -> Vec<u8> {
    let mut retained = Vec::new();
    if let Some(stream) = stream.as_mut() {
        let mut chunk = [0_u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    let remaining = limit.saturating_sub(retained.len());
                    retained.extend_from_slice(&chunk[..count.min(remaining)]);
                }
            }
        }
    }
    retained
}

fn run_git(mut command: Command, timeout: Duration, action: &str) -> Result<()> {
    let mut child = command
        .spawn()
        .map_err(|e| Error::Git(format!("no se pudo iniciar Git ({action}): {e}")))?;
    // Drain stderr concurrently and cap only what we retain, not what we read. Without
    // draining, verbose clones can fill the OS pipe and deadlock before the timeout.
    let stderr = child.stderr.take();
    let stderr_reader = thread::spawn(move || drain_stderr(stderr, 64 * 1024));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_reader.join();
                return Err(Error::Git(format!(
                    "{action} excedió el timeout de {} segundos",
                    timeout.as_secs()
                )));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stderr_reader.join();
                return Err(Error::Git(format!("{action}: {error}")));
            }
        }
    };
    let stderr = stderr_reader.join().unwrap_or_default();
    if !status.success() {
        let detail = String::from_utf8_lossy(&stderr);
        let sanitized = detail.lines().take(8).collect::<Vec<_>>().join(" ");
        return Err(Error::Git(format!(
            "{action} terminó con {status}: {sanitized}"
        )));
    }
    Ok(())
}

fn run_git_stdout(path: &Path, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = Command::new("git")
        .current_dir(path)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "Never")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(stream) = stdout {
            let _ = stream.take(4096).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };
    let buf = reader.join().ok()?;
    if !status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&buf).trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

fn git_metadata(path: &Path) -> (Option<String>, Option<String>) {
    let timeout = Duration::from_secs(5);
    let commit = run_git_stdout(path, &["rev-parse", "HEAD"], timeout);
    let branch = run_git_stdout(path, &["branch", "--show-current"], timeout);
    (commit, branch)
}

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

fn remote_cache_ttl() -> Duration {
    match std::env::var("REPOCONTEXT_REMOTE_CACHE_TTL_SECS") {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map(Duration::from_secs)
            .unwrap_or_else(|_| Duration::from_secs(60)),
        Err(_) => Duration::from_secs(60),
    }
}

fn mirror_needs_refresh(mirror: &Path) -> bool {
    let ttl = remote_cache_ttl();
    if ttl.is_zero() {
        return true;
    }
    let stamp = mirror.with_extension("fetched");
    let Ok(meta) = fs::metadata(&stamp) else {
        return true;
    };
    let Ok(modified) = meta.modified() else {
        return true;
    };
    modified.elapsed().unwrap_or(ttl) >= ttl
}

fn touch_mirror_fetch_stamp(mirror: &Path) {
    let stamp = mirror.with_extension("fetched");
    let _ = fs::write(stamp, b"1");
}

fn touch_mirror_use_stamp(mirror: &Path) {
    let stamp = mirror.with_extension("used");
    let _ = fs::write(stamp, b"1");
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

/// Retain at most `limit` bytes from `stream`, flagging `exceeded` as soon as the
/// source produces more. The stream is still drained to EOF so the child process
/// never blocks on a full pipe (or dies with `EPIPE`) before it is terminated.
fn read_stdout_capped<R: Read>(mut stream: R, limit: usize, exceeded: &AtomicBool) -> Vec<u8> {
    let mut retained = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let remaining = limit.saturating_sub(retained.len());
                if count > remaining {
                    exceeded.store(true, Ordering::Relaxed);
                    retained.extend_from_slice(&chunk[..remaining]);
                } else {
                    retained.extend_from_slice(&chunk[..count]);
                }
            }
        }
    }
    retained
}

struct BoundedGitOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

/// Run Git and retain at most `limit` bytes of `stdout`.
///
/// If the command produces more than `limit`, the child is killed and the result is
/// reported as truncated instead of growing memory with the whole output. Commands
/// that fail before exceeding the limit still return an error, as before.
fn run_git_stdout_bounded(
    path: &Path,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Result<BoundedGitOutput> {
    let mut child = Command::new("git")
        .current_dir(path)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "Never")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Git(format!("no se pudo iniciar Git: {e}")))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let exceeded = Arc::new(AtomicBool::new(false));
    let exceeded_reader = Arc::clone(&exceeded);
    let stdout_reader = thread::spawn(move || match stdout {
        Some(stream) => read_stdout_capped(stream, limit, &exceeded_reader),
        None => Vec::new(),
    });
    let stderr_reader = thread::spawn(move || drain_stderr(stderr, 64 * 1024));
    let deadline = Instant::now() + timeout;
    let status = loop {
        if exceeded.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            let bytes = stdout_reader.join().unwrap_or_default();
            let _ = stderr_reader.join();
            return Ok(BoundedGitOutput {
                bytes,
                truncated: true,
            });
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(Error::Git(format!(
                    "Git excedió el timeout de {} segundos",
                    timeout.as_secs()
                )));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(Error::Git(format!("{error}")));
            }
        }
    };
    let bytes = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let truncated = exceeded.load(Ordering::Relaxed);
    if !status.success() && !truncated {
        let detail = String::from_utf8_lossy(&stderr);
        let sanitized = detail.lines().take(4).collect::<Vec<_>>().join(" ");
        return Err(Error::Git(format!(
            "Git terminó con {status}: {sanitized} (comando: git {})",
            args.join(" ")
        )));
    }
    Ok(BoundedGitOutput { bytes, truncated })
}

/// Defense in depth for MCP/CLI remote fetches: block obvious SSRF targets by default.
/// Private/self-hosted Git servers can be explicitly allow-listed with
/// REPOCONTEXT_ALLOWED_REMOTE_HOSTS=git.internal.example,10.0.0.12.
fn validate_remote_destination(value: &str) -> Result<()> {
    let (host_label, parsed_ip, port) = if is_scp_git_url(value) {
        let (_, rest) = value
            .split_once('@')
            .ok_or_else(|| Error::InvalidRemote("SCP URL inválida".into()))?;
        let (host, _) = rest
            .split_once(':')
            .ok_or_else(|| Error::InvalidRemote("SCP URL inválida".into()))?;
        let lower = host.to_ascii_lowercase();
        let ip = lower
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok();
        (lower, ip, 22)
    } else {
        let parsed = Url::parse(value).map_err(|e| Error::InvalidRemote(e.to_string()))?;
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "ssh" { 22 } else { 443 });
        match parsed.host() {
            Some(Host::Ipv4(ip)) => (ip.to_string(), Some(IpAddr::V4(ip)), port),
            Some(Host::Ipv6(ip)) => (ip.to_string(), Some(IpAddr::V6(ip)), port),
            Some(Host::Domain(domain)) => (domain.to_ascii_lowercase(), None, port),
            None => return Err(Error::InvalidRemote("host remoto ausente".into())),
        }
    };

    let allowlist = std::env::var("REPOCONTEXT_ALLOWED_REMOTE_HOSTS").unwrap_or_default();
    if allowlist.split(',').map(str::trim).any(|allowed| {
        if allowed.is_empty() {
            return false;
        }
        let normalized = allowed.trim_start_matches('[').trim_end_matches(']');
        normalized.eq_ignore_ascii_case(&host_label)
    }) {
        return Ok(());
    }

    if let Some(ip) = parsed_ip {
        if !is_public_ip(ip) {
            return Err(Error::InvalidRemote(format!(
                "dirección IP privada o reservada bloqueada: {ip}; autorícela explícitamente con REPOCONTEXT_ALLOWED_REMOTE_HOSTS si es un Git privado legítimo"
            )));
        }
        return Ok(());
    }

    if host_label == "localhost"
        || host_label.ends_with(".localhost")
        || host_label.ends_with(".local")
        || host_label.ends_with(".internal")
        || host_label.ends_with(".test")
        || host_label.ends_with(".invalid")
    {
        return Err(Error::InvalidRemote(format!(
            "host local/interno bloqueado por defecto: {host_label}; autorícelo con REPOCONTEXT_ALLOWED_REMOTE_HOSTS"
        )));
    }

    let addresses = (host_label.as_str(), port).to_socket_addrs().map_err(|e| {
        Error::InvalidRemote(format!(
            "no se pudo resolver el host remoto {host_label}: {e}"
        ))
    })?;
    let mut found = false;
    for address in addresses {
        found = true;
        if !is_public_ip(address.ip()) {
            return Err(Error::InvalidRemote(format!(
                "el host {host_label} resuelve a una dirección privada o reservada ({}); autorícelo explícitamente si corresponde",
                address.ip()
            )));
        }
    }
    if !found {
        return Err(Error::InvalidRemote(format!(
            "el host remoto {host_label} no resolvió direcciones"
        )));
    }
    Ok(())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let s = ip.segments();
    // IPv4-compatible deprecated range (::/96)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return false;
    }
    // Only allow global unicast (2000::/3) excluding special/reserved sub-ranges:
    // - 2001:0000::/32 (Teredo)
    // - 2001:0002::/48 (Benchmarking)
    // - 2001:0db8::/32 (Documentation)
    // - 2002::/16 (6to4 — can embed private IPv4)
    let is_global_unicast = (s[0] & 0xe000) == 0x2000;
    if !is_global_unicast {
        return false;
    }
    if (s[0] == 0x2001 && (s[1] == 0x0000 || s[1] == 0x0db8))
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
        || s[0] == 0x2002
    {
        return false;
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local())
}

fn validate_revision(revision: &str) -> Result<()> {
    if revision.is_empty()
        || revision.len() > 256
        || revision.starts_with('-')
        || revision.ends_with('/')
        || revision.starts_with('/')
        || revision.contains("//")
        || revision.split('/').any(|part| part == "." || part == "..")
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte))
    {
        return Err(Error::InvalidRemote("referencia Git inválida".into()));
    }
    Ok(())
}

fn is_scp_git_url(value: &str) -> bool {
    let Some((user, rest)) = value.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !rest.contains("://")
        && rest.contains(':')
        && !value.contains(' ')
}

/// Detects Git remote helper syntax such as `ext::sh -c id`, `fd::...`, `hg::...`
/// without falsely rejecting local paths (including Windows drive letters like `C:\...`).
fn is_git_remote_helper_url(value: &str) -> bool {
    let Some((scheme, _rest)) = value.split_once("::") else {
        return false;
    };
    !scheme.is_empty()
        && !scheme.contains('/')
        && !scheme.contains('\\')
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_'))
}

fn validate_remote_url(value: &str) -> Result<()> {
    if value.len() > 2048 || value.chars().any(|c| c.is_control() || c == '\0') {
        return Err(Error::InvalidRemote(
            "URL excesiva o contiene caracteres de control".into(),
        ));
    }
    if is_scp_git_url(value) {
        let (_, rest) = value
            .split_once('@')
            .ok_or_else(|| Error::InvalidRemote("SCP URL inválida".into()))?;
        let (host, path) = rest
            .split_once(':')
            .ok_or_else(|| Error::InvalidRemote("SCP URL inválida".into()))?;
        if host.is_empty()
            || path.is_empty()
            || host.starts_with('-')
            || path.starts_with('-')
            || path.contains("..")
        {
            return Err(Error::InvalidRemote("SCP URL no válida".into()));
        }
        return Ok(());
    }
    let parsed = Url::parse(value).map_err(|e| Error::InvalidRemote(e.to_string()))?;
    if !matches!(parsed.scheme(), "https" | "ssh")
        || parsed.host_str().is_none()
        || !parsed.password().unwrap_or_default().is_empty()
        || (parsed.scheme() == "https" && !parsed.username().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidRemote(
            "URL remota no permitida; use HTTPS o SSH sin contraseña embebida".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_stderr_reads_to_eof_and_retains_only_the_limit() {
        struct CountingReader {
            remaining: usize,
            consumed: usize,
        }

        impl Read for CountingReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let count = buffer.len().min(self.remaining);
                self.remaining -= count;
                self.consumed += count;
                buffer[..count].fill(b'e');
                Ok(count)
            }
        }

        let limit = 64 * 1024;
        let mut reader = CountingReader {
            remaining: 3 * 1024 * 1024,
            consumed: 0,
        };
        let retained = drain_stderr(Some(&mut reader), limit);
        assert_eq!(retained.len(), limit, "retained bytes must be capped");
        assert_eq!(
            reader.consumed,
            3 * 1024 * 1024,
            "drain_stderr must read to EOF; stopping at the cap closes the pipe and causes EPIPE"
        );
    }

    #[test]
    fn drain_stderr_without_a_stream_returns_nothing() {
        assert!(drain_stderr(None::<std::io::Empty>, 64 * 1024).is_empty());
    }

    #[test]
    fn read_stdout_capped_retains_limit_and_flags_excess() {
        struct Endless {
            remaining: usize,
        }

        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let count = buffer.len().min(self.remaining);
                self.remaining -= count;
                buffer[..count].fill(b'x');
                Ok(count)
            }
        }

        let exceeded = AtomicBool::new(false);
        let retained = read_stdout_capped(
            Endless {
                remaining: 10 * 1024 * 1024,
            },
            1024,
            &exceeded,
        );
        assert_eq!(retained.len(), 1024);
        assert!(exceeded.load(Ordering::Relaxed));
    }

    #[test]
    fn read_stdout_capped_keeps_small_output_without_truncation() {
        let exceeded = AtomicBool::new(false);
        let retained = read_stdout_capped(std::io::Cursor::new(b"small".to_vec()), 1024, &exceeded);
        assert_eq!(retained, b"small");
        assert!(!exceeded.load(Ordering::Relaxed));
    }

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
    fn local_source_rejects_ref_with_actionable_message() {
        let error = RepoSource::parse("./repo", Some("main".to_owned())).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("repositorios remotos"), "{message}");
        assert!(message.contains("--changed-since"), "{message}");
        assert!(!message.contains("origen remoto no permitido"), "{message}");
    }

    #[test]
    fn local_path_is_recognized() {
        assert!(matches!(
            RepoSource::parse("./repo", None).unwrap(),
            RepoSource::Local(_)
        ));
        assert!(matches!(
            RepoSource::parse(r"C:\Projects\repo", None).unwrap(),
            RepoSource::Local(_)
        ));
    }

    #[test]
    fn https_is_allowed() {
        assert!(RepoSource::parse("https://github.com/org/repo.git", None).is_ok());
    }

    #[test]
    fn dangerous_protocols_are_rejected() {
        assert!(RepoSource::parse("file:///etc/passwd", None).is_err());
        assert!(RepoSource::parse("git://example.com/repo.git", None).is_err());
        assert!(RepoSource::parse("ext::sh -c id", None).is_err());
        assert!(RepoSource::parse("fd::17/foo", None).is_err());
    }

    #[test]
    fn private_destination_is_blocked_unless_allowlisted() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.1.2.3".parse().unwrap()));
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("64:ff9b::1".parse().unwrap()));
        assert!(!is_public_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_public_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn ipv6_loopback_literal_url_is_blocked() {
        assert!(validate_remote_destination("https://[::1]/org/repo.git").is_err());
        assert!(validate_remote_destination("https://[fe80::1]/org/repo.git").is_err());
        assert!(validate_remote_destination("https://127.0.0.1/org/repo.git").is_err());
    }

    #[test]
    fn extracts_repo_name_from_remote_urls() {
        assert_eq!(
            extract_repo_name_from_url("https://github.com/org/repocontext.git"),
            "repocontext"
        );
        assert_eq!(
            extract_repo_name_from_url("git@github.com:empresa/mi-app.git"),
            "mi-app"
        );
        assert_eq!(
            extract_repo_name_from_url("https://github.com/org/demo/"),
            "demo"
        );
    }

    #[test]
    fn invalid_git_revisions_are_rejected() {
        assert!(validate_revision("main").is_ok());
        assert!(validate_revision("release/2026.12").is_ok());
        assert!(validate_revision("--upload-pack").is_err());
        assert!(validate_revision("refs//heads/main").is_err());
        assert!(validate_revision("../outside").is_err());
    }

    #[test]
    fn password_in_url_is_rejected() {
        assert!(RepoSource::parse("https://user:secret@example.com/a.git", None).is_err());
    }

    #[test]
    fn check_git_available_runs_without_panic() {
        // Just ensure the function runs without panicking (git is available in CI).
        let result = check_git_available();
        // We don't assert on the result because git might not be in PATH in some test envs,
        // but the function should not panic.
        let _ = result;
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

    fn make_fake_mirror(root: &Path, name: &str, bytes: usize, used_secs_ago: u64) {
        let mirror = root.join(name);
        fs::create_dir_all(&mirror).unwrap();
        fs::write(mirror.join("HEAD"), vec![b'x'; bytes]).unwrap();
        let used = mirror.with_extension("used");
        fs::write(&used, b"1").unwrap();
        let when = SystemTime::now() - Duration::from_secs(used_secs_ago);
        let file = fs::File::options().write(true).open(&used).unwrap();
        file.set_modified(when).unwrap();
    }

    #[test]
    fn cache_quota_evicts_least_recently_used_mirrors() {
        let root = tempfile::tempdir().unwrap();
        make_fake_mirror(root.path(), "a", 1000, 300);
        make_fake_mirror(root.path(), "b", 1000, 200);
        make_fake_mirror(root.path(), "c", 1000, 100);

        let freed = enforce_cache_quota_in(root.path(), 2500, None).unwrap();
        assert_eq!(freed, 1000);
        assert!(!root.path().join("a").exists());
        assert!(root.path().join("b").exists());
        assert!(root.path().join("c").exists());
    }

    #[test]
    fn cache_quota_keeps_the_mirror_in_use() {
        let root = tempfile::tempdir().unwrap();
        make_fake_mirror(root.path(), "old", 1000, 300);
        make_fake_mirror(root.path(), "mid", 1000, 200);
        make_fake_mirror(root.path(), "new", 1000, 100);

        let keep = root.path().join("old");
        let freed = enforce_cache_quota_in(root.path(), 500, Some(&keep)).unwrap();
        assert_eq!(freed, 2000);
        assert!(keep.exists());
        assert!(!root.path().join("mid").exists());
        assert!(!root.path().join("new").exists());
    }

    #[test]
    fn cache_clean_counts_and_removes_in_one_pass() {
        let root = tempfile::tempdir().unwrap();
        for (name, bytes) in [("a", 512usize), ("b", 256)] {
            let mirror = root.path().join(name);
            fs::create_dir_all(mirror.join("objects")).unwrap();
            fs::write(mirror.join("HEAD"), vec![b'x'; bytes]).unwrap();
        }

        let (mirrors, bytes) = delete_cache_contents(root.path()).unwrap();
        assert_eq!(mirrors, 2);
        assert_eq!(bytes, 768);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }
}

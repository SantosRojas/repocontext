//! Bare-mirror cache inspection, quota enforcement, and eviction.

use std::{
    fs::{self, OpenOptions},
    path::{Path, PathBuf},
    time::SystemTime,
};

use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::Result;

/// Default upper bound for the bare-mirror cache (2 GiB). Overridable with
/// `REPOCONTEXT_GIT_CACHE_MAX_BYTES`; `0` disables the quota.
const DEFAULT_GIT_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitCacheStats {
    pub directory: PathBuf,
    pub mirror_count: usize,
    pub total_bytes: u64,
    /// Effective quota in bytes (`0` means unlimited).
    pub quota_bytes: u64,
}

/// Returns the user-scoped directory where bare Git mirrors are cached.
///
/// Can be overridden with `REPOCONTEXT_GIT_CACHE_DIR` to relocate the cache or point to a
/// pre-populated offline directory.
pub fn git_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("REPOCONTEXT_GIT_CACHE_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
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

pub(super) fn enforce_cache_quota_in(
    root: &Path,
    max_bytes: u64,
    keep: Option<&Path>,
) -> Result<u64> {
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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

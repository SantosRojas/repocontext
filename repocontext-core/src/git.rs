//! Git repository resolution, changed-file discovery, bounded diffs, and
//! bare-mirror cache maintenance.
//!
//! The implementation is split by responsibility:
//! - [`cache`]: inspection, quota enforcement, and eviction of bare mirrors.
//! - [`diff`]: changed-file discovery and bounded, redacted diff collection.
//! - [`remote`]: local/remote resolution, Git process helpers, URL validation.

mod cache;
mod diff;
mod remote;

pub use cache::{
    GitCacheStats, clear_git_cache, enforce_git_cache_quota, git_cache_dir, git_cache_quota_bytes,
    git_cache_stats,
};
pub use diff::{changed_files_since, changed_files_since_with_options};
pub(crate) use diff::{collect_git_diff, validate_diff_base};
pub use remote::{RepoSource, ResolvedRepository, resolve_source};

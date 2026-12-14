//! MCP adapter. All repository operations are delegated to `repocontext-core`.

#![forbid(unsafe_code)]
#![warn(clippy::all)]

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use repocontext_core::PackConfig;
use rmcp::{
    ServiceExt,
    handler::server::router::{prompt::PromptRouter, tool::ToolRouter},
    transport::stdio,
};

mod paths;
mod prompts;
mod resources;
mod tools;

pub use tools::{
    AuditArgs, BatchFileItemArg, BatchReadArgs, DiffArgs, FileArgs, FileRangeArgs, ListArgs,
    OutlineArgs, OutputFormatArg, PackArgs, PackModeArg, SearchArgs, SearchModeArg, TreeArgs,
};

/// Cached workspace tree with timestamp for TTL-based invalidation.
struct CachedWorkspaceTree {
    trees: Vec<repocontext_core::ProjectTree>,
    cached_at: Instant,
}

const WORKSPACE_TREE_CACHE_TTL: Duration = Duration::from_secs(60); // 1 minute TTL

pub struct McpServer {
    allowed_roots: Arc<Vec<PathBuf>>,
    max_pack_tokens: usize,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
    workspace_tree_cache: Arc<Mutex<Option<CachedWorkspaceTree>>>,
}

impl McpServer {
    pub fn new(allowed_roots: Vec<PathBuf>) -> std::io::Result<Self> {
        Self::with_max_pack_tokens(allowed_roots, 20_000)
    }

    pub fn with_max_pack_tokens(
        allowed_roots: Vec<PathBuf>,
        max_pack_tokens: usize,
    ) -> std::io::Result<Self> {
        if !(1..=500_000).contains(&max_pack_tokens) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "max_pack_tokens must be between 1 and 500000",
            ));
        }
        let cwd = std::env::current_dir()?;
        let roots = if allowed_roots.is_empty() {
            vec![cwd]
        } else {
            allowed_roots
        };
        let mut canonical = Vec::with_capacity(roots.len());
        for root in roots {
            let root = root.canonicalize()?;
            if !root.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} is not a directory", root.display()),
                ));
            }
            if !canonical.contains(&root) {
                canonical.push(root);
            }
        }
        Ok(Self {
            allowed_roots: Arc::new(canonical),
            max_pack_tokens,
            tool_router: Self::tool_router(),
            prompt_router: Self::prompt_router(),
            workspace_tree_cache: Arc::new(Mutex::new(None)),
        })
    }

    pub async fn serve_stdio(self) -> anyhow::Result<()> {
        let service = self.serve(stdio()).await?;
        service.waiting().await?;
        Ok(())
    }

    /// Get workspace trees with caching (TTL: 60 seconds).
    async fn get_workspace_trees(
        &self,
    ) -> Result<Vec<repocontext_core::ProjectTree>, repocontext_core::Error> {
        // Try to get cached trees
        {
            let cache = self.workspace_tree_cache.lock().unwrap();
            if let Some(cached) = cache.as_ref()
                && cached.cached_at.elapsed() < WORKSPACE_TREE_CACHE_TTL
            {
                return Ok(cached.trees.clone());
            }
        }

        // Cache miss or expired, compute fresh
        let roots: Vec<PathBuf> = self.allowed_roots.iter().cloned().collect();
        let trees = if roots.is_empty() {
            Vec::new()
        } else {
            let mut trees = Vec::with_capacity(roots.len());
            for root in roots {
                let src = root.to_string_lossy().into_owned();
                trees.push(repocontext_core::get_project_tree(
                    &src,
                    None,
                    PackConfig::default(),
                )?);
            }
            trees
        };

        // Update cache
        {
            let mut cache = self.workspace_tree_cache.lock().unwrap();
            *cache = Some(CachedWorkspaceTree {
                trees: trees.clone(),
                cached_at: Instant::now(),
            });
        }

        Ok(trees)
    }
}

/// Helper for tests and client configuration: verifies a path is under one of the roots.
pub fn is_path_allowed(roots: &[PathBuf], path: &Path) -> bool {
    let Ok(path) = path.canonicalize() else {
        return false;
    };
    roots
        .iter()
        .filter_map(|root| root.canonicalize().ok())
        .any(|root| path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn mcp_output_budget_must_be_operator_bounded() {
        assert!(McpServer::with_max_pack_tokens(Vec::new(), 0).is_err());
        assert!(McpServer::with_max_pack_tokens(Vec::new(), 500_001).is_err());
    }

    #[test]
    fn local_paths_must_be_inside_an_authorized_root() {
        let root = tempfile::tempdir().unwrap();
        let inside = root.path().join("src.rs");
        fs::write(&inside, "fn main() {}").unwrap();
        assert!(is_path_allowed(&[root.path().to_path_buf()], &inside));
        let outside = tempfile::NamedTempFile::new().unwrap();
        assert!(!is_path_allowed(
            &[root.path().to_path_buf()],
            outside.path()
        ));
    }
}

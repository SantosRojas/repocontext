//! MCP adapter. All repository operations are delegated to `repocontext-core`.

#![forbid(unsafe_code)]
#![warn(clippy::all)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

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

pub struct McpServer {
    allowed_roots: Arc<Vec<PathBuf>>,
    max_pack_tokens: usize,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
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
        })
    }

    pub async fn serve_stdio(self) -> anyhow::Result<()> {
        let service = self.serve(stdio()).await?;
        service.waiting().await?;
        Ok(())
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

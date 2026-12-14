//! Prompt templates exposed over MCP.

use rmcp::{
    model::{PromptMessage, Role},
    prompt, prompt_router,
};

use crate::McpServer;

#[prompt_router(vis = "pub(crate)")]
impl McpServer {
    #[prompt(
        name = "architecture_overview",
        description = "Analyze architecture based on tree, manifests, and symbol outlines."
    )]
    async fn architecture_overview(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Analyze the repository tree, manifests, and symbol outlines. Describe layers, crate/module boundaries, entrypoints, critical flows, and coupling risks. Distinguish observed facts from hypotheses and cite exact file paths and line numbers. Start by inspecting `repocontext://roots`, `repocontext://workspace-tree`, and `repocontext://security`.",
        )]
    }

    #[prompt(
        name = "refactor_plan",
        description = "Prepare an incremental refactoring plan with characterization tests, risks, and rollback."
    )]
    async fn refactor_plan(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Propose an incremental refactoring plan. Prioritize behavioral safety, characterization tests, compatibility, small diffs, and rollback steps. For each step list affected files, risks, tests, and acceptance criteria. Do not modify files or run destructive commands without explicit authorization. Base the plan on inspected repository evidence.",
        )]
    }

    #[prompt(
        name = "security_review",
        description = "Run a defensive security review without disclosing secret values."
    )]
    async fn security_review(&self) -> Vec<PromptMessage> {
        vec![PromptMessage::new_text(
            Role::User,
            "Perform a defensive security review covering secrets, input validation, access control, error handling, dependencies, paths, subprocesses, logging, and data exposure. Never reproduce secret values; report only location and type. Classify severity, evidence, impact, and verifiable remediations. Inspect files via `read_filtered_file` or `read_file_range` to preserve redaction.",
        )]
    }
}

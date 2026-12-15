# Architecture

## Crate boundaries

### `repocontext-core`

Does not depend on `clap` or `rmcp`. It contains:

- Domain models and configuration (`PackConfig`, `PackReport`, `RepositoryMetadata`).
- Local/remote source resolution and temporary Git checkout.
- Concurrent discovery with `ignore`, globset, and `.repocontextignore`.
- Path validation, sensitive material exclusion, and the secret scanner.
- Tree-sitter symbol extraction and deterministic fallback.
- BPE counting/estimation, budget-based selection, and XML/Markdown/text renderers.

### `repocontext-mcp`

Adapter over the official `rmcp` SDK: publishes tools, resources, and prompts over `stdio`. It does not write diagnostic content to stdout. Potentially long calls are delegated to `tokio::task::spawn_blocking`.

### `repocontext-cli`

Single `repocontext` binary, with `pack`, `tree`, `audit`, `outline`, `read`, `read-range`, `search`, `list`, `diff`, `init`, `cache`, and `mcp` subcommands. Logs go to stderr and `pack` reserves stdout for content, enabling pipelines.

## Packaging flow

1. Validate the source and resolve it as a local directory or remote Git repository.
2. For a remote: validate the host, obtain/update the mirror under lock, create an isolated checkout, and resolve the requested reference.
3. Load the repository configuration. Its limits can only tighten the limits supplied by the operator.
4. Discover candidates while respecting ignore rules, patterns, and safe exclusions.
5. Reserve the byte budget before reading; limit each read to the size observed during the walk.
6. Read and process in parallel: validate the path, discard binaries/invalid UTF-8, redact secrets, compress if requested, and count tokens.
7. Sort deterministically, select files according to the token budget, and build the report.
8. Render the document and release the temporary checkout when it goes out of scope.

## Decisions

- `stdio` is the initial MCP transport because it fits local agents and avoids exposing ports. The project does not start an HTTP server.
- Tree-sitter grammars are not downloaded at runtime. This avoids implicit connectivity and makes installation reproducible.
- An exact tokenizer is used for known OpenAI BPE profiles; for other models, an explicitly identified estimate is preferred over pretending to be exact.
- The package's file order is stable (lexicographic order) to support diffs and prompt caches.
- Repositories are not considered trusted instructions: their content is untrusted context for the agent.

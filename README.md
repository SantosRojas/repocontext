# repocontext

**Repository context engine for LLMs and coding agents**, developed in Rust. Combines a manual CLI and a local MCP server to inspect code on demand without manually copying files.

- Local and remote Git repositories (HTTPS and SSH).
- XML, Markdown, or text output; full mode or structural AST skeleton mode.
- Respects `.gitignore`, `.ignore`, global Git rules, and `.repocontextignore`.
- Secret redaction, sensitive file exclusion, symlink control, and resource limits.
- Exact token counts for known OpenAI BPE profiles and explicit estimates for other models.
- Optional semantic re-ranking (`--semantic`) with local ONNX embeddings (`all-MiniLM-L6-v2`).
- Optional persistent inverted search index (`--use-index`) based on redacted trigrams with exact invalidation.
- MCP `stdio`: tools, resources, and prompts for Claude Code, OpenCode, and Antigravity.
- Separate Cargo workspace for the domain (`core`), MCP adapter, and CLI.

> Delivery status: functional version (`0.2.0`). Review [LIMITATIONS.md](LIMITATIONS.md) and run the validation pipeline in your environment before using it with sensitive or large repositories.

### Main stack

| Area | Dependency |
|---|---|
| Official MCP protocol | `rmcp` 3.12.1 |
| CLI | `clap` 4.6.10 |
| Git traversal and ignore rules | `ignore` 0.4.33 |
| AST | `tree-sitter` 0.27.2 + 16 languages (Rust, Python, JS/TS/TSX, Go, Java, C#, C/C++, PHP, Ruby, Bash, Kotlin, Swift, Scala) |
| BPE counting | `tiktoken-rs` 0.12.1 |
| MCP runtime | `tokio` |
| Semantic re-ranking | `ort` 2.0.0-rc.15 (static ONNX Runtime 1.31), `tokenizers` 0.20, `reqwest` 0.12 (model download) |
| Errors and serialization | `thiserror`, `anyhow`, `serde`, `toml` |

Versions are centralized in the root `Cargo.toml`. The `Cargo.lock` file is generated during the first build and must be committed to the repository to reproduce the exact resolved dependencies.

## 1. Requirements

- Rust 1.90 or later (edition 2024).
- Git installed and accessible through `PATH` to analyze remote repositories and retrieve Git metadata.
- Network access only when querying a remote that is not stored in the cache or, with `--semantic`, the first time the embedding model is downloaded (~90 MB from Hugging Face). The model and tokenizer are stored in `dirs::cache_dir()/repocontext/embeddings`; you can change that location with `REPOCONTEXT_EMBEDDINGS_DIR`.

## 2. Build and install

From the project root:

```bash
cargo fmt --all
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

The first `cargo build` resolves compatible versions and generates `Cargo.lock`; keep that file under version control to pin the exact dependency tree for deployments.

Install the binary in the Cargo environment:

```bash
cargo install --path repocontext-cli
```

To build the optional clipboard support:

```bash
cargo install --path repocontext-cli --features clipboard
```

The binary is named `repocontext`.

## 3. Manual CLI

### Pack a local project

```bash
repocontext pack . --format xml --output contexto.xml
```

The output can also be sent directly to stdout and piped:

```bash
repocontext pack ./mi-proyecto --stdout --format md | pbcopy
repocontext pack ./mi-proyecto --stdout --format txt | xclip -selection clipboard
```

On Windows, the pipe can end in `clip.exe`. To use the built-in clipboard backend, build with `--features clipboard` and run `--clipboard`.

### Pack a public remote

```bash
repocontext pack https://github.com/owner/repository.git \
  --ref main --mode compressed --format xml --output repository.xml
```

### Private remotes over SSH

```bash
repocontext pack git@github.com:empresa/repositorio-privado.git \
  --ref release/2026.12 --format md --output privado.md
```

SSH authentication is delegated to `ssh-agent`, keys, and the system's SSH configuration. For HTTPS, if you need Git Credential Manager to use your global configuration, explicitly enable `REPOCONTEXT_TRUST_GIT_CONFIG=1` in the process that runs `repocontext`; this also trusts global Git rules such as `url.*.insteadOf`, so use it only with a trusted local configuration. Without this option, Git global/system files are isolated during network operations to prevent URL rewrites that bypass destination validation. Do not include passwords or tokens in the URL. The MCP server also does not accept embedded credentials.

### Choose a budget, inclusions, and compression

```bash
repocontext pack ./proyecto \
  --mode compressed \
  --max-tokens 50000 \
  --max-file-bytes 2097152 \
  --max-total-bytes 268435456 \
  --max-files 30000 \
  --include '**/*.rs' \
  --include '**/*.toml' \
  --exclude '**/generated/**' \
  --format xml --output contexto.xml
```

Values have internal maximum limits. The `repocontext.toml` file can restrict them further, but can never raise them above the limits supplied by the operator.

### Inspection, audit, and safe reading

```bash
repocontext tree ./proyecto --json
repocontext audit https://github.com/owner/repository.git --ref main --format table
repocontext outline ./proyecto/src/lib.rs --root ./proyecto
repocontext read ./proyecto ./src/lib.rs
repocontext init ./proyecto
repocontext cache info
repocontext cache gc
repocontext cache clean
```

`outline` and `read` operate on local files. `tree`, `audit`, and `pack` accept a local or remote source.

`outline` infers the repository root (the working directory for relative paths, or the nearest ancestor containing `repocontext.toml`/`.git` for absolute paths), so custom secret patterns from `repocontext.toml` are applied without requiring `--root`.

For reproducible output (CI, diffs, cache), add `--deterministic`: it omits `analyzed_at` so that two runs with the same input generate identical bytes. The `source` label for a local repository is exposed as a relative path (for example, `./mi-proyecto`) to avoid leaking absolute paths or usernames.

Omitted files are listed with their reason in the report (`report.omitted` in the audit API/JSON and `omitted` in the MCP `pack_repository` report), not just as a counter.

When `--max-tokens` is limited, the budget is allocated by relevance (manifests, README, entrypoints, and source code before tests, vendor, lockfiles, and generated artifacts), and the output is rendered in path order to remain reproducible.

`--max-tokens` counts only file contents. To limit the complete document (including the tree and markup), use `--max-rendered-tokens`; add `--fail-over-budget` if you prefer an excess to be an error rather than a warning. With `--split-output`, the default `--split-by content` splits by content tokens and can underestimate tree/markup overhead; `--split-by rendered` measures each already-rendered part (slower, but respects the actual per-part limit).

In `--changed-since`, rename detection is disabled by default (faster and more stable); add `--find-renames` to let Git detect moves. The returned set remains ordered, and a rename appears as its destination path.

### Optional semantic re-ranking

```bash
# Pack while prioritizing files related to the semantic focus
repocontext pack ./proyecto --focus "autenticación de usuarios" --semantic --format xml --output contexto.xml

# In search, rank candidate files before applying the result limit
repocontext search ./proyecto "verificación de contraseña" --semantic
```

`--semantic` is a boolean flag (with no value) and is disabled by default; it applies to `pack`, `audit`, `tree`, and `search`. It uses the local `all-MiniLM-L6-v2` model (384-dimensional embeddings) through ONNX Runtime and:

- Downloads the model (~90 MB) and `tokenizer.json` (~466 KB) the first time from a fixed Hugging Face revision, with connection/download timeouts, streaming to a temporary file, and atomic writes. It verifies the SHA-256 and exact size of both cached and downloaded files; removes corrupt entries and retries transient failures up to 3 times (HTTP 4xx, checksum, or incorrect size errors are fatal). The per-repository embedding cache is invalidated by schema version, path, size, and mtime in nanoseconds.
- Embeds at most the first 100 files of each invocation. Each file is split into UTF-8-safe windows of up to 1024 bytes while respecting line boundaries; up to 3 evenly spaced windows are selected (including the first and last), and their normalized embeddings are averaged; inference uses padded ONNX batches of up to 16 texts. Non-embedded files are not removed: they remain after the reordered files in their original order.
- The per-repository vector cache has a default quota of 256 MiB, configurable with `REPOCONTEXT_EMBEDDINGS_MAX_BYTES` (bytes; `0` disables the quota). Model assets are accounted for separately. LRU eviction is applied with a `.used` marker; stale or invalid entries are pruned before saving, and orphaned directories are removed; `repocontext cache info|gc|clean` reports on and manages both Git mirrors and embeddings and model assets.
- In `pack`, `audit`, and `tree`, uses `--focus` as the query (or `"important code"` if no focus was provided); in `search`, uses the search query.
- If the model cannot be loaded or inference fails, it continues with the original heuristic order and records a warning in `report.warnings` (or in the `search` warnings).
- In MCP, it is enabled with `"semantic": true` in `pack_repository`, `audit_context_tokens`, `get_project_tree`, and `search_repository`.
- `semantic = true` in `repocontext.toml` is ignored: it is an operator-only option (CLI/MCP/API) so that an untrusted repository cannot trigger downloads or model execution.

### Search, listing, diff, and range reading

```bash
# Literal search (case-insensitive by default) with context lines
repocontext search ./mi-proyecto "PaymentService" -C 2

# List only matching files (saves tokens in large repositories)
repocontext search ./mi-proyecto "PaymentService" -l

# Regex search with limit and pagination
repocontext search ./mi-proyecto "fn\s+\w+_async" --regex --max-results 50 --offset 0

# Limit search cost in monorepos
repocontext search ./mi-proyecto "TODO" --max-scanned-bytes 5000000 --timeout-ms 2000

# Accelerate repeated literal searches with the persistent inverted index
repocontext search ./mi-proyecto "PaymentService" --use-index
repocontext search ./mi-proyecto "PaymentService" --use-cross-session-index

# List discovered files (without loading content)
repocontext list ./mi-proyecto --limit 500 --changed-since origin/main

# Read only the required line range
repocontext read-range ./mi-proyecto src/lib.rs --start-line 40 --end-line 80

# View Git changes (files and redacted unified diff)
repocontext diff ./mi-proyecto --base origin/main
```

`search` returns JSON with `path`, `line`, `column`, optional `before_context`/`after_context`, and text redacted before evaluating the pattern (preventing secret probing). `--max-scanned-bytes` and `--timeout-ms` stop the scan between batches and mark `scan_limited` (with `bytes_scanned` and a warning) without confusing it with truncation due to `max_results`. `--use-index` uses the local index at the root (`.repocontext.index` and `.repocontext.search-index`, ignored by the walker), and `--use-cross-session-index` uses the user cache; both expose `index_used` and `index_prefiltered` in the JSON. The inverted index only prefilters literal ASCII queries of at least 3 characters (regexes, short queries, or non-ASCII queries use exact scanning), is built over already-redacted content, and persists only hashed trigrams and metadata, never content or secrets; candidates are reread, redacted, and evaluated exactly, preserving budgets and timeouts. It is invalidated if files, sizes, mtimes, `max_file_bytes`, custom redaction patterns, or the schema change, and expires after 7 days. `list` returns paths or JSON with size and language. `read-range` returns the requested portion, `total_lines`, and `next_start_line` if truncated (maximum 5,000 lines per call). `diff` returns the list of modified/added/deleted/untracked files and the redacted unified patch.

`outline` extracts signatures with line ranges (`[start-end]`), struct and interface fields, and enum variants (in 16 languages via Tree-sitter), and accepts either a file or a directory; it also makes the path relative when it is inside the repository.

### Lockfiles, ignored files, and secrets

- `.gitignore`, `.ignore`, global Git exclusions, and `.repocontextignore` are applied by default.
- Lockfiles (`Cargo.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, etc.) are omitted by default from `pack`, `audit`, and `search` to avoid consuming context budget; use `--include-lockfiles` (or `include_lockfiles = true` in `repocontext.toml` / MCP) to include them.
- `--include-ignored` allows bypassing Git ignore rules in the manual CLI. Sensitive exclusions and internal directories remain blocked.
- Secrets are redacted by default. `--no-redact` exists only in the CLI and should be reserved for controlled local workflows.
- Actual `.env` files are excluded, but committed templates `.env.example`, `.env.sample`, `.env.template`, and `.env.dist` are included because they are safe and useful as context.
- MCP always keeps redaction enabled and cannot enable ignored files. It also limits the size of each `pack_repository` response with `mcp --max-tokens` and, by default, the aggregate source to 8 MiB (`max_total_bytes`, maximum 32 MiB).

## 4. MCP server (stdio)

The default transport is `stdio`. It does not write logs to stdout; diagnostics go to stderr through `tracing`.

```bash
repocontext mcp --allow-root ./proyecto --max-tokens 20000
```

`--max-tokens` limits the output of each `pack_repository` call (default **20,000**, compatible with MCP clients such as Claude Code; maximum **500,000**). The agent cannot raise it above the limit configured when the server starts.

Multiple roots can be declared by repeating `--allow-root` (the specified order is preserved). If none are specified, only the current working directory is authorized. Local paths outside those roots are rejected. Remote repositories are processed through `source` in the tools and are validated separately.

### Available tools

All tools declare read-only MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`).

| Tool | Purpose |
|---|---|
| `list_roots` | Lists the authorized local roots (`--allow-root`) in order and the `max_pack_tokens` limit. |
| `get_project_tree` | Returns the tree and lightweight statistics (supports `changed_since` and `deterministic`), without content. |
| `list_files` | Lists discovered files (default limit 500; supports `changed_since`). |
| `search_repository` | Searches text or regex in `content` mode (with `context_lines` and `offset`), `files_with_matches`, or `count` mode; supports `use_index`, `use_cross_session_index`, and `semantic`. |
| `extract_symbols_outline` | Extracts symbols with `[start-end]`, fields, and variants from one or more files (local or remote). |
| `read_filtered_file` | Reads an authorized local or remote file with limits and redaction. |
| `read_file_range` | Reads a bounded line range (max. 5,000) with pagination (`next_start_line`), local or remote. |
| `read_files` | Reads multiple files or line ranges in a single call (max. 50 items). |
| `git_diff` | Returns Git file statuses and bounded, redacted unified patches. |
| `audit_context_tokens` | Ranks by estimated token consumption and language (supports `mode`, `changed_since`, `deterministic`, `semantic`). |
| `pack_repository` | Packs a local/remote repository (`xml`/`markdown`/`text`/`json`, `full`/`compressed`, budget, `changed_since`, redaction, `semantic`). Reports `estimated_tokens` and `rendered_tokens` without duplicating the full text in `structuredContent`. |

### Resources

- `repocontext://roots`
- `repocontext://workspace-tree`
- `repocontext://workspace-summary`
- `repocontext://security`

### Prompts

- `architecture_overview`
- `refactor_plan`
- `security_review`

The prompts instruct the agent to distinguish facts from hypotheses, cite paths, avoid copying secrets, and avoid destructive actions without authorization.

## 5. Agent integration

### Claude Code

With the binary installed and from the root of your project:

```bash
claude mcp add --transport stdio repocontext -- repocontext mcp --allow-root .
claude mcp list
```

To authorize more than one root, repeat `--allow-root` in the configured command.

### Claude Desktop

Add the server to `claude_desktop_config.json` (Windows: `%APPDATA%\Claude\claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "repocontext": {
      "command": "repocontext",
      "args": ["mcp", "--allow-root", "C:/ruta/al/proyecto", "--max-tokens", "50000"]
    }
  }
}
```

On Linux, place the file in the Claude Desktop configuration path corresponding to your installation. Use absolute paths to avoid depending on the working directory inherited by the MCP client.

### OpenCode

Add the following entry to the project's `opencode.json`/`opencode.jsonc`. On Windows, use an absolute path with escaped backslashes.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "repocontext": {
        "type": "local",
        "command": ["repocontext", "mcp", "--allow-root", "."],
        "environment": {
          "REPOCONTEXT_ALLOWED_REMOTE_HOSTS": "git.empresa.example"
        }
      }
    }
  }
}
```

The environment variable is optional; it is only needed to allow a private or internal Git host blocked by the remote destination policy.

### Antigravity CLI / IDE

Antigravity CLI uses the global `mcp_config.json` (`~/.gemini/config/mcp_config.json`) or the workspace version (`<workspace>/.agents/mcp_config.json`). A direct way to register the local server is:

```bash
agy mcp add repocontext repocontext -- --allow-root .
agy mcp list
```

It can also be configured manually by following Antigravity's own `mcpServers` structure. The global configuration is available to other projects; the workspace configuration is preferable when it should access only one repository.

> For all integrations, `repocontext` must be installed and discoverable through the `PATH` of the process that starts the agent. For debugging, run `repocontext mcp --allow-root .` directly: stdout is reserved for the JSON-RPC protocol.

## 6. Remote repositories and cache

The following are accepted:

- `https://host/owner/repo.git`
- `ssh://git@host/owner/repo.git`
- `git@host:owner/repo.git`

Selecting a branch, tag, or commit through `--ref` / `revision` is supported. `file://`, `git://`, `ext::`, and embedded passwords are not supported.

The first access creates a Git mirror in the user cache (`dirs::cache_dir()/repocontext/git-mirrors`) and reuses that copy for a configurable TTL (`REPOCONTEXT_REMOTE_CACHE_TTL_SECS`, 60 seconds by default; `0` forces a refresh on every call) to avoid multiple consecutive `git remote update` operations during the same agent session. The cache respects a byte quota with LRU eviction (`REPOCONTEXT_GIT_CACHE_MAX_BYTES`, 2 GiB by default; `0` disables it), which is applied when reusing a mirror or with `repocontext cache gc`. Each operation uses an isolated temporary checkout that is removed when finished. The source repository is not modified. Cache updates are serialized through an interprocess lock. If an update fails but a valid mirror already exists, the last stored copy can be used; check the commit in the report to confirm exactly what was analyzed. Full mirrors can be large: use network and storage limits in environments that process untrusted sources. `repocontext cache info`, `cache gc`, and `cache clean` also inspect, adjust to the LRU quota (`REPOCONTEXT_EMBEDDINGS_MAX_BYTES`, 256 MiB by default for vectors), and purge the embedding caches and model assets; assets are accounted for separately from per-repository vectors.

### Private hosts and SSRF protection

For security, local destinations, private/reserved IPs, and local names are blocked by default. Authorize a private host explicitly with:

```bash
# Linux/macOS
export REPOCONTEXT_ALLOWED_REMOTE_HOSTS="git.empresa.local,10.10.20.15"

# PowerShell
$env:REPOCONTEXT_ALLOWED_REMOTE_HOSTS = "git.empresa.local,10.10.20.15"
```

Matching is exact by host. Secrets are not stored in the project configuration. This check reduces the risk of SSRF, but does not replace your environment's network egress policies, firewall, or DNS controls. For private HTTPS with Git Credential Manager, also configure `REPOCONTEXT_TRUST_GIT_CONFIG=1` only when you trust that machine's Git config.

## 7. Project configuration

```bash
repocontext init .
```

Creates `repocontext.toml` without overwriting an existing file:

```toml
[pack]
mode = "full"
format = "xml"
max_file_bytes = 1048576
max_total_bytes = 134217728
max_files = 20000
include_tree = true
model = "cl100k_base"
include_patterns = []
exclude_patterns = ["**/*.min.js", "**/*.map", "**/vendor/**"]

[secrets]
custom_patterns = []
```

Documented tokenizer profiles: `cl100k_base`, `o200k_base`, `o200k_harmony`, `p50k_base`, `r50k_base`. For models or providers without a compatible tokenizer, the engine uses a deterministic estimate (not an exact count). For example, configure `model = "qwen3:14b"` so that the report identifies the requested profile, although the algorithm will still be estimated.

`.repocontextignore` accepts rules with `.gitignore`-style syntax (including `!` negations, subdirectory matches, anchored `/path` paths, and `dir/` directories), up to 64 KiB and 512 rules, with comments beginning with `#`.

`repocontext.toml` cannot enable `semantic` (it is deliberately ignored): if you need semantic re-ranking, pass it as `--semantic` in the CLI, `"semantic": true` in MCP, or through API overrides. It also cannot raise resource limits.

## 8. Design and quality

```text
repocontext/
├── Cargo.toml
├── deny.toml
├── repocontext-core/       # Pure domain: Git, walker, security, AST, tokens, and formatting
├── repocontext-mcp/        # rmcp adapter: tools, resources, and prompts
├── repocontext-cli/        # Single CLI and MCP startup
├── docs/
└── examples/
```

Filesystem/Git operations are isolated in the core. MCP delegates CPU/I/O tasks to `spawn_blocking`; the walker uses `ignore` + parallelism; counting/compression does not require external services. The XML renderer escapes content instead of relying on CDATA. The CLI writes file output through a temporary file and atomic persistence.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), and [LIMITATIONS.md](LIMITATIONS.md).

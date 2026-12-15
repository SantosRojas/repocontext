# Changelog

All relevant changes to `repocontext` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) and versioning follows [Semantic Versioning](https://semver.org/lang/es/).

## [Unreleased]

### Added
- **Optional semantic re-ranking (`--semantic` / `semantic`)**: `pack`, `audit`, `tree`, and `search` can reorder files by cosine similarity using `all-MiniLM-L6-v2` with ONNX Runtime (`ort`) and `tokenizers`; the MCP tools `pack_repository`, `audit_context_tokens`, `get_project_tree`, and `search_repository` accept `semantic: true`. The per-repository embedding cache is stored at `dirs::cache_dir()/repocontext/embeddings` (override `REPOCONTEXT_EMBEDDINGS_DIR`).
- **Persistent inverted search index**: `search_repository` and the CLI `search` accept `--use-index` (local root `.repocontext.search-index`) and `--use-cross-session-index` (user cache `search-index.json`); MCP exposes `use_index`/`use_cross_session_index`, and the result reports `index_prefiltered`. It is built over already-redacted content and persists only hashed trigrams and file metadata, never content or secrets. It prefilters literal ASCII queries of at least 3 characters and retains exact scanning for regexes, short queries, or non-ASCII queries; candidates are reread, redacted, and evaluated exactly, preserving budgets, timeouts, and redaction. It is invalidated by the exact file set, sizes, mtimes, `max_file_bytes`, custom redaction patterns, and version, and expires after 7 days. `.repocontext.index` and `.repocontext.search-index` are excluded from the walker, and metadata index validation also compares the exact set of discovered files.
- **Embedding cache management**: `repocontext cache info|gc|clean` also reports on and manages embedding caches and model assets. Default LRU quota of 256 MiB for vectors (`REPOCONTEXT_EMBEDDINGS_MAX_BYTES`, `0` disables it), `.used` marker, pruning of stale/invalid entries before saving, removal of orphaned directories, preservation of the active repository's cache, and separate accounting for model assets.

### Changed
- **Batched embeddings and file chunks**: inference runs padded ONNX batches of up to 16 texts while preserving order; each file is split into UTF-8-safe windows of up to 1024 bytes while respecting line boundaries, and up to 3 evenly spaced windows (including the first and last) are averaged after normalization. Cache reads are deduplicated before batching, and schema version `2` invalidates old entries based on the 8 KiB sample.

### Fixed
- **`tree --semantic` actually applied**: the tree now reorders its files using `--focus` (or `"important code"`), and if the model or inference fails, it retains the heuristic order and adds `reranking semántico falló: …` to `warnings`; a CLI test that forces a model loading failure was added.
- **Model asset integrity**: Hugging Face URLs are pinned to a specific revision; the SHA-256 and exact size are verified for both cached and downloaded files, corrupt entries are removed, and transient failures are retried up to 3 times (HTTP 4xx, checksum, or incorrect size errors are fatal). Downloads are streamed to a temporary file with a bounded buffer while the hash is calculated, and unit tests use a local HTTP server for streaming, retries, checksum-based cleanup, and verification of an existing cache.
- **Safe and deterministic semantic mode**: `--semantic` is a boolean flag with no value; the ONNX Runtime model is linked statically (without `load-dynamic`, which is incompatible with system DLLs), and `tokenizers` no longer pulls in unnecessary features; inference sends `token_type_ids`, uses dynamic length, and mean pooling weighted by `attention_mask`; samples and truncations are UTF-8-safe; ordering is deterministic with ties broken by the original index, retains all files, and embeds only up to 100; the cache uses mtime in nanoseconds, atomic writes, and isolated tests; `pack` failures are reported in `report.warnings` with a fallback to the heuristic order; `semantic` in `repocontext.toml` is ignored (operator only), and `PackConfig.include_lfs` regains its boolean type and correct precedence.

## [0.2.0] - 2026-12-14

### Added
- **CI pipeline**: GitHub Actions workflow with `fmt`, `clippy -D warnings`, `test` on Linux, Windows and macOS, `cargo deny`, `cargo audit`, an MSRV 1.90 job, and an MCP stdout purity check that fails if the server writes anything to `stdout`.
- **Dependency security baseline**: `cargo deny check` and `cargo audit` pass with no advisories. `serde`/`serde_core`/`serde_derive` upgraded to 1.0.230 and `serde_json` to 1.0.157 (RUSTSEC-2026-0649/0650/0659); `chrono` (RUSTSEC-2026-0543, unmaintained) replaced by `jiff` for `analyzed_at`.
- **Test debt closed**: `git init` fixtures for `changed_since`/diff/renames/`.git/config`, an MCP stdio end-to-end handshake with `assert_cmd`, `proptest` properties for `strip_root_prefix`/`ensure_within_root`, and a `criterion` benchmark base (`pack_repository/200_files`).
- **Git cache quota and LRU eviction**: `REPOCONTEXT_GIT_CACHE_MAX_BYTES` (2 GiB by default, `0` disables), `.used` stamps, `repocontext cache gc`, quota shown by `cache info`, and a one-pass counted deletion for `cache clean`.
- **Rendered budget, renames, and split metric**: `max_rendered_tokens` with optional `fail_over_budget` (`--max-rendered-tokens`, `--fail-over-budget`), opt-in `--find-renames` for `--changed-since`, and `--split-by content|rendered` with per-chunk `rendered_tokens`.
- **Bounded search**: `max_scanned_bytes`/`timeout_ms` (`--max-scanned-bytes`, `--timeout-ms`) stop scans between file batches and report `scan_limited`/`bytes_scanned` separately from `truncated`.
- **Incremental rendering and memory budget**: XML/Markdown/text is written to an `io::Write` with estimated allocation (maximum 128 MiB) and releases each body after serialization; JSON uses `to_writer_pretty` without a second serialization. The output remains byte-for-byte identical. MCP `pack` accepts `max_total_bytes` and uses 8 MiB by default (maximum 32 MiB).
- **`forbid(unsafe_code)`** in all crates (`repocontext-core`, `repocontext-mcp`, `repocontext-cli`).
- **Opaque root identifiers** in MCP: `list_roots` and resource `repocontext://roots` now return `root_id` (opaque) instead of absolute paths; error messages sanitized to not leak absolute paths.
- **`omitted_truncated` flag** in `PackReport`: set to `true` when omitted list hits 512-entry cap with a warning.
- **`--ref` actionable error** for local repositories: suggests `--changed-since` instead of confusing "remote not allowed".
- **Module split**: `inspect.rs` → `prepare/read/render/search/audit.rs`, `git.rs` → `cache/diff/remote.rs`, `mcp/lib.rs` → `tools/resources/prompts/paths.rs`; no public API changes.
- **Metadata ranking (`--focus`)**: CLI `--focus` and MCP `focus` boost file relevance by path keywords (crate/module names, path segments) in `pack`, `audit`, `tree`.
- **Optional on-disk file index**: `.repocontext.index` caches file metadata with 7-day TTL, per-file mtime/size invalidation; `SearchOptions.use_index` enables, `SearchResult.index_used` reports usage.
- **MCP workspace-tree cache**: 60s TTL in-memory cache for `repocontext://workspace-tree` and `repocontext://workspace-summary` resources.
- **Index vs walk benchmark**: `benches/index_search.rs` compares search performance with/without file index.
- **LFS opt-in download**: `--include-lfs` / `include_lfs` detects Git LFS pointers and downloads content via `git lfs checkout`/`pull`; falls back to pointer text on failure.
- **Tokenizer profiles for Gemini/Llama/Qwen**: heuristic tokenization for `gemini-*`, `llama-*`, `qwen-*` model names.
- **Stable error codes**: `ErrorCode` (E001–E010) with `Display` for programmatic handling across CLI and MCP; `Error::code()` method.
- **cargo-deny bans configuration**: transitive duplicate allowances for `foldhash`, `hashbrown`, `syn`, `windows-link`, `windows-sys`.

### Fixed
- **Git version check at startup**: `resolve_source` validates `git --version` >= 2.30.0 with an actionable message if Git is not installed or is too old.
- **`.env` templates without redaction**: `.env.example`, `.env.sample`, `.env.template`, and `.env.dist` are read without redacting placeholders; actual `.env` remains blocked.
- **Unified configuration**: `build_effective_config` centralizes precedence (operator > project > defaults) with limits always capped; `include_ignored` and `redact_secrets` are never delegated to the project.
- **Streaming `read_file_range`**: `BufReader` + `take()` reads only up to `end_line` with a byte cap; total lines are counted with a separate fast pass; avoids loading entire files for small ranges.
- **Single root canonicalization**: `ensure_within_root_canonical` avoids repeated `canonicalize()` calls in searches, outlines, and batch reads; used in `search_repository`, `outline_repository`, `read_repo_files_batch`.
- **Escaped metadata in Markdown/text**: `name`, `source`, `commit`, and `analyzed_at` fields are escaped in `render_markdown` (backticks → fullwidth, newlines → space) and `render_text` (newlines → space) to prevent broken output.
- **Memory-bounded `git diff`**: output is read by streaming with a `max_bytes + 64 KiB` cap; when exceeded, Git is terminated and the patch is marked as truncated, discarding the last line or incomplete path before redaction.
- **Project `include_patterns` do not reactivate `target/` or `node_modules/`**: `repocontext.toml` patterns that could include directories excluded by default are discarded; an explicit operator `--include` retains the bypass.
- **Git `stderr` drained to EOF**: commands with extensive output can no longer block or fail due to `EPIPE`; only the first 64 KiB is retained for the error message.
- **Secret redaction with code punctuation**: values such as `hunter2(super)api`, `abc<def>ghij`, `a::bcdefghij`, or `ab(cd)efghij` are no longer omitted because they contain `()`, `<>`, or `::`; only placeholders (`${...}`, `{{...}}`, `<UPPER>`, `$VAR`), types (`Option<String>`, `String`), and runtime reads (`env::var`, `os.getenv`, `get_password()`) are retained.
- **`Authorization` headers and Git state**: `Basic`, `Token`, and `NTLM` are redacted in addition to `Bearer`; `.git/**` is blocked for individual and batch reads.
- **Case-insensitive Windows paths**: `read`, `outline`, and MCP `read_filtered_file` accept absolute paths within the allowed root regardless of letter case (both in `C:\...` and `\\?\C:\...` form).
- **Root inference in `outline`**: resolves the root from the working directory or nearest ancestor containing `repocontext.toml`/`.git`, applying custom secret patterns without requiring `--root`.
- **Tokenizer label in CLI**: the summary (`exactos` vs `estimados`) uses the effective model (`report.model`) resolved after applying `repocontext.toml`.
- **`read_file_range` on empty files**: returns `end_line: 0` when `total_lines == 0` and exposes `next_start_line` when the range is truncated.
- **`--ref` in local repositories**: clear error (`--ref solo se admite para repositorios remotos; para un checkout local use --changed-since <ref>`) instead of "remote source not allowed".
- **`omitted_truncated` in the report**: when the omitted file list exceeds 512 entries, the flag is set and a warning is emitted instead of truncating silently.
- **Memory-bounded `git diff`**: output is read by streaming with a `max_bytes + 64 KiB` cap; when exceeded, Git is terminated and the patch is marked as truncated, discarding the last line or incomplete path before redaction.
- **Project `include_patterns` do not reactivate `target/` or `node_modules/`**: `repocontext.toml` patterns that could include directories excluded by default are discarded; an explicit operator `--include` retains the bypass.
- **Git `stderr` drained to EOF**: commands with extensive output can no longer block or fail due to `EPIPE`; only the first 64 KiB is retained for the error message.
- **Secret redaction with code punctuation**: values such as `hunter2(super)api`, `abc<def>ghij`, `a::bcdefghij`, or `ab(cd)efghij` are no longer omitted because they contain `()`, `<>`, or `::`; only placeholders (`${...}`, `{{...}}`, `<UPPER>`, `$VAR`), types (`Option<String>`, `String`), and runtime reads (`env::var`, `os.getenv`, `get_password()`) are retained.
- **`Authorization` headers and Git state**: `Basic`, `Token`, and `NTLM` are redacted in addition to `Bearer`; `.git/**` is blocked for individual and batch reads.
- **Case-insensitive Windows paths**: `read`, `outline`, and MCP `read_filtered_file` accept absolute paths within the allowed root regardless of letter case (both in `C:\...` and `\\?\C:\...` form).
- **Root inference in `outline`**: resolves the root from the working directory or nearest ancestor containing `repocontext.toml`/`.git`, applying custom secret patterns without requiring `--root`.
- **Tokenizer label in CLI**: the summary (`exactos` vs `estimados`) uses the effective model (`report.model`) resolved after applying `repocontext.toml`.
- **`read_file_range` on empty files**: returns `end_line: 0` when `total_lines == 0` and exposes `next_start_line` when the range is truncated.

### Changed
- **Relevance-based selection before reading**: `pack` sorts candidates by path and language before allocating `max_total_bytes`, and limits reading to `2× max_tokens` estimated when there is a token budget. The output remains ordered by path.
- **Search, listing, and range reading** (`search_repository`, `list_repository_files`, `read_file_range` in `repocontext-core`; CLI commands `search`, `list`, `read-range`; MCP tools `search_repository`, `list_files`, `read_file_range`):
  - Literal or regex search with query, memory, result, and `max_total_bytes` limits, always with secret redaction.
  - Range reading limited to 5,000 lines per call with truncation reporting for pagination.
- **Structured JSON format** (`OutputFormat::Json`, `--format json` in the CLI and `format="json"` in MCP).
- **Token-split output** (`pack_repository_split_with_overrides` and CLI `pack --split-output <TOKENS>` / `--split-tokens <TOKENS>`): generates self-contained parts (`*.part01.*`, `*.part02.*`, ...) while respecting file boundaries.
- **Diff mode** (`changed_since` in `PackConfig`/`PackOverrides`, CLI `pack --changed-since <REF>`, and MCP `changed_since` parameter): packs modified, added, and untracked files with validation that prevents Git option injection.
- **Relevance budget**: when trimming with `--max-tokens`, prioritizes manifests/root README, entrypoints, and source code over tests, vendor, lockfiles, and minified files, while keeping the render in path order.
- **`structuredContent` in MCP**: the 7 structured tools (`pack_repository`, `get_project_tree`, `audit_context_tokens`, `extract_symbols_outline`, `search_repository`, `list_files`, `read_file_range`) return both readable `content` and typed `structuredContent`.
- **Deterministic output** (`--deterministic` in `pack`, `tree`, and `audit`; `deterministic` in MCP and `PackConfig`) by omitting `analyzed_at`.
- **Detailed omitted file report** (`report.omitted` with `path` and `reason`, including sensitive files discarded during the walk).
- **5 new Tree-sitter grammars** for AST compression and `outline`: **Go, Java, C#, C, and C++** (10 languages with real AST support in total).
- **Tree-sitter grammar for PHP** in AST compression and `outline`: `namespace`, `use`, interfaces, traits, enums with cases, constants, properties, constructors with promotion, and methods (11 languages with real AST support in total).
- **5 new Tree-sitter grammars** for AST compression and `outline`: **Ruby, Bash, Kotlin, Swift, and Scala** (16 languages with real AST support in total). Kotlin and Swift unify several constructs in `class_declaration`, so `kind` is derived from the keyword (`class`, `interface`, `enum`, `struct`, `extension`, `object`), and `= expr` expressions do not leave the `=` marker in the signature.
- **Submodule and LFS detection**: `.gitmodules` and Git LFS pointers (`version .../spec/v1` + `oid sha256:`) are detected during `pack`/`audit` and warned about in `report.warnings`; the actual content is not downloaded.
- **Improvements for AI agents (Antigravity, OpenCode, Claude Code)**:
  - **Line coordinates and members in `outline`/`compressed`**: each symbol includes a `[start-end]` range and structured `items` (`start_line`, `end_line`, `kind`, `depth`), retains struct/interface fields and enum variants, and corrects multiline arrow functions in JS/TS and `type_spec` in Go.
  - **New MCP and CLI tools**: `list_roots`, `read_files` (batch reading of up to 50 items), and `git_diff` / `repocontext diff` (redacted unified patches), as well as remote `source` + `revision` support in `read_filtered_file`, `read_file_range`, and `extract_symbols_outline`.
  - **MCP annotations and response efficiency**: all tools declare `readOnlyHint`/`idempotentHint`; `pack_repository` avoids duplicating `content` in `structuredContent` and reports `rendered_tokens`; `tool_structured` uses compact JSON; the default MCP limit changes to `20 000` tokens and `list_files` to `500`.
  - **Improved `search_repository`**: parallel scanning with `rayon`, `content` mode (with `context_lines` and `offset`), `files_with_matches`, and `count`, plus `--changed-since` in `tree`, `list`, `search`, and `audit`.
  - **Remote cache with TTL** (`REPOCONTEXT_REMOTE_CACHE_TTL_SECS`, 60 s by default) and exclusion of lockfiles by default (`include_lockfiles = false`, opt-in with `--include-lockfiles`).
- **`deny.toml` configuration** for license/advisory auditing with `cargo-deny`.
- **Security in `search_repository` and `SecretScanner`**: `search_repository` redacts each file *before* evaluating the search to prevent secret probing; `SecretScanner` supports escaped quotes (`\"`) and avoids false positives on type annotations and code calls (`Option<String>`, `env::var(...)`).
- **Multi-root MCP and paths in `outline`**: `--allow-root` preserves the operator-specified order, rejects relative paths that are ambiguous between roots, exposes `repocontext://roots`, and makes paths relative in `extract_symbols_outline`.
- **Git paths and walker**: `changed_files_since` uses `-c core.quotepath=false -z`, patterns ending in `/` or existing directory names are expanded to `dir/**`, and `build`/`dist` are no longer omitted within subdirectories when they are not ignored or at the root.
- **`.repocontextignore`** now uses the `ignore::gitignore::GitignoreBuilder` engine, supporting full gitignore syntax (negations `!`, subdirectory patterns, anchored `/path`, and directory rules) with safety limits of 64 KiB and 512 rules.
- **Honest heuristic compression**: for languages without a Tree-sitter grammar, the header explicitly states that bodies are not guaranteed to be omitted and excludes qualified calls (e.g. `System.out.println(...)`).
- **Privacy of the `source` field**: local repositories are reported as a path relative to the working directory or `./<name>`, without exposing absolute paths or usernames.
- **`.env` templates**: `.env.example`, `.env.sample`, `.env.template`, and `.env.dist` are included by default; actual `.env` files and environment variants remain blocked.

## [0.1.0] - 2026-12-06

### Added
- `repocontext-core` engine with XML/Markdown/Text packing, AST compression (Rust, Python, JS, TS, TSX), secret redaction, token auditing (tiktoken BPE + estimation), remote Git support over HTTPS/SSH with a mirror cache, and an MCP `stdio` server.

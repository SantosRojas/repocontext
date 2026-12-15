//! Ready-to-copy recipes for humans and agents.
//!
//! The same content backs `repocontext guide` (human-readable text or JSON)
//! and the per-command examples shown in `--help`.

use serde_json::{Value, json};

/// One practical recipe: a goal plus the commands that achieve it.
pub struct Recipe {
    pub id: &'static str,
    pub title: &'static str,
    pub goal: &'static str,
    pub commands: &'static [&'static str],
    pub notes: &'static [&'static str],
}

/// Recipes shown by `repocontext guide`, ordered by likely intent.
pub const RECIPES: &[Recipe] = &[
    Recipe {
        id: "llm-context",
        title: "Give an LLM the repository as context",
        goal: "Produce one redacted, budgeted document you can paste into a chat or an agent.",
        commands: &[
            "repocontext pack . --format md --output context.md",
            "repocontext pack . --max-tokens 50000 --format md --output context.md",
            "repocontext pack . --focus \"authentication\" --semantic --format md --output context.md",
        ],
        notes: &[
            "Secrets are redacted by default; never use --no-redact when the output leaves your machine.",
            "Add --deterministic to get byte-identical output for the same input.",
            "--semantic downloads a ~90 MB embedding model on first use and reranks files by relevance.",
        ],
    },
    Recipe {
        id: "agent-mcp",
        title: "Serve an AI agent over MCP",
        goal: "Expose the repository to Claude Code, OpenCode or any MCP client over stdio.",
        commands: &[
            "repocontext mcp --allow-root . --max-tokens 30000",
            "claude mcp add --transport stdio repocontext -- repocontext mcp --allow-root .",
        ],
        notes: &[
            "Only directories passed with --allow-root are reachable (defaults to the current directory).",
            "stdout carries JSON-RPC only; diagnostics go to stderr.",
            "Every tool is read-only and returns redacted content.",
        ],
    },
    Recipe {
        id: "find-code",
        title: "Find where something is implemented",
        goal: "Locate code with a literal or regular expression search and read the matching lines.",
        commands: &[
            "repocontext search . \"payment gateway\" -C 2",
            "repocontext search . \"fn\\s+handle_\" --regex -l",
            "repocontext search . \"token\" --use-index -C 1",
        ],
        notes: &[
            "search always prints JSON, ready to parse by an agent.",
            "--use-index reuses a local inverted index; it only helps literal queries of 3+ characters.",
            "Add --max-scanned-bytes or --timeout-ms to bound the scan in large repositories.",
        ],
    },
    Recipe {
        id: "understand-repo",
        title: "Understand an unfamiliar repository",
        goal: "Get the structure, the cost profile and the symbols before reading any content.",
        commands: &[
            "repocontext tree . --json",
            "repocontext audit . --format table",
            "repocontext list . --limit 200 --json",
            "repocontext outline . src/lib.rs",
        ],
        notes: &[
            "tree shows the filtered structure without file contents.",
            "audit reports token cost per file and language, which is the fastest way to cut the budget.",
            "outline extracts signatures with line ranges in 16 languages.",
        ],
    },
    Recipe {
        id: "read-precisely",
        title: "Read only the lines you need",
        goal: "Avoid paying for whole files when a range or a single file is enough.",
        commands: &[
            "repocontext read . src/lib.rs",
            "repocontext read-range . src/lib.rs --start-line 40 --end-line 80",
        ],
        notes: &[
            "read and read-range print JSON and reject binary, oversized or sensitive files.",
            "read-range caps at 5000 lines and reports next_start_line when the range was truncated.",
        ],
    },
    Recipe {
        id: "review-changes",
        title: "Review pending changes",
        goal: "Inspect what changed against a base ref without reviewing the whole repository.",
        commands: &[
            "repocontext diff . --base origin/main",
            "repocontext tree . --changed-since origin/main --json",
            "repocontext pack . --changed-since origin/main --format md --output changes.md",
        ],
        notes: &[
            "diff prints a redacted unified patch and reports added, modified, deleted and untracked files.",
            "--changed-since includes untracked files and supports --find-renames.",
        ],
    },
    Recipe {
        id: "control-cost",
        title: "Control cost, focus and safety",
        goal: "Keep the context small, relevant and inside the project rules.",
        commands: &[
            "repocontext init .",
            "repocontext pack . --max-tokens 20000 --max-rendered-tokens 30000",
            "repocontext pack . --include \"**/*.rs\" --exclude \"**/vendor/**\"",
        ],
        notes: &[
            "repocontext.toml can only tighten limits; it cannot raise them nor enable --semantic.",
            "Use --fail-over-budget to turn a budget overflow into an error instead of a warning.",
            "Lockfiles are excluded by default; add --include-lockfiles when you need them.",
        ],
    },
    Recipe {
        id: "remote-repo",
        title: "Work with a remote repository",
        goal: "Analyze a GitHub or GitLab repository without cloning it by hand.",
        commands: &[
            "repocontext pack https://github.com/owner/repo.git --ref main --format md",
            "repocontext tree git@github.com:owner/repo.git --ref v1.0.0 --json",
        ],
        notes: &[
            "Only HTTPS and SSH URLs are accepted; never embed credentials in the URL.",
            "Private or internal hosts need REPOCONTEXT_ALLOWED_REMOTE_HOSTS with an exact host match.",
            "Remote mirrors are cached locally and reused until the TTL expires.",
        ],
    },
    Recipe {
        id: "caches",
        title: "Inspect and clean local caches",
        goal: "See how much disk the Git mirrors and the embedding cache use.",
        commands: &[
            "repocontext cache info",
            "repocontext cache gc",
            "repocontext cache clean",
        ],
        notes: &[
            "cache info reports sizes and quotas; --json prints the same data for scripts.",
            "cache gc evicts least-recently-used entries; cache clean removes everything cached.",
            "Quotas: REPOCONTEXT_GIT_CACHE_MAX_BYTES and REPOCONTEXT_EMBEDDINGS_MAX_BYTES.",
        ],
    },
];

/// Commands that print machine-readable JSON, and how to request it.
pub const JSON_OUTPUTS: &[(&str, &str)] = &[
    ("search", "always JSON"),
    ("outline", "always JSON"),
    ("read", "always JSON"),
    ("read-range", "always JSON"),
    ("tree", "--json"),
    ("list", "--json"),
    ("diff", "--json"),
    ("audit", "--format json or --json"),
    ("pack", "--format json or --json"),
    ("cache info", "--json"),
    ("guide", "--json"),
];

/// Client snippets for connecting MCP clients to this server.
pub const MCP_CLIENT_SNIPPETS: &[(&str, &[&str])] = &[
    (
        "Claude Code",
        &[
            "claude mcp add --transport stdio repocontext -- repocontext mcp --allow-root .",
            "claude mcp list",
        ],
    ),
    (
        "OpenCode",
        &[
            r#"add to opencode.json: { "mcp": { "servers": { "repocontext": { "type": "local", "command": ["repocontext", "mcp", "--allow-root", "."] } } } }"#,
        ],
    ),
];

/// Quick start block appended to the root `--help` output.
pub const QUICK_START: &str = r#"QUICK START
  Give an LLM the whole repository, budgeted and redacted:
    repocontext pack . --format md --output context.md

  Find code without reading the whole repository (prints JSON):
    repocontext search . "payment gateway" -C 2

  Inspect the structure without file contents:
    repocontext tree . --json

  List the symbols of one file:
    repocontext outline src/lib.rs

  Review pending changes against a base ref:
    repocontext diff . --base origin/main

  Serve an AI agent over MCP (Claude Code, OpenCode, ...):
    repocontext mcp --allow-root . --max-tokens 30000

  See every recipe with copy-paste commands:
    repocontext guide

MACHINE OUTPUT
  search, outline, read and read-range always print JSON.
  tree, list, diff, audit, pack and cache info accept --json.
  The full document goes to stdout; summaries and warnings go to stderr."#;

/// Examples shown in `pack --help`.
pub const PACK_EXAMPLES: &str = r#"EXAMPLES
  # Markdown context for an LLM, written to a file
  repocontext pack . --format md --output context.md

  # Stay inside a token budget (content only) and print to stdout
  repocontext pack . --max-tokens 50000 --format md

  # Machine-readable result (report + content)
  repocontext pack . --json

  # Rank files by meaning, not only by path
  repocontext pack . --focus "authentication and sessions" --semantic

  # Only Rust sources, without vendored code
  repocontext pack . --include "**/*.rs" --exclude "**/vendor/**"

  # AST skeletons instead of full bodies
  repocontext pack . --mode compressed --format md

  # Preview which files would be selected and their token costs (no document generated)
  repocontext pack . --max-tokens 50000 --dry-run

  # Same preview with selection reasons (heuristic rank, semantic score, etc.)
  repocontext pack . --max-tokens 50000 --dry-run --explain --json"#;

/// Examples shown in `tree --help`.
pub const TREE_EXAMPLES: &str = r#"EXAMPLES
  # Plain text tree
  repocontext tree .

  # JSON tree with statistics
  repocontext tree . --json

  # Only files changed since a base ref
  repocontext tree . --changed-since origin/main --json"#;

/// Examples shown in `audit --help`.
pub const AUDIT_EXAMPLES: &str = r#"EXAMPLES
  # Token cost per file and language
  repocontext audit . --format table

  # Machine-readable report
  repocontext audit . --json"#;

/// Examples shown in `search --help`.
pub const SEARCH_EXAMPLES: &str = r#"EXAMPLES
  # Literal search with context lines (JSON output)
  repocontext search . "PaymentService" -C 2

  # Regular expression, only the matching files
  repocontext search . "fn\s+\w+_async" --regex -l

  # Counts per file
  repocontext search . "TODO" --count

  # Reuse the persistent local index (literal queries of 3+ characters)
  repocontext search . "token" --use-index"#;

/// Examples shown in `list --help`.
pub const LIST_EXAMPLES: &str = r#"EXAMPLES
  # One path per line
  repocontext list .

  # JSON with sizes and languages
  repocontext list . --json --limit 200"#;

/// Examples shown in `outline --help`.
pub const OUTLINE_EXAMPLES: &str = r#"EXAMPLES
  # Symbols of one file (JSON output)
  repocontext outline src/lib.rs

  # Symbols of a whole directory
  repocontext outline src

  # Explicit repository root
  repocontext outline src/lib.rs --root ."#;

/// Examples shown in `read --help`.
pub const READ_EXAMPLES: &str = r#"EXAMPLES
  # Read one file (JSON output, secrets redacted)
  repocontext read . src/lib.rs

  # Root inferred from file path (cwd or nearest .git/repocontext.toml)
  repocontext read src/lib.rs"#;

/// Examples shown in `read-range --help`.
pub const READ_RANGE_EXAMPLES: &str = r#"EXAMPLES
  # Read lines 40 to 80 (JSON output)
  repocontext read-range . src/lib.rs --start-line 40 --end-line 80

  # Root inferred from file path
  repocontext read-range src/lib.rs --start-line 40 --end-line 80"#;

/// Examples shown in `diff --help`.
pub const DIFF_EXAMPLES: &str = r#"EXAMPLES
  # Uncommitted changes against HEAD
  repocontext diff .

  # Changes against a base ref, as JSON
  repocontext diff . --base origin/main --json"#;

/// Examples shown in `cache --help`.
pub const CACHE_EXAMPLES: &str = r#"EXAMPLES
  # Sizes, counts and quotas
  repocontext cache info

  # Same data as JSON
  repocontext cache info --json

  # Evict least-recently-used entries, or remove everything
  repocontext cache gc
  repocontext cache clean"#;

/// Examples shown in `doctor --help`.
pub const DOCTOR_EXAMPLES: &str = r#"EXAMPLES
  # Run all diagnostics (human-readable)
  repocontext doctor

  # Machine-readable diagnostics for agents
  repocontext doctor --json"#;

/// Examples shown in `mcp --help`.
pub const MCP_EXAMPLES: &str = r#"EXAMPLES
  # Serve the current directory over stdio
  repocontext mcp --allow-root .

  # Serve several roots and cap each pack response
  repocontext mcp --allow-root . --allow-root ../shared --max-tokens 30000"#;

/// Examples shown in `init --help`.
pub const INIT_EXAMPLES: &str = r#"EXAMPLES
  # Create repocontext.toml in the current directory
  repocontext init

  # Create it somewhere else
  repocontext init ./my-project"#;

/// Examples shown in `guide --help`.
pub const GUIDE_EXAMPLES: &str = r#"EXAMPLES
  # Human-readable recipes
  repocontext guide

  # Machine-readable recipes for agents
  repocontext guide --json"#;

/// Renders the full guide as plain text.
pub fn render_text() -> String {
    let mut out = String::new();
    out.push_str("repocontext guide\n");
    out.push_str("==================\n\n");
    out.push_str(
        "Copy-paste recipes for the most common tasks. Every command works on a local directory\n\
         or a remote Git URL (HTTPS/SSH).\n\n",
    );

    for recipe in RECIPES {
        out.push_str(&format!("{}\n", recipe.title));
        out.push_str(&format!("{}\n", "-".repeat(recipe.title.chars().count())));
        out.push_str(&format!("{}\n\n", recipe.goal));
        for command in recipe.commands {
            out.push_str(&format!("  {command}\n"));
        }
        out.push('\n');
        for note in recipe.notes {
            out.push_str(&format!("  note: {note}\n"));
        }
        out.push('\n');
    }

    out.push_str("Machine-readable output\n");
    out.push_str("-----------------------\n");
    for (command, flag) in JSON_OUTPUTS {
        out.push_str(&format!("  {command:<12} {flag}\n"));
    }

    out.push_str("\nMCP clients\n");
    out.push_str("------------\n");
    for (client, commands) in MCP_CLIENT_SNIPPETS {
        out.push_str(&format!("  {client}:\n"));
        for command in *commands {
            out.push_str(&format!("    {command}\n"));
        }
    }

    out.push_str(
        "\nSecrets are redacted by default, sensitive files are excluded and every command accepts\n\
         the common filters --include/--exclude, --max-files and --max-total-bytes.\n",
    );
    out
}

/// Renders the guide as JSON for agents and scripts.
pub fn render_json() -> Value {
    let recipes: Vec<Value> = RECIPES
        .iter()
        .map(|recipe| {
            json!({
                "id": recipe.id,
                "title": recipe.title,
                "goal": recipe.goal,
                "commands": recipe.commands,
                "notes": recipe.notes,
            })
        })
        .collect();
    let json_outputs: Vec<Value> = JSON_OUTPUTS
        .iter()
        .map(|(command, flag)| json!({ "command": command, "json_flag": flag }))
        .collect();
    let mcp_clients: Vec<Value> = MCP_CLIENT_SNIPPETS
        .iter()
        .map(|(client, commands)| json!({ "client": client, "commands": commands }))
        .collect();
    json!({
        "recipes": recipes,
        "json_outputs": json_outputs,
        "mcp_clients": mcp_clients,
    })
}

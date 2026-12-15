use std::{fs, process::Command};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_repocontext"))
}

fn bin_in(dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_repocontext"));
    cmd.current_dir(dir);
    cmd
}

#[test]
fn cli_pack_tree_audit_outline_read_init_work_end_to_end() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(
        repo.path().join("src/lib.rs"),
        "pub struct Engine;\nimpl Engine {\n    pub fn start(&self) -> bool {\n        let api_key = \"super-secret-cli-value\";\n        !api_key.is_empty()\n    }\n}\n",
    )
    .unwrap();
    fs::write(repo.path().join(".env"), "DB_PASS=never-leak-me\n").unwrap();

    // init
    let init_out = bin_in(repo.path())
        .args(["init"])
        .arg(".")
        .output()
        .unwrap();
    assert!(init_out.status.success(), "{:?}", init_out);
    assert!(repo.path().join("repocontext.toml").exists());

    // Second init must refuse to overwrite
    let init_again = bin_in(repo.path())
        .args(["init"])
        .arg(".")
        .output()
        .unwrap();
    assert!(!init_again.status.success());

    // pack to file in markdown mode with --quiet
    let out_file = repo.path().join("packed.md");
    let pack_out = bin_in(repo.path())
        .arg("pack")
        .arg(".")
        .args([
            "--format",
            "md",
            "--mode",
            "full",
            "--exclude",
            "repocontext.toml",
            "--quiet",
            "--output",
        ])
        .arg(&out_file)
        .output()
        .unwrap();
    assert!(pack_out.status.success(), "{:?}", pack_out);
    assert!(pack_out.stderr.is_empty());
    let packed = fs::read_to_string(&out_file).unwrap();
    assert!(packed.contains("```rust\n"));
    assert!(packed.contains("[REDACTED:SECRET]"));
    assert!(!packed.contains("super-secret-cli-value"));
    assert!(!packed.contains("never-leak-me"));

    // tree --json
    let tree_out = bin_in(repo.path())
        .arg("tree")
        .arg(".")
        .args([
            "--json",
            "--exclude",
            "packed.md",
            "--exclude",
            "repocontext.toml",
        ])
        .output()
        .unwrap();
    assert!(tree_out.status.success(), "{:?}", tree_out);
    let tree_json: serde_json::Value = serde_json::from_slice(&tree_out.stdout).unwrap();
    assert_eq!(tree_json["file_count"], 1);

    // audit --format table
    let audit_out = bin_in(repo.path())
        .arg("audit")
        .arg(".")
        .args([
            "--format",
            "table",
            "--exclude",
            "packed.md",
            "--exclude",
            "repocontext.toml",
        ])
        .output()
        .unwrap();
    assert!(audit_out.status.success(), "{:?}", audit_out);
    let audit_text = String::from_utf8_lossy(&audit_out.stdout);
    assert!(audit_text.contains("Rust"));
    assert!(audit_text.contains("src/lib.rs"));

    // outline
    let outline_out = bin_in(repo.path())
        .arg("outline")
        .arg("src/lib.rs")
        .output()
        .unwrap();
    assert!(outline_out.status.success(), "{:?}", outline_out);
    let outline_json: serde_json::Value = serde_json::from_slice(&outline_out.stdout).unwrap();
    assert_eq!(outline_json["parser_used"], true);
    assert_eq!(outline_json["path"], "src/lib.rs");
    assert!(!outline_json["items"].as_array().unwrap().is_empty());

    // read redacts secrets by default (root inferred from file path)
    let read_out = bin_in(repo.path())
        .arg("read")
        .arg("src/lib.rs")
        .output()
        .unwrap();
    assert!(read_out.status.success(), "{:?}", read_out);
    let read_text = String::from_utf8_lossy(&read_out.stdout);
    assert!(read_text.contains("[REDACTED:SECRET]"));
    assert!(!read_text.contains("super-secret-cli-value"));

    // cache info
    let cache_out = bin_in(repo.path())
        .args(["cache", "info"])
        .output()
        .unwrap();
    assert!(cache_out.status.success(), "{:?}", cache_out);
    assert!(String::from_utf8_lossy(&cache_out.stdout).contains("Cache dir:"));
}

#[test]
fn cli_search_list_and_read_range_return_structured_output() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(
        repo.path().join("src/lib.rs"),
        "pub fn start() {\n    let api_key = \"super-secret-cli-value\";\n    println!(\"started\");\n}\n",
    )
    .unwrap();
    fs::write(repo.path().join("notes.txt"), "hello world\nsecond line\n").unwrap();

    let search_out = bin_in(repo.path())
        .arg("search")
        .arg(".")
        .args(["START"])
        .output()
        .unwrap();
    assert!(search_out.status.success(), "{:?}", search_out);
    let search_json: serde_json::Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert_eq!(search_json["matches"][0]["path"], "src/lib.rs");
    assert_eq!(search_json["matches"][0]["line"], 1);
    assert_eq!(search_json["case_sensitive"], false);

    // Local persistent search index prefilter works through the CLI.
    let indexed_out = bin_in(repo.path())
        .arg("search")
        .arg(".")
        .args(["START", "--use-index"])
        .output()
        .unwrap();
    assert!(indexed_out.status.success(), "{:?}", indexed_out);
    let indexed_json: serde_json::Value = serde_json::from_slice(&indexed_out.stdout).unwrap();
    assert_eq!(indexed_json["matches"][0]["path"], "src/lib.rs");
    assert_eq!(indexed_json["index_prefiltered"], true);
    assert!(repo.path().join(".repocontext.search-index").exists());

    // Cross-session cache index path also prefiltered with an isolated cache dir.
    let cache = tempfile::tempdir().unwrap();
    let cross_out = bin_in(repo.path())
        .arg("search")
        .arg(".")
        .args(["START", "--use-cross-session-index"])
        .env("LOCALAPPDATA", cache.path())
        .env("XDG_CACHE_HOME", cache.path())
        .output()
        .unwrap();
    assert!(cross_out.status.success(), "{:?}", cross_out);
    let cross_json: serde_json::Value = serde_json::from_slice(&cross_out.stdout).unwrap();
    assert_eq!(cross_json["matches"][0]["path"], "src/lib.rs");
    assert_eq!(cross_json["index_prefiltered"], true);

    let list_out = bin_in(repo.path())
        .arg("list")
        .arg(".")
        .args(["--json", "--limit", "1"])
        .output()
        .unwrap();
    assert!(list_out.status.success(), "{:?}", list_out);
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["files"].as_array().unwrap().len(), 1);
    assert_eq!(list_json["truncated"], true);

    let range_out = bin_in(repo.path())
        .arg("read-range")
        .arg("notes.txt")
        .args(["--start-line", "2", "--end-line", "2"])
        .output()
        .unwrap();
    assert!(range_out.status.success(), "{:?}", range_out);
    let range_json: serde_json::Value = serde_json::from_slice(&range_out.stdout).unwrap();
    assert_eq!(range_json["path"], "notes.txt");
    assert_eq!(range_json["content"], "second line");
    assert_eq!(range_json["total_lines"], 2);
}

#[test]
fn cli_pack_supports_json_split_output_and_changed_since() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("a.txt"), "alpha ".repeat(40)).unwrap();
    fs::write(repo.path().join("b.txt"), "beta ".repeat(40)).unwrap();

    // JSON format to stdout
    let json_out = bin_in(repo.path())
        .arg("pack")
        .arg(".")
        .args(["--format", "json", "--deterministic", "--quiet"])
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{:?}", json_out);
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["report"]["included_files"], 2);
    assert_eq!(parsed["metadata"]["analyzed_at"], "");
    assert_eq!(parsed["files"].as_array().unwrap().len(), 2);

    // Split output into parts
    let out_dir = tempfile::tempdir().unwrap();
    let base = out_dir.path().join("bundle.json");
    let split_out = bin_in(repo.path())
        .arg("pack")
        .arg(".")
        .args([
            "--format",
            "json",
            "--deterministic",
            "--split-output",
            "60",
            "--quiet",
            "--output",
        ])
        .arg(&base)
        .output()
        .unwrap();
    assert!(split_out.status.success(), "{:?}", split_out);
    let part1 = out_dir.path().join("bundle.part01.json");
    let part2 = out_dir.path().join("bundle.part02.json");
    assert!(part1.exists());
    assert!(part2.exists());
    let p1: serde_json::Value = serde_json::from_str(&fs::read_to_string(&part1).unwrap()).unwrap();
    let p2: serde_json::Value = serde_json::from_str(&fs::read_to_string(&part2).unwrap()).unwrap();
    assert_eq!(p1["files"][0]["path"], "a.txt");
    assert_eq!(p2["files"][0]["path"], "b.txt");

    // --changed-since HEAD in a git repo
    let git = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(repo.path())
            .args(args)
            .output()
            .unwrap();
        assert!(status.status.success(), "{:?}", status);
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.test"]);
    git(&["config", "user.name", "test"]);
    git(&["add", "-A"]);
    git(&["commit", "-qm", "initial"]);

    fs::write(repo.path().join("b.txt"), "beta updated\n").unwrap();
    fs::write(repo.path().join("c.txt"), "brand new untracked\n").unwrap();

    let diff_out = bin_in(repo.path())
        .arg("pack")
        .arg(".")
        .args([
            "--changed-since",
            "HEAD",
            "--format",
            "json",
            "--no-tree",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(diff_out.status.success(), "{:?}", diff_out);
    let diff_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    let paths: Vec<&str> = diff_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    let mut expected = vec!["b.txt", "c.txt"];
    expected.sort();
    let mut actual = paths.clone();
    actual.sort();
    assert_eq!(actual, expected);

    // diff command redacts secrets and reports changed files
    fs::write(
        repo.path().join("b.txt"),
        "api_key = \"cli-diff-secret-value-99\"\n",
    )
    .unwrap();
    let diff_cmd_out = bin()
        .arg("diff")
        .arg(repo.path())
        .args(["--json", "--deterministic"])
        .output()
        .unwrap();
    assert!(diff_cmd_out.status.success(), "{:?}", diff_cmd_out);
    let diff_cmd_json: serde_json::Value = serde_json::from_slice(&diff_cmd_out.stdout).unwrap();
    assert_eq!(diff_cmd_json["redacted"], true);
    let patch_text = diff_cmd_json["patch"].as_str().unwrap();
    assert!(patch_text.contains("[REDACTED:SECRET]"));
    assert!(!patch_text.contains("cli-diff-secret-value-99"));
}

#[test]
fn cli_explicit_mode_full_overrides_project_compressed_mode() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("repocontext.toml"),
        "[pack]\nmode = \"compressed\"\nexclude_patterns = [\"repocontext.toml\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("main.rs"),
        "fn main() { let full_body_marker = 12345; }\n",
    )
    .unwrap();

    // Without --mode, repocontext.toml's compressed mode applies
    let default_out = bin()
        .arg("pack")
        .arg(repo.path())
        .args(["--quiet", "--no-tree"])
        .output()
        .unwrap();
    assert!(default_out.status.success(), "{:?}", default_out);
    let default_text = String::from_utf8_lossy(&default_out.stdout);
    assert!(!default_text.contains("full_body_marker"));

    // Explicit --mode full must override repocontext.toml
    let full_out = bin()
        .arg("pack")
        .arg(repo.path())
        .args(["--mode", "full", "--quiet", "--no-tree"])
        .output()
        .unwrap();
    assert!(full_out.status.success(), "{:?}", full_out);
    let full_text = String::from_utf8_lossy(&full_out.stdout);
    assert!(full_text.contains("full_body_marker"));
}

#[test]
fn pack_rejects_ref_for_local_repository_with_actionable_error() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("a.txt"), "x").unwrap();

    let output = bin()
        .arg("pack")
        .arg(repo.path())
        .args(["--ref", "main"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("repositorios remotos"), "{stderr}");
    assert!(stderr.contains("--changed-since"), "{stderr}");
    assert!(!stderr.contains("origen remoto no permitido"), "{stderr}");
}

#[test]
fn cache_info_reports_quota_and_gc_is_safe_on_empty_cache() {
    // Redirect the cache into a tempdir so the test never touches the user cache.
    let cache = tempfile::tempdir().unwrap();

    let embeddings = cache.path().join("embeddings");
    let git_cache = cache.path().join("git-mirrors");

    // Use JSON output to avoid Windows dirs::cache_dir() not respecting env vars.
    let info = bin()
        .args(["cache", "info", "--json"])
        .env("LOCALAPPDATA", cache.path())
        .env("XDG_CACHE_HOME", cache.path())
        .env("REPOCONTEXT_EMBEDDINGS_DIR", &embeddings)
        .env("REPOCONTEXT_GIT_CACHE_DIR", &git_cache)
        .output()
        .unwrap();
    assert!(info.status.success(), "{info:?}");
    let json: serde_json::Value = serde_json::from_slice(&info.stdout).unwrap();
    assert_eq!(json["git"]["mirror_count"], 0);
    assert_eq!(json["git"]["total_bytes"], 0);
    assert_eq!(json["embeddings"]["repo_count"], 0);
    assert_eq!(json["embeddings"]["total_bytes"], 0);
    assert_eq!(json["embeddings"]["model_assets_bytes"], 0);

    let gc = bin()
        .args(["cache", "gc"])
        .env("LOCALAPPDATA", cache.path())
        .env("XDG_CACHE_HOME", cache.path())
        .env("REPOCONTEXT_EMBEDDINGS_DIR", &embeddings)
        .env("REPOCONTEXT_GIT_CACHE_DIR", &git_cache)
        .output()
        .unwrap();
    assert!(gc.status.success(), "{gc:?}");
    let text = String::from_utf8_lossy(&gc.stdout);
    assert!(text.contains("quota"), "{text}");
    assert!(text.contains("0.00 MiB freed"), "{text}");
    assert!(text.contains("Embeddings trimmed"), "{text}");
}

#[test]
fn cli_help_and_guide_explain_practical_usage() {
    // The root help carries a quick start and points to the guide.
    let help_out = bin().arg("--help").output().unwrap();
    assert!(help_out.status.success(), "{help_out:?}");
    let help = String::from_utf8_lossy(&help_out.stdout);
    assert!(help.contains("QUICK START"), "{help}");
    assert!(help.contains("repocontext guide"), "{help}");
    assert!(help.contains("MACHINE OUTPUT"), "{help}");

    // The guide command prints copy-paste recipes.
    let guide_out = bin().arg("guide").output().unwrap();
    assert!(guide_out.status.success(), "{guide_out:?}");
    let guide = String::from_utf8_lossy(&guide_out.stdout);
    assert!(guide.contains("repocontext pack . --format md"), "{guide}");
    assert!(guide.contains("repocontext mcp --allow-root ."), "{guide}");
    assert!(guide.contains("Machine-readable output"), "{guide}");

    // The same guide is available as JSON for agents.
    let guide_json_out = bin().args(["guide", "--json"]).output().unwrap();
    assert!(guide_json_out.status.success(), "{guide_json_out:?}");
    let guide_json: serde_json::Value = serde_json::from_slice(&guide_json_out.stdout).unwrap();
    let recipes = guide_json["recipes"].as_array().unwrap();
    assert!(recipes.len() >= 8, "{guide_json}");
    assert!(recipes.iter().any(|r| r["id"] == "llm-context"));
    assert!(recipes.iter().any(|r| r["id"] == "agent-mcp"));
    assert!(guide_json["json_outputs"].as_array().unwrap().len() >= 8);
}

#[test]
fn cli_json_flags_are_unified_across_commands() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("main.rs"), "fn main() {}\n").unwrap();

    // pack --json
    let pack_out = bin()
        .arg("pack")
        .arg(repo.path())
        .args(["--json", "--quiet"])
        .output()
        .unwrap();
    assert!(pack_out.status.success(), "{pack_out:?}");
    let pack_json: serde_json::Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    assert_eq!(pack_json["report"]["included_files"], 1);
    assert!(
        pack_json["files"][0]["content"]
            .as_str()
            .unwrap()
            .contains("fn main")
    );

    // audit --json
    let audit_out = bin()
        .arg("audit")
        .arg(repo.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(audit_out.status.success(), "{audit_out:?}");
    let audit_json: serde_json::Value = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(audit_json["totals"]["included_files"], 1);

    // cache info --json
    let cache = tempfile::tempdir().unwrap();
    let cache_out = bin()
        .args(["cache", "info", "--json"])
        .env("LOCALAPPDATA", cache.path())
        .env("XDG_CACHE_HOME", cache.path())
        .output()
        .unwrap();
    assert!(cache_out.status.success(), "{cache_out:?}");
    let cache_json: serde_json::Value = serde_json::from_slice(&cache_out.stdout).unwrap();
    assert!(cache_json["git"]["quota_bytes"].as_u64().is_some());
    assert!(cache_json["embeddings"]["quota_bytes"].as_u64().is_some());

    // --json and an explicit --format are mutually exclusive.
    let conflict = bin()
        .arg("pack")
        .arg(repo.path())
        .args(["--json", "--format", "md"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
}

#[test]
fn cli_split_by_rendered_and_fail_over_budget() {
    let repo = tempfile::tempdir().unwrap();
    for name in ["a.rs", "b.rs", "c.rs"] {
        fs::write(repo.path().join(name), "fn main() {}\n".repeat(10)).unwrap();
    }

    let out_dir = tempfile::tempdir().unwrap();
    let base = out_dir.path().join("bundle.json");
    let out = bin()
        .arg("pack")
        .arg(repo.path())
        .args([
            "--format",
            "json",
            "--deterministic",
            "--split-output",
            "80",
            "--split-by",
            "rendered",
            "--quiet",
            "--output",
        ])
        .arg(&base)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out_dir.path().join("bundle.part01.json").exists());

    let fail = bin()
        .arg("pack")
        .arg(repo.path())
        .args([
            "--format",
            "json",
            "--no-tree",
            "--max-rendered-tokens",
            "5",
            "--fail-over-budget",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(!fail.status.success());
    let stderr = String::from_utf8_lossy(&fail.stderr);
    assert!(stderr.contains("max_rendered_tokens"), "{stderr}");
}

#[test]
fn cli_search_reports_scan_limits_in_json() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("a.txt"), "noise ".repeat(100)).unwrap();
    fs::write(repo.path().join("b.txt"), "needle\n").unwrap();

    let output = bin()
        .arg("search")
        .arg(repo.path())
        .arg("needle")
        .args(["--max-scanned-bytes", "1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["scan_limited"], true);
    assert_eq!(parsed["bytes_scanned"], 0);
    assert_eq!(parsed["matches"].as_array().unwrap().len(), 0);
}

#[test]
fn cli_tree_semantic_failure_falls_back_with_warning() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("auth.rs"), "pub fn verify_password() {}\n").unwrap();
    let cache_blocker = tempfile::NamedTempFile::new().unwrap();

    let output = bin()
        .arg("tree")
        .arg(repo.path())
        .args(["--semantic", "--json"])
        .env("REPOCONTEXT_EMBEDDINGS_DIR", cache_blocker.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["file_count"], 1);
    let warnings = parsed["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| warning
            .as_str()
            .unwrap()
            .contains("reranking semántico falló")),
        "{warnings:?}"
    );
}

#[test]
fn cli_pack_semantic_failure_falls_back_with_report_warning() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("auth.rs"),
        "pub fn verify_password(password: &str) -> bool { password == \"secret\" }\n",
    )
    .unwrap();
    // Pointing the embedding cache at a regular file makes model loading fail immediately,
    // without touching the network or the user cache.
    let cache_blocker = tempfile::NamedTempFile::new().unwrap();

    let output = bin()
        .arg("pack")
        .arg(repo.path())
        .args([
            "--semantic",
            "--format",
            "json",
            "--deterministic",
            "--quiet",
        ])
        .env("REPOCONTEXT_EMBEDDINGS_DIR", cache_blocker.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["report"]["included_files"], 1);
    let warnings = parsed["report"]["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|warning| warning
            .as_str()
            .unwrap()
            .contains("reranking semántico falló")),
        "{warnings:?}"
    );
}

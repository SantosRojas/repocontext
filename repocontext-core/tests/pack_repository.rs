use std::fs;

use repocontext_core::{
    OutputFormat, PackConfig, PackMode, PackOverrides, audit_repository, get_project_tree,
    pack_repository, pack_repository_with_overrides,
};

#[test]
fn local_pack_obeys_gitignore_secret_exclusions_and_redaction() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(repo.path().join(".gitignore"), "ignored.txt\n").unwrap();
    fs::write(repo.path().join("ignored.txt"), "must not be included").unwrap();
    fs::write(repo.path().join(".env"), "TOKEN=do-not-include").unwrap();
    fs::write(
        repo.path().join("src/main.rs"),
        "fn main() { let api_key = \"do-not-leak-this-value\"; }\n",
    )
    .unwrap();

    let result =
        pack_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert!(result.content.contains("src/main.rs"));
    assert!(!result.content.contains("must not be included"));
    assert!(!result.content.contains("do-not-include"));
    assert!(!result.content.contains("do-not-leak-this-value"));
    assert!(result.content.contains("[REDACTED:SECRET]"));
    assert_eq!(result.report.included_files, 2); // .gitignore and src/main.rs
    assert_eq!(result.report.redacted_files, 1);
}

#[test]
fn project_include_patterns_cannot_reenable_build_dirs() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::create_dir_all(repo.path().join("target/debug")).unwrap();
    fs::create_dir_all(repo.path().join("node_modules/pkg")).unwrap();
    fs::write(repo.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        repo.path().join("target/debug/artifact.rs"),
        "pub fn artifact() {}\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("node_modules/pkg/index.js"),
        "module.exports = 1;\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("repocontext.toml"),
        "[pack]\ninclude_patterns = [\"**/*\"]\nexclude_patterns = [\"repocontext.toml\"]\n",
    )
    .unwrap();

    let project =
        pack_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert!(project.content.contains("src/main.rs"));
    assert!(!project.content.contains("target/debug/artifact.rs"));
    assert!(!project.content.contains("node_modules/pkg/index.js"));
    assert_eq!(project.report.included_files, 1);

    // Includes supplied by the operator keep their explicit bypass.
    let operator = pack_repository(
        repo.path().to_str().unwrap(),
        None,
        PackConfig {
            include_patterns: vec!["**/*".to_owned()],
            ..PackConfig::default()
        },
    )
    .unwrap();
    assert!(operator.content.contains("target/debug/artifact.rs"));
    assert!(operator.content.contains("node_modules/pkg/index.js"));
}

#[test]
fn omitted_list_reports_truncation() {
    let repo = tempfile::tempdir().unwrap();
    for index in 0..520 {
        fs::write(repo.path().join(format!("f{index:03}.txt")), "x").unwrap();
    }
    let overrides = PackOverrides {
        max_tokens: Some(1),
        include_tree: Some(false),
        ..PackOverrides::default()
    };
    let result =
        pack_repository_with_overrides(repo.path().to_str().unwrap(), None, overrides).unwrap();
    assert_eq!(result.report.omitted.len(), 512);
    assert!(result.report.omitted_truncated);
    assert!(
        result
            .report
            .warnings
            .iter()
            .any(|warning| warning.contains("omitted file list truncated")),
        "{:?}",
        result.report.warnings
    );
}

#[test]
fn ranking_happens_before_the_byte_budget_is_reserved() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("aaa_dump.txt"), "d".repeat(30)).unwrap();
    fs::write(
        repo.path().join("zzz_lib.rs"),
        "pub fn relevant() {}\n// filler\n",
    )
    .unwrap();
    let config = PackConfig {
        max_total_bytes: 40,
        max_file_bytes: 1024,
        ..PackConfig::default()
    };
    let result = pack_repository(repo.path().to_str().unwrap(), None, config).unwrap();
    assert!(result.content.contains("zzz_lib.rs"));
    assert!(result.content.contains("relevant"));
    assert!(!result.content.contains("aaa_dump.txt"));
    assert!(
        result
            .report
            .omitted
            .iter()
            .any(|entry| entry.path == "aaa_dump.txt"),
        "{:?}",
        result.report.omitted
    );
}

#[test]
fn tight_token_budget_stops_reading_after_the_pre_read_cap() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    for index in 0..20 {
        fs::write(
            repo.path().join(format!("data{index:02}.txt")),
            "x".repeat(4096),
        )
        .unwrap();
    }
    let overrides = PackOverrides {
        max_tokens: Some(50),
        include_tree: Some(false),
        ..PackOverrides::default()
    };
    let result =
        pack_repository_with_overrides(repo.path().to_str().unwrap(), None, overrides).unwrap();
    assert!(result.content.contains("[package]"));
    assert!(
        result
            .report
            .omitted
            .iter()
            .any(|entry| entry.reason.contains("pre-read")),
        "{:?}",
        result.report.omitted
    );
    assert!(
        result.report.included_files <= 1,
        "included {} files",
        result.report.included_files
    );
}

#[test]
fn aggregate_read_budget_is_enforced_before_content_loading() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("a.txt"), "1234").unwrap();
    fs::write(repo.path().join("b.txt"), "5678").unwrap();
    let config = PackConfig {
        format: OutputFormat::Text,
        max_total_bytes: 5,
        max_file_bytes: 16,
        ..PackConfig::default()
    };
    let result = pack_repository(repo.path().to_str().unwrap(), None, config).unwrap();
    assert_eq!(result.report.included_files, 1);
    assert_eq!(result.report.omitted_files, 1);
    assert!(result.report.total_bytes <= 5);
}

#[test]
fn compressed_mode_uses_the_structural_outline() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("lib.rs"),
        "pub struct Service;\nimpl Service { pub fn run() { let very_long_internal_implementation = 42; } }\n",
    )
    .unwrap();
    let config = PackConfig {
        mode: PackMode::Compressed,
        ..PackConfig::default()
    };
    let result = pack_repository(repo.path().to_str().unwrap(), None, config).unwrap();
    assert!(result.content.contains("pub struct Service"));
    assert!(result.content.contains("impl Service"));
    assert!(result.content.contains("pub fn run"));
    assert!(!result.content.contains("very_long_internal_implementation"));
}

#[test]
fn repository_config_cannot_raise_operator_resource_limits() {
    let repo = tempfile::tempdir().unwrap();
    fs::write(repo.path().join("oversized.txt"), "x".repeat(1_200_000)).unwrap();
    fs::write(
        repo.path().join("repocontext.toml"),
        "[pack]\nmax_file_bytes = 104857600\nmax_total_bytes = 2147483648\nmax_files = 1000000\nexclude_patterns = [\"repocontext.toml\"]\n",
    )
    .unwrap();
    let result =
        pack_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert_eq!(result.report.included_files, 0);
    assert_eq!(result.report.oversized_files, 1);

    let override_result = pack_repository_with_overrides(
        repo.path().to_str().unwrap(),
        None,
        PackOverrides::default(),
    )
    .unwrap();
    assert_eq!(override_result.report.included_files, 0);
    assert_eq!(override_result.report.oversized_files, 1);
}

#[test]
fn project_config_filters_are_shared_by_tree_and_pack() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::create_dir_all(repo.path().join("generated")).unwrap();
    fs::write(repo.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        repo.path().join("generated/schema.rs"),
        "pub struct Generated;\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("repocontext.toml"),
        "[pack]\nexclude_patterns = [\"generated/**\", \"repocontext.toml\"]\n",
    )
    .unwrap();

    let tree =
        get_project_tree(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert!(tree.tree.contains("src/"));
    assert!(tree.tree.contains("main.rs"));
    assert!(!tree.tree.contains("generated/"));
    assert!(!tree.tree.contains("schema.rs"));
    assert_eq!(tree.file_count, 1);

    let pack = pack_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert!(pack.content.contains("src/main.rs"));
    assert!(!pack.content.contains("generated/schema.rs"));
}

#[test]
fn audit_counts_languages_and_binary_files_accurately() {
    let repo = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(
        repo.path().join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("script.py"),
        "def greet():\n    return 'hi'\n",
    )
    .unwrap();
    fs::write(repo.path().join("blob.bin"), [0u8, 159, 146, 150]).unwrap();

    let report =
        audit_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert_eq!(report.totals.included_files, 2);
    assert_eq!(report.totals.binary_files, 1);
    assert_eq!(report.totals.oversized_files, 0);
    assert!(
        report
            .by_language
            .iter()
            .any(|(lang, count, _)| lang == "Rust" && *count == 1)
    );
    assert!(
        report
            .by_language
            .iter()
            .any(|(lang, count, _)| lang == "Python" && *count == 1)
    );
}

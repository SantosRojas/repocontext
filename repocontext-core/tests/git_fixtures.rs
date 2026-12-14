use std::{fs, path::Path, process::Command};

use repocontext_core::{
    PackConfig, changed_files_since, changed_files_since_with_options, diff_repository,
    pack_repository, read_filtered_file,
};

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .expect("git should be available for fixtures");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn init_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.name", "Repocontext Tests"]);
    git(
        repo.path(),
        &["config", "user.email", "tests@repocontext.invalid"],
    );
    // Force rename detection so the diff fixture is deterministic across Git configs.
    git(repo.path(), &["config", "diff.renames", "true"]);
    repo
}

fn commit_all(root: &Path, message: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", message]);
}

#[test]
fn changed_files_since_reports_modified_added_and_untracked_files() {
    let repo = init_repo();
    fs::write(repo.path().join("kept.txt"), "unchanged\n").unwrap();
    fs::write(repo.path().join("modified.txt"), "before\n").unwrap();
    commit_all(repo.path(), "initial");

    fs::write(repo.path().join("modified.txt"), "after\n").unwrap();
    fs::write(repo.path().join("added.txt"), "added\n").unwrap();
    commit_all(repo.path(), "add file");
    fs::write(repo.path().join("untracked.txt"), "untracked\n").unwrap();

    let changed = changed_files_since(repo.path(), "HEAD~1").unwrap();
    assert!(changed.contains(&"modified.txt".to_owned()), "{changed:?}");
    assert!(changed.contains(&"added.txt".to_owned()), "{changed:?}");
    assert!(changed.contains(&"untracked.txt".to_owned()), "{changed:?}");
    assert!(!changed.contains(&"kept.txt".to_owned()), "{changed:?}");
}

#[test]
fn changed_since_and_diff_handle_renames() {
    let repo = init_repo();
    fs::write(repo.path().join("old_name.txt"), "rename me\n").unwrap();
    commit_all(repo.path(), "initial");
    git(repo.path(), &["mv", "old_name.txt", "new_name.txt"]);
    commit_all(repo.path(), "rename");

    // Deletions are filtered out of `--changed-since` (a deleted file cannot be
    // packed), so a rename surfaces as the new path only.
    let changed = changed_files_since(repo.path(), "HEAD~1").unwrap();
    assert!(changed.contains(&"new_name.txt".to_owned()), "{changed:?}");
    assert!(!changed.contains(&"old_name.txt".to_owned()), "{changed:?}");

    let diff = diff_repository(
        repo.path().to_str().unwrap(),
        None,
        Some("HEAD~1"),
        64 * 1024,
        true,
    )
    .unwrap();
    let has_rename = diff.files.iter().any(|file| {
        file.status.starts_with('R') && file.old_path.as_deref() == Some("old_name.txt")
    });
    let has_delete_and_add = diff.files.iter().any(|file| file.path == "old_name.txt")
        && diff.files.iter().any(|file| file.path == "new_name.txt");
    assert!(
        has_rename || has_delete_and_add,
        "rename not represented: {:?}",
        diff.files
    );
    assert!(diff.patch.contains("old_name.txt"));
    assert!(diff.patch.contains("new_name.txt"));
}

#[test]
fn changed_since_with_opt_in_rename_detection_is_stable() {
    let repo = init_repo();
    fs::write(repo.path().join("old_name.txt"), "rename me\n").unwrap();
    commit_all(repo.path(), "initial");
    git(repo.path(), &["mv", "old_name.txt", "new_name.txt"]);
    commit_all(repo.path(), "rename");

    let plain = changed_files_since(repo.path(), "HEAD~1").unwrap();
    let with_renames = changed_files_since_with_options(repo.path(), "HEAD~1", true).unwrap();
    assert_eq!(plain, with_renames);
    let mut sorted = with_renames.clone();
    sorted.sort();
    assert_eq!(with_renames, sorted);
    assert!(with_renames.contains(&"new_name.txt".to_owned()));
}

#[test]
fn git_internal_state_is_blocked_while_env_templates_remain_readable() {
    let repo = init_repo();
    fs::write(repo.path().join("src.rs"), "fn main() {}\n").unwrap();
    commit_all(repo.path(), "initial");

    let git_config = read_filtered_file(repo.path(), Path::new(".git/config"), 4096, true);
    assert!(git_config.is_err(), ".git/config must stay blocked");

    fs::write(
        repo.path().join(".env.example"),
        "API_KEY=changeme\nPASSWORD=your_password_here\n",
    )
    .unwrap();
    let template = read_filtered_file(repo.path(), Path::new(".env.example"), 4096, true).unwrap();
    assert!(template.contains("API_KEY=changeme"));
    assert!(template.contains("PASSWORD=your_password_here"));

    fs::write(repo.path().join(".env"), "API_KEY=real-secret-value\n").unwrap();
    let live = read_filtered_file(repo.path(), Path::new(".env"), 4096, true);
    assert!(live.is_err(), "live .env must stay blocked");
}

#[test]
fn pack_excludes_git_state_but_reads_env_templates() {
    let repo = init_repo();
    fs::write(repo.path().join("src.rs"), "fn main() {}\n").unwrap();
    fs::write(repo.path().join(".env.example"), "API_KEY=changeme\n").unwrap();
    commit_all(repo.path(), "initial");

    let packed =
        pack_repository(repo.path().to_str().unwrap(), None, PackConfig::default()).unwrap();
    assert!(packed.content.contains("src.rs"));
    assert!(packed.content.contains(".env.example"));
    assert!(!packed.content.contains(".git/config"));
    assert!(!packed.content.contains("[core]"));
}

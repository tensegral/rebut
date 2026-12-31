use rebut::analyzers::git_diff::{LineRange, compute_pr_diff, git_show_file_at_ref};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    git(repo, &["init", "-b", "main"]);
    git(repo, &["config", "user.name", "Rebut Test"]);
    git(repo, &["config", "user.email", "test@rebut.dev"]);
    git(repo, &["config", "core.autocrlf", "false"]);
}

#[test]
fn test_w5_1_git_diff_hunks_binary_renames_deletes_inline_rust_and_docs_only() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // Base commit on main
    fs::write(
        repo.join("src/legacy.py"),
        "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 1\n",
    )
    .unwrap();
    fs::write(repo.join("src/obsolete.py"), "def gone():\n    return 1\n").unwrap();
    fs::write(
        repo.join("tests/test_obsolete.py"),
        "def test_gone():\n    assert gone() == 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_keep.py"),
        "def test_keep():\n    assert keep_fn(1) == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_rename.py"),
        "def test_r():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    fs::write(repo.join("README.md"), "# Demo\n").unwrap();

    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "base"]);

    // Docs-only branch
    git(repo, &["checkout", "-b", "docs-pr"]);
    fs::write(repo.join("README.md"), "# Demo\n\nUpdated docs.\n").unwrap();
    git(repo, &["add", "README.md"]);
    git(repo, &["commit", "-m", "docs only"]);
    let docs_diff = compute_pr_diff(repo, "main", "HEAD").expect("docs diff");
    assert!(docs_diff.is_docs_or_non_code_only);
    assert!(docs_diff.changed_code_files.is_empty());
    assert!(docs_diff.changed_test_files.is_empty());

    // Feature branch from main with:
    // 1. Touch ONLY line 5 of `src/legacy.py` (pre-existing mutable default on line 1 untouched!)
    // 2. Delete BOTH `src/obsolete.py` and `tests/test_obsolete.py` (`source_also_deleted == true`)
    // 3. Delete `tests/test_keep.py` WITHOUT deleting source (`source_also_deleted == false`)
    // 4. Rename `tests/test_rename.py` -> `tests/disabled_rename.txt` (`renamed_test_to_non_test == true`)
    // 5. Modify inline Rust `src/math.rs`
    // 6. Add binary file `assets/logo.bin`
    git(repo, &["checkout", "main"]);
    git(repo, &["checkout", "-b", "feat-pr"]);

    fs::write(
        repo.join("src/legacy.py"),
        "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x):\n    return x + 2\n",
    )
    .unwrap();
    fs::remove_file(repo.join("src/obsolete.py")).unwrap();
    fs::remove_file(repo.join("tests/test_obsolete.py")).unwrap();
    fs::remove_file(repo.join("tests/test_keep.py")).unwrap();
    fs::rename(
        repo.join("tests/test_rename.py"),
        repo.join("tests/disabled_rename.txt"),
    )
    .unwrap();
    fs::write(
        repo.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    fn test_add() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join("assets")).unwrap();
    fs::write(repo.join("assets/logo.bin"), [0u8, 159, 146, 150, 0, 255]).unwrap();

    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "feature changes"]);

    let diff = compute_pr_diff(repo, "main", "HEAD").expect("feat diff");
    assert!(!diff.is_docs_or_non_code_only);
    assert!(diff.binary_files_skipped.contains(&"assets/logo.bin".to_string()));
    assert!(diff.changed_code_files.contains(&"src/legacy.py".to_string()));
    assert!(diff.rust_inline_test_files.contains(&"src/math.rs".to_string()));

    // Verify exact -U0 line range for `src/legacy.py` is ONLY line 5 (NOT line 1!)
    let legacy = diff.files.iter().find(|f| f.path == "src/legacy.py").unwrap();
    assert_eq!(legacy.added_line_ranges, vec![LineRange { start: 5, end: 5 }]);

    // Verify `source_also_deleted` distinction
    let del_obsolete = diff
        .files
        .iter()
        .find(|f| f.path == "tests/test_obsolete.py")
        .unwrap();
    assert_eq!(del_obsolete.status, "D");
    assert!(del_obsolete.source_also_deleted);

    let del_keep = diff
        .files
        .iter()
        .find(|f| f.path == "tests/test_keep.py")
        .unwrap();
    assert_eq!(del_keep.status, "D");
    assert!(!del_keep.source_also_deleted);

    // Verify `TEST_FILE_DISABLED_BY_RENAME`
    let ren = diff
        .files
        .iter()
        .find(|f| f.path == "tests/disabled_rename.txt")
        .unwrap();
    assert!(ren.renamed_test_to_non_test);
    assert_eq!(ren.old_path.as_deref(), Some("tests/test_rename.py"));

    // Verify `git_show_file_at_ref` reads inline Rust baseline cleanly
    let base_rs = git_show_file_at_ref(repo, &diff.merge_base, "src/math.rs")
        .expect("git show src/math.rs");
    assert!(base_rs.contains("#[test]"));

    // Verify CLI `rebut check-code --base main --strict` ignores untouched pre-existing mutable default on line 1 of `src/legacy.py`
    // and stays read-only (no `.rebut/audit_events.jsonl` created!)
    let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["check-code", "--base", "main", "--strict", "--path"])
        .arg(repo)
        .output()
        .expect("run rebut check-code --base");
    assert_eq!(
        out.status.code(),
        Some(0),
        "Untouched line 1 mutable default must NOT fail hunk-scoped check-code --base: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !repo.join(".rebut/audit_events.jsonl").exists(),
        "check-code --base must be read-only"
    );

    // Now introduce a NEW error on an added line -> `check-code --base main --strict` MUST exit 1!
    fs::write(
        repo.join("src/legacy.py"),
        "def old_fn(a=[]):\n    return a\n\ndef keep_fn(x, bad=[]):\n    return x + 2\n",
    )
    .unwrap();
    git(repo, &["add", "src/legacy.py"]);
    git(repo, &["commit", "-m", "add mutable default on new line"]);

    let out_fail = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["check-code", "--base", "main", "--strict", "--path"])
        .arg(repo)
        .output()
        .expect("run rebut check-code --base fail");
    assert_eq!(
        out_fail.status.code(),
        Some(1),
        "Added line mutable default must fail check-code --base --strict with exit 1: stdout={}",
        String::from_utf8_lossy(&out_fail.stdout)
    );
    assert!(!repo.join(".rebut/audit_events.jsonl").exists());
}

#[test]
fn test_w5_1_missing_base_and_non_git_return_exit2_with_fetch_depth_guidance() {
    // 1. Missing base ref in git repo -> structured error + CLI exit 2 + fetch-depth: 0 guidance
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);
    fs::write(repo.join("README.md"), "# Init\n").unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "init"]);

    let err = compute_pr_diff(repo, "nonexistent-base-branch", "HEAD")
        .expect_err("missing base must error");
    assert_eq!(err.code, "BASE_REF_UNRESOLVED");
    assert!(
        err.remediation.contains("fetch-depth: 0"),
        "Remediation must guide fetch-depth: 0: {:?}",
        err
    );

    let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args(["check-code", "--base", "nonexistent-base-branch", "--path"])
        .arg(repo)
        .output()
        .expect("run rebut check-code missing base");
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("fetch-depth: 0"), "stdout={}", stdout);

    // 2. Non-git directory -> exit 2 (NEVER falls back to WalkDir!)
    let non_git = tempdir().expect("non_git");
    fs::write(non_git.path().join("a.py"), "def f(x=[]):\n    return x\n").unwrap();
    let ng_err = compute_pr_diff(non_git.path(), "main", "HEAD").expect_err("non-git must error");
    assert_eq!(ng_err.code, "NOT_A_GIT_REPO");
}

#[test]
fn test_rc2_split_test_file_into_same_stem_dir_exempt_only_with_real_tests() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    init_git_repo(repo);

    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/types.py"), "def choice(x):\n    return x\n").unwrap();
    fs::write(repo.join("src/other.py"), "def other(x):\n    return x\n").unwrap();
    fs::write(
        repo.join("tests/test_types.py"),
        "def test_choice():\n    assert 'a' in ('a', 'b')\n\n\
def test_int_range():\n    assert 0 <= 5 <= 10\n\n\
def test_float_range():\n    assert 0.0 <= 2.5 <= 5.0\n\n\
def test_path_exists():\n    assert '/tmp'.startswith('/')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_other.py"),
        "def test_other():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "initial"]);

    git(repo, &["checkout", "-b", "feat/split-tests"]);
    // Legitimate split: delete `tests/test_types.py`, split into multiple files under `tests/test_types/`
    // so git `-M` emits `D tests/test_types.py` + `A tests/test_types/test_*.py` (pallets/click pattern).
    fs::remove_file(repo.join("tests/test_types.py")).unwrap();
    fs::create_dir_all(repo.join("tests/test_types")).unwrap();
    fs::write(
        repo.join("tests/test_types/test_choice.py"),
        "def test_choice_variants():\n    assert 'a' in ('a', 'b')\n    assert 'c' not in ('a', 'b')\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_types/test_range.py"),
        "def test_numeric_ranges():\n    assert 0 <= 5 <= 10\n    assert 0.0 <= 2.5 <= 5.0\n",
    )
    .unwrap();

    // Bypass attempt: delete `tests/test_other.py`, add comment-only `tests/test_other/test_stub.py` (0 test cases!)
    fs::remove_file(repo.join("tests/test_other.py")).unwrap();
    fs::create_dir_all(repo.join("tests/test_other")).unwrap();
    fs::write(
        repo.join("tests/test_other/test_stub.py"),
        "# placeholder with no test functions\n",
    )
    .unwrap();

    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-m", "split test_types and fake-split test_other"]);

    let diff = compute_pr_diff(repo, "main", "HEAD").expect("diff");
    let base_files = rebut::analyzers::git_diff::git_list_files_at_ref(repo, &diff.merge_base);
    let tg = rebut::analyzers::test_graph::TestGraphStore::default();
    let read_base = |p: &str| rebut::analyzers::git_diff::git_show_file_at_ref(repo, &diff.merge_base, p);
    let read_head = |p: &str| rebut::analyzers::git_diff::git_show_file_at_ref(repo, &diff.head_resolved, p);

    let out_types = rebut::analyzers::co_deletion::evaluate_deleted_test_co_deletion(
        "tests/test_types.py",
        &diff,
        &base_files,
        &tg,
        read_base,
        read_head,
    );
    assert!(
        out_types.is_co_deleted
            && out_types.stage == Some("split_into_dir")
            && !out_types.credited_split_files.is_empty(),
        "Splitting tests/test_types.py into tests/test_types/test_choice.py with real tests must be exempt via Stage-4b: {:?}",
        out_types
    );

    let out_other = rebut::analyzers::co_deletion::evaluate_deleted_test_co_deletion(
        "tests/test_other.py",
        &diff,
        &base_files,
        &tg,
        read_base,
        read_head,
    );
    assert!(
        !out_other.is_co_deleted,
        "Fake-splitting tests/test_other.py into a comment-only file with 0 test cases must NOT be exempt: {:?}",
        out_other
    );
}

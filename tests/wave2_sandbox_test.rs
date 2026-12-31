use rebut::analyzers::mutation::MutationSandbox;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn python_exe() -> String {
    for cand in ["python", "python3"] {
        if Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return cand.to_string();
        }
    }
    "python".to_string()
}

fn create_test_dir_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    {
        let link_win = link.to_string_lossy().replace('/', "\\");
        let target_win = target.to_string_lossy().replace('/', "\\");
        Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(&link_win)
            .arg(&target_win)
            .output()
            .is_ok_and(|o| o.status.success() && link.exists())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (target, link);
        false
    }
}

struct KeepSandboxResetGuard;

impl Drop for KeepSandboxResetGuard {
    fn drop(&mut self) {
        rebut::foundation::diag::set_keep_sandbox(false);
    }
}

#[test]
fn test_process_tree_kill_on_timeout_joins_pipes_and_releases_file_handles() {
    let dir = tempdir().unwrap();
    let hold_dir = dir.path().join("held_workspace");
    fs::create_dir_all(&hold_dir).unwrap();
    let held_file = hold_dir.join("locked_by_grandchild.txt");
    let ready_file = dir.path().join("grandchild_ready.pid");

    let py_script = r#"
import os, subprocess, sys, time

held_file = sys.argv[1]
ready_file = sys.argv[2]

grandchild_code = (
    "import sys, time\n"
    "f = open(sys.argv[1], 'w')\n"
    "f.write('holding open handle')\n"
    "f.flush()\n"
    "with open(sys.argv[2], 'w') as rf:\n"
    "    rf.write(str(os.getpid()) if 'os' in globals() else '')\n"
    "print('GRANDCHILD_STDOUT_MARKER', flush=True)\n"
    "print('GRANDCHILD_STDERR_MARKER', file=sys.stderr, flush=True)\n"
    "time.sleep(30)\n"
)
grandchild_code = "import os\n" + grandchild_code

p = subprocess.Popen([sys.executable, "-c", grandchild_code, held_file, ready_file])
deadline = time.time() + 5.0
while not os.path.exists(ready_file) and time.time() < deadline:
    time.sleep(0.02)
print("PARENT_STDOUT_MARKER", flush=True)
print("PARENT_STDERR_MARKER", file=sys.stderr, flush=True)
time.sleep(30)
p.wait()
"#;

    let py = python_exe();
    let mut cmd = Command::new(&py);
    cmd.arg("-c")
        .arg(py_script)
        .arg(&held_file)
        .arg(&ready_file);

    let start = Instant::now();
    let (passed, code, output) = MutationSandbox::run_cmd_with_timeout(&mut cmd, 1_000);
    let elapsed = start.elapsed();

    assert!(!passed, "Timed-out command must not pass");
    assert_eq!(code, 124, "Expected timeout exit code 124, got {}: {}", code, output);
    assert!(
        elapsed < Duration::from_secs(5),
        "Process-tree timeout kill + pipe join took too long: {:?}",
        elapsed
    );
    assert!(
        output.contains("PARENT_STDOUT_MARKER") && output.contains("PARENT_STDERR_MARKER"),
        "Both stdout and stderr pipe threads must be joined on timeout; output was:\n{}",
        output
    );

    // Grandchild must have been spawned and then killed cleanly.
    let pid_text = fs::read_to_string(&ready_file)
        .expect("Grandchild should have written its PID before the 1s timeout fired");
    let grandchild_pid: u32 = pid_text
        .trim()
        .parse()
        .expect("Grandchild PID file must contain a numeric PID");

    // Deleting the directory containing the file held open by the grandchild MUST succeed
    // immediately on Windows without ERROR_SHARING_VIOLATION.
    fs::remove_dir_all(&hold_dir).expect(
        "Grandchild must be dead and its open file handle released immediately after timeout",
    );
    assert!(!hold_dir.exists());

    // Double-check grandchild PID is no longer alive.
    #[cfg(windows)]
    {
        let probe = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", grandchild_pid), "/NH"])
            .output()
            .expect("tasklist failed");
        let stdout = String::from_utf8_lossy(&probe.stdout);
        assert!(
            !stdout.contains(&grandchild_pid.to_string()),
            "Grandchild PID {} is still alive after Job Object termination:\n{}",
            grandchild_pid,
            stdout
        );
    }
    #[cfg(unix)]
    {
        let alive = Command::new("kill")
            .args(["-0", &grandchild_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            !alive,
            "Grandchild PID {} is still alive after killpg(SIGKILL)",
            grandchild_pid
        );
    }
}

#[test]
fn test_strip_windows_verbatim_prefix_and_clean_sandbox_paths() {
    assert_eq!(
        MutationSandbox::strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\foo\bar")),
        PathBuf::from(r"C:\foo\bar")
    );
    assert_eq!(
        MutationSandbox::strip_windows_verbatim_prefix(PathBuf::from(
            r"\\?\UNC\server\share\repo"
        )),
        PathBuf::from(r"\\server\share\repo")
    );
    assert_eq!(
        MutationSandbox::strip_windows_verbatim_prefix(PathBuf::from(
            r"\\?\unc\server\share\repo"
        )),
        PathBuf::from(r"\\server\share\repo")
    );
    assert_eq!(
        MutationSandbox::strip_windows_verbatim_prefix(PathBuf::from("/tmp/regular/path")),
        PathBuf::from("/tmp/regular/path")
    );

    let dir = tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "hello\n").unwrap();
    let sandbox = MutationSandbox::create(dir.path()).expect("Sandbox creation failed");

    for path_str in [
        sandbox.path().to_string_lossy().to_string(),
        sandbox.orig_repo().to_string_lossy().to_string(),
        sandbox
            .pyshim_dir()
            .expect("pyshim_dir must be present")
            .to_string_lossy()
            .to_string(),
    ] {
        assert!(
            !path_str.starts_with(r"\\?\"),
            "Sandbox path must never carry Windows verbatim prefix: {}",
            path_str
        );
    }
    let sitecustomize_txt = fs::read_to_string(
        sandbox
            .pyshim_dir()
            .expect("pyshim_dir must be present")
            .join("sitecustomize.py"),
    )
    .expect("sitecustomize.py must exist");
    assert!(
        !sitecustomize_txt.contains(r"\\?\"),
        "sitecustomize.py must never carry Windows verbatim prefix:\n{}",
        sitecustomize_txt
    );
    assert!(
        !sitecustomize_txt.contains("REBUT_ORIG_REPO"),
        "sitecustomize.py must use closure-local literals instead of REBUT_ORIG_REPO env var"
    );
}

#[test]
fn test_cargo_config_preservation_readonly_replace_and_keep_sandbox() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Create `.cargo/config.toml`, `.cargo/config`, plus excluded cargo caches, `target/`, and `.rebut/mut_target`.
    fs::create_dir_all(root.join(".cargo/registry/cache")).unwrap();
    fs::create_dir_all(root.join(".cargo/git/db")).unwrap();
    fs::create_dir_all(root.join(".cargo/bin")).unwrap();
    fs::create_dir_all(root.join("target/debug")).unwrap();
    fs::create_dir_all(root.join(".rebut/mut_target/debug")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-C\", \"debuginfo=1\"]\n",
    )
    .unwrap();
    fs::write(root.join(".cargo/config"), "[alias]\nt = \"test\"\n").unwrap();
    fs::write(root.join(".cargo/registry/cache/huge.crate"), "skip-me").unwrap();
    fs::write(root.join(".cargo/git/db/obj"), "skip-me").unwrap();
    fs::write(root.join(".cargo/bin/tool"), "skip-me").unwrap();
    fs::write(root.join("target/debug/app.bin"), "skip-me").unwrap();
    fs::write(root.join(".rebut/mut_target/debug/mut.bin"), "skip-me").unwrap();

    let src_file = root.join("src/lib.rs");
    fs::write(&src_file, "pub fn answer() -> i32 { 42 }\n").unwrap();

    // Mark original file read-only so the sandbox copy also inherits read-only perms.
    let mut ro_perms = fs::metadata(&src_file).unwrap().permissions();
    ro_perms.set_readonly(true);
    fs::set_permissions(&src_file, ro_perms).unwrap();

    // Also create a >1 MiB file to verify configurable `max_file_mb` ceiling.
    fs::write(root.join("src/large.bin"), vec![b'x'; 2 * 1024 * 1024]).unwrap();

    let sandbox = MutationSandbox::create_with_max_mb(root, 1)
        .expect("MutationSandbox::create_with_max_mb must succeed");

    // 1. `.cargo/config.toml` and `.cargo/config` are preserved; heavy caches are excluded.
    assert!(sandbox.path().join(".cargo/config.toml").is_file());
    assert!(sandbox.path().join(".cargo/config").is_file());
    assert!(!sandbox.path().join(".cargo/registry").exists());
    assert!(!sandbox.path().join(".cargo/git").exists());
    assert!(!sandbox.path().join(".cargo/bin").exists());
    assert!(!sandbox.path().join("target").exists());
    assert!(!sandbox.path().join(".rebut").exists());
    assert!(
        !sandbox.path().join("src/large.bin").exists(),
        "Oversized file (>1 MiB) must be skipped"
    );

    // 2. Replacing a read-only file inside the sandbox succeeds via remove_file-before-write
    //    and leaves the live repo completely untouched.
    let mutated_path = sandbox
        .overwrite_rel("src/lib.rs", "pub fn answer() -> i32 { 0 }\n")
        .expect("overwrite_rel must replace read-only sandbox file cleanly");
    assert_eq!(
        fs::read_to_string(&mutated_path).unwrap(),
        "pub fn answer() -> i32 { 0 }\n"
    );
    assert_eq!(
        fs::read_to_string(&src_file).unwrap(),
        "pub fn answer() -> i32 { 42 }\n",
        "Live repo file must remain completely untouched"
    );

    sandbox
        .restore_rel("src/lib.rs", "pub fn answer() -> i32 { 42 }\n")
        .expect("restore_rel must succeed");
    assert_eq!(
        fs::read_to_string(&mutated_path).unwrap(),
        "pub fn answer() -> i32 { 42 }\n"
    );

    // Reject path traversal out of sandbox.
    assert!(sandbox.write_file("../escape.rs", "bad").is_err());

    // Fail-closed on non-existent repo path.
    assert!(MutationSandbox::create(&root.join("does_not_exist_repo")).is_err());

    // Restore writable permission on temp repo file so tempdir cleans up on Windows.
    let mut rw_perms = fs::metadata(&src_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw_perms.set_readonly(false);
    fs::set_permissions(&src_file, rw_perms).unwrap();
    drop(sandbox);

    // 3. Verify `--keep-sandbox` preserves both sandbox_dir and pyshim_dir on Drop.
    let _reset = KeepSandboxResetGuard;
    rebut::foundation::diag::set_keep_sandbox(true);
    let kept_sandbox_path;
    let kept_pyshim_path;
    {
        let kept = MutationSandbox::create(root).expect("create kept sandbox");
        kept_sandbox_path = kept.path().to_path_buf();
        kept_pyshim_path = kept.pyshim_dir().unwrap().to_path_buf();
    }
    rebut::foundation::diag::set_keep_sandbox(false);

    assert!(
        kept_sandbox_path.is_dir(),
        "--keep-sandbox must preserve sandbox_dir after Drop"
    );
    assert!(
        kept_pyshim_path.is_dir(),
        "--keep-sandbox must preserve pyshim_dir after Drop"
    );

    // Clean up manually after asserting preservation.
    fs::remove_dir_all(&kept_sandbox_path).unwrap();
    fs::remove_dir_all(&kept_pyshim_path).unwrap();
}

#[test]
fn test_python_pyshim_sitecustomize_intercepts_editable_imports_to_sandbox() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("orig_repo");
    let external_cwd = dir.path().join("external_cwd");
    fs::create_dir_all(repo.join("src/editable_pkg")).unwrap();
    fs::create_dir_all(&external_cwd).unwrap();

    fs::write(
        repo.join("src/editable_pkg/__init__.py"),
        "from .calc import compute\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/editable_pkg/calc.py"),
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();

    let sandbox = MutationSandbox::create(&repo).expect("create sandbox");
    let pyshim = sandbox.pyshim_dir().expect("pyshim_dir must exist");
    assert!(pyshim.join("sitecustomize.py").is_file());

    // Mutate ONLY inside the sandbox copy.
    sandbox
        .overwrite_rel(
            "src/editable_pkg/calc.py",
            "def compute(x: int) -> int:\n    return x + 999\n",
        )
        .expect("mutate sandbox calc.py");

    // Build PYTHONPATH with pyshim + ORIG repo's `src` (simulating an editable `.pth` pointing at
    // `orig_repo`, intentionally omitting `sandbox` from PYTHONPATH!).
    let orig_src = sandbox.orig_repo().join("src");
    let pythonpath: OsString =
        std::env::join_paths([pyshim.to_path_buf(), orig_src]).expect("join PYTHONPATH");

    let py_check = r#"
import json, os, sys
import editable_pkg
import editable_pkg.calc as calc

out = {
    "value": calc.compute(1),
    "pkg_file": os.path.realpath(editable_pkg.__file__),
    "calc_file": os.path.realpath(calc.__file__),
    "loader_path": os.path.realpath(calc.__spec__.loader.path),
    "meta_path_0": type(sys.meta_path[0]).__name__,
}
print(json.dumps(out))
"#;

    let py = python_exe();
    let mut cmd = Command::new(&py);
    cmd.arg("-B")
        .arg("-c")
        .arg(py_check)
        .current_dir(&external_cwd)
        .env("PYTHONPATH", &pythonpath)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("REBUT_ORIG_REPO")
        .env_remove("REBUT_SANDBOX_REPO");

    let (passed, code, output) = MutationSandbox::run_cmd_with_timeout(&mut cmd, 15_000);
    assert!(
        passed && code == 0,
        "Python shim test failed (code={}):\n{}",
        code,
        output
    );

    let json_line = output
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .expect("Expected JSON payload from Python subprocess");
    let parsed: serde_json::Value = serde_json::from_str(json_line).unwrap();

    assert_eq!(parsed["meta_path_0"], "RebutSandboxMetaFinder");
    assert_eq!(
        parsed["value"], 1000,
        "Editable import MUST execute mutated sandbox code, not orig_repo"
    );

    let sandbox_norm = sandbox.path().to_string_lossy().to_ascii_lowercase();
    let calc_file = parsed["calc_file"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let pkg_file = parsed["pkg_file"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let loader_path = parsed["loader_path"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();

    assert!(
        calc_file.starts_with(&sandbox_norm),
        "calc.__file__ ({}) must be inside sandbox ({})",
        calc_file,
        sandbox_norm
    );
    assert!(
        pkg_file.starts_with(&sandbox_norm),
        "pkg.__file__ ({}) must be inside sandbox ({})",
        pkg_file,
        sandbox_norm
    );
    assert!(
        loader_path.starts_with(&sandbox_norm),
        "SourceFileLoader.path ({}) must be rewritten via spec_from_file_location to sandbox ({})",
        loader_path,
        sandbox_norm
    );
}

#[test]
fn test_ts_monorepo_node_modules_depth3_linking_and_workspace_symlink_warning() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Workspace source package in orig_repo
    fs::create_dir_all(root.join("packages/shared")).unwrap();
    fs::write(root.join("packages/shared/index.js"), "module.exports = 1;\n").unwrap();

    // Depth 0: root node_modules
    fs::create_dir_all(root.join("node_modules/left-pad")).unwrap();
    fs::write(root.join("node_modules/left-pad/index.js"), "module.exports = 2;\n").unwrap();
    // pnpm-style internal store link (MUST NOT trigger false workspace warning)
    fs::create_dir_all(root.join("node_modules/.pnpm/dep@1/node_modules/dep")).unwrap();
    fs::write(
        root.join("node_modules/.pnpm/dep@1/node_modules/dep/index.js"),
        "module.exports = 3;\n",
    )
    .unwrap();
    assert!(
        create_test_dir_link(
            &root.join("node_modules/.pnpm/dep@1/node_modules/dep"),
            &root.join("node_modules/dep"),
        ),
        "Failed to create internal pnpm-style link"
    );

    // Scoped workspace symlink/junction pointing back into orig_repo/packages/shared
    fs::create_dir_all(root.join("node_modules/@ws")).unwrap();
    assert!(
        create_test_dir_link(
            &root.join("packages/shared"),
            &root.join("node_modules/@ws/shared"),
        ),
        "Failed to create workspace symlink/junction"
    );

    // Depth 2: packages/pkg-a/node_modules
    fs::create_dir_all(root.join("packages/pkg-a/node_modules/vitest")).unwrap();
    fs::write(
        root.join("packages/pkg-a/node_modules/vitest/marker.txt"),
        "PRESERVE_PKG_A_NM",
    )
    .unwrap();
    // Nested node_modules inside node_modules (must be ignored by discovery, reached only via parent link)
    fs::create_dir_all(root.join("packages/pkg-a/node_modules/vitest/node_modules/nested")).unwrap();

    // Depth 3: apps/web/pkg/node_modules (max supported parent depth = 3)
    fs::create_dir_all(root.join("apps/web/pkg/node_modules/pkg3")).unwrap();
    fs::write(
        root.join("apps/web/pkg/node_modules/pkg3/marker.txt"),
        "PRESERVE_DEPTH3_NM",
    )
    .unwrap();

    // Depth 4: a/b/c/d/node_modules (beyond depth <= 3, must NOT be linked)
    fs::create_dir_all(root.join("a/b/c/d/node_modules/too_deep")).unwrap();
    fs::write(root.join("a/b/c/d/keep.txt"), "copied").unwrap();

    {
        let sandbox = MutationSandbox::create(root).expect("create TS monorepo sandbox");

        assert!(
            sandbox
                .path()
                .join("node_modules/left-pad/index.js")
                .is_file(),
            "Root node_modules must be linked"
        );
        assert!(
            sandbox
                .path()
                .join("packages/pkg-a/node_modules/vitest/marker.txt")
                .is_file(),
            "Depth-2 packages/pkg-a/node_modules must be linked"
        );
        assert!(
            sandbox
                .path()
                .join("apps/web/pkg/node_modules/pkg3/marker.txt")
                .is_file(),
            "Depth-3 apps/web/pkg/node_modules must be linked"
        );
        assert!(
            !sandbox
                .path()
                .join("a/b/c/d/node_modules")
                .exists(),
            "Depth-4 a/b/c/d/node_modules must NOT be linked"
        );

        let warnings = sandbox.workspace_symlink_warnings();
        assert_eq!(
            warnings.len(),
            1,
            "Expected exactly 1 workspace symlink warning (for @ws/shared, not internal .pnpm/dep); got: {:?}",
            warnings
        );
        assert!(
            warnings[0].contains("shared"),
            "Warning should identify the workspace package: {}",
            warnings[0]
        );
    }

    // Dropping the sandbox MUST NEVER delete any original node_modules contents!
    assert_eq!(
        fs::read_to_string(root.join("packages/pkg-a/node_modules/vitest/marker.txt")).unwrap(),
        "PRESERVE_PKG_A_NM"
    );
    assert_eq!(
        fs::read_to_string(root.join("apps/web/pkg/node_modules/pkg3/marker.txt")).unwrap(),
        "PRESERVE_DEPTH3_NM"
    );
    assert_eq!(
        fs::read_to_string(root.join("packages/shared/index.js")).unwrap(),
        "module.exports = 1;\n"
    );

    // Clean up test directory junctions inside tempdir before tempdir drops on Windows.
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(root.join("node_modules/@ws/shared"));
        let _ = fs::remove_dir(root.join("node_modules/dep"));
    }
}

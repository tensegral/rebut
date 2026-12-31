use rebut::analyzers::mutation::MicroMutationGate;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tempfile::tempdir;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(String, Option<OsString>)>,
}

impl EnvGuard {
    fn new() -> Self {
        Self { saved: Vec::new() }
    }

    fn set(&mut self, key: &str, val: impl AsRef<std::ffi::OsStr>) {
        if !self.saved.iter().any(|(k, _)| k == key) {
            self.saved.push((key.to_string(), std::env::var_os(key)));
        }
        // SAFETY: All tests mutating process environment variables acquire `ENV_LOCK`
        // and this suite runs single-threaded (`--test-threads=1`).
        unsafe {
            std::env::set_var(key, val);
        }
    }

    fn remove(&mut self, key: &str) {
        if !self.saved.iter().any(|(k, _)| k == key) {
            self.saved.push((key.to_string(), std::env::var_os(key)));
        }
        // SAFETY: All tests mutating process environment variables acquire `ENV_LOCK`
        // and this suite runs single-threaded (`--test-threads=1`).
        unsafe {
            std::env::remove_var(key);
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, orig) in self.saved.iter().rev() {
            // SAFETY: Restoring original environment state under the caller's `ENV_LOCK`.
            unsafe {
                match orig {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

fn prepend_to_path(dir: &Path) -> OsString {
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(dirs).expect("join PATH")
}

fn write_exec_shim(bin_dir: &Path, name: &str, python_script_path: &Path) -> PathBuf {
    fs::create_dir_all(bin_dir).expect("mkdir bin_dir");
    #[cfg(windows)]
    {
        let shim = bin_dir.join(format!("{}.cmd", name));
        let content = format!(
            "@echo off\r\npython \"{}\" %*\r\n",
            python_script_path.display()
        );
        fs::write(&shim, content).expect("write .cmd shim");
        shim
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = bin_dir.join(name);
        let content = format!(
            "#!/bin/sh\nexec python3 \"{}\" \"$@\"\n",
            python_script_path.display()
        );
        fs::write(&shim, content).expect("write unix shim");
        let mut perms = fs::metadata(&shim).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&shim, perms).unwrap();
        shim
    }
}

fn read_jsonl_records(path: &Path) -> Vec<serde_json::Value> {
    let raw = fs::read_to_string(path).unwrap_or_default();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl record"))
        .collect()
}

#[test]
fn test_rust_real_bin_only_workspace_external_path_and_zero_test_detection() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut env = EnvGuard::new();
    // Keep nested cargo builds strictly bounded for CPU thermal safety.
    env.set("CARGO_BUILD_JOBS", "2");

    // 1. Bin-only crate (`src/main.rs` without `src/lib.rs`) + `::` selector + 0-test check
    let bin_tmp = tempdir().unwrap();
    let bin_repo = bin_tmp.path().join("solo_bin_repo");
    let baseline_target = bin_tmp.path().join("baseline_target");
    fs::create_dir_all(bin_repo.join("src")).unwrap();
    fs::write(
        bin_repo.join("Cargo.toml"),
        "[package]\nname = \"solo_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let main_rs = r#"fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn main() {
    println!("{}", add(1, 2));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add() {
        assert_eq!(add(2, 3), 5);
    }
}
"#;
    fs::write(bin_repo.join("src/main.rs"), main_rs).unwrap();
    // Point baseline CARGO_TARGET_DIR at a tiny local dir so we don't pollute the host target dir.
    env.set("CARGO_TARGET_DIR", &baseline_target);

    let bin_res = MicroMutationGate::verify_proof(
        &bin_repo,
        "FUNC:src/main.rs::add",
        "src/main.rs::tests::test_add",
        Some("src/main.rs"),
        true,
        2,
        None,
    );
    assert!(
        bin_res.pytest_passed,
        "Bin-only crate baseline should pass with `--bin solo_bin` and `::` selector: {}",
        bin_res.message
    );
    assert_eq!(
        bin_res.proof_status, "pass",
        "Bin-only crate proof should pass: {:?}",
        bin_res
    );
    let mut_proof = bin_res
        .mutation_proof
        .expect("mutation_proof must be populated");
    assert!(
        mut_proof.mutants_killed > 0,
        "Bin-only crate mutant must be killed: {:?}",
        mut_proof
    );
    // Sandbox must have used external OS-cache `mut_target` (0 bytes in live repo) and released per-repo lock.
    let expected_mut_target = rebut::foundation::fs_util::rebut_os_cache_dir()
        .join("mut_target")
        .join(rebut::foundation::fs_util::repo_cache_key(&bin_repo));
    let expected_lock = expected_mut_target
        .parent()
        .unwrap()
        .join(format!("{}.lock", rebut::foundation::fs_util::repo_cache_key(&bin_repo)));
    assert!(
        expected_mut_target.is_dir(),
        "Sandbox mutation must compile into external OS-cache mut_target: {}",
        expected_mut_target.display()
    );
    assert!(
        !expected_lock.exists(),
        "Per-repo Cargo lock `{}` must be released after execution",
        expected_lock.display()
    );
    assert!(
        !bin_repo.join(".rebut").join("mut_target").exists(),
        "Live repo must NOT contain `.rebut/mut_target`"
    );
    assert!(
        !bin_repo.join("Cargo.lock").exists(),
        "Sandboxed Baseline must NOT create Cargo.lock in live repo"
    );
    // Live repo file must be untouched.
    assert_eq!(
        fs::read_to_string(bin_repo.join("src/main.rs")).unwrap(),
        main_rs
    );

    // 2. `running 0 tests` baseline rejection on bogus selector
    let zero_res = MicroMutationGate::verify_proof(
        &bin_repo,
        "FUNC:src/main.rs::add",
        "src/main.rs::tests::nonexistent_selector_xyz",
        Some("src/main.rs"),
        false,
        1,
        None,
    );
    assert!(
        !zero_res.pytest_passed && zero_res.proof_status == "fail",
        "Baseline with `running 0 tests` must fail: {:?}",
        zero_res
    );
    assert!(
        zero_res.message.contains("ran 0 tests"),
        "Expected 0-test diagnostic in message, got: {}",
        zero_res.message
    );

    // 3. Real workspace with internal `path = "../sibling"` AND external `path = "../../../outside"`
    let ws_outer = tempdir().unwrap();
    let outside_dir = ws_outer.path().join("outside_dep");
    fs::create_dir_all(outside_dir.join("src")).unwrap();
    fs::write(
        outside_dir.join("Cargo.toml"),
        "[package]\nname = \"outside_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        outside_dir.join("src/lib.rs"),
        "pub fn ext_offset() -> i32 { 10 }\n",
    )
    .unwrap();

    let ws_repo = ws_outer.path().join("my_ws");
    let sib_dir = ws_repo.join("crates/sibling");
    let app_dir = ws_repo.join("crates/app");
    fs::create_dir_all(sib_dir.join("src")).unwrap();
    fs::create_dir_all(app_dir.join("src")).unwrap();
    fs::create_dir_all(app_dir.join("tests")).unwrap();

    fs::write(
        ws_repo.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/sibling\", \"crates/app\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        sib_dir.join("Cargo.toml"),
        "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let sib_src = "pub fn calc(x: i32) -> i32 {\n    x + 1\n}\n";
    fs::write(sib_dir.join("src/lib.rs"), sib_src).unwrap();

    let app_toml = r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
sibling = { path = "../sibling" }
outside_dep = { path = "../../../outside_dep" }
"#;
    fs::write(app_dir.join("Cargo.toml"), app_toml).unwrap();
    fs::write(app_dir.join("src/lib.rs"), "pub fn marker() {}\n").unwrap();
    fs::write(
        app_dir.join("tests/app_it.rs"),
        r#"#[test]
fn test_combined() {
    assert_eq!(sibling::calc(2) + outside_dep::ext_offset(), 13);
}
"#,
    )
    .unwrap();

    let ws_baseline_target = ws_outer.path().join("ws_baseline_target");
    env.set("CARGO_TARGET_DIR", &ws_baseline_target);

    let ws_res = MicroMutationGate::verify_proof(
        &ws_repo,
        "FUNC:crates/sibling/src/lib.rs::calc",
        "crates/app/tests/app_it.rs::test_combined",
        Some("crates/sibling/src/lib.rs"),
        true,
        2,
        None,
    );
    assert!(
        ws_res.pytest_passed && ws_res.proof_status == "pass",
        "Workspace with internal relative + external rewritten Cargo path deps must pass: {:?}",
        ws_res
    );
    let ws_mut = ws_res
        .mutation_proof
        .expect("workspace mutation_proof expected");
    assert!(
        ws_mut.mutants_killed > 0,
        "Internal `../sibling` must stay relative so sandbox mutations in sibling are killed: {:?}",
        ws_mut
    );
    // Live app/Cargo.toml must not have been rewritten.
    assert_eq!(
        fs::read_to_string(app_dir.join("Cargo.toml")).unwrap(),
        app_toml
    );
}

#[test]
fn test_rust_cargo_shim_checks_rustflags_config_lock_target_dir_and_jobs() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut env = EnvGuard::new();

    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("cargo_shim_repo");
    fs::create_dir_all(repo.join(".cargo")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"shim_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        repo.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=lld\", \"--cfg\", \"tokio_unstable\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn double(x: i32) -> i32 {\n    x + x\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_double() { assert_eq!(super::double(2), 4); }\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/it_check.rs"),
        "#[test]\nfn test_it() { assert_eq!(shim_demo::double(3), 6); }\n",
    )
    .unwrap();

    let log_file = tmp.path().join("cargo_invocations.jsonl");
    let shim_py = tmp.path().join("fake_cargo.py");
    let cache_key = rebut::foundation::fs_util::repo_cache_key(&repo);
    let lock_file = rebut::foundation::fs_util::rebut_os_cache_dir()
        .join("mut_target")
        .join(format!("{}.lock", cache_key));
    fs::write(
        &shim_py,
        format!(
            r#"import json, os, sys
log_path = r"{}"
lock_path = r"{}"
rec = {{
    "cwd": os.getcwd(),
    "args": sys.argv[1:],
    "CARGO_TARGET_DIR": os.environ.get("CARGO_TARGET_DIR"),
    "CARGO_ENCODED_RUSTFLAGS": os.environ.get("CARGO_ENCODED_RUSTFLAGS"),
    "RUSTFLAGS": os.environ.get("RUSTFLAGS"),
    "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS"),
    "lock_exists": os.path.exists(lock_path),
}}
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
# Fail on Entry-Trap probe (`__REBUT_PROBE__`) or mutated (`x - x`); pass on original (`x + x`)
lib_path = os.path.join(os.getcwd(), "src", "lib.rs")
src = open(lib_path, encoding="utf-8").read() if os.path.exists(lib_path) else ""
if "__REBUT_PROBE__" in src:
    sys.stderr.write("__REBUT_PROBE__\n")
    print("running 1 test\ntest tests::test_double ... FAILED\ntest result: FAILED. 0 passed; 1 failed;")
    sys.exit(101)
elif "x + x" in src:
    print("running 1 test\ntest tests::test_double ... ok\ntest result: ok. 1 passed; 0 failed;")
    sys.exit(0)
else:
    print("running 1 test\ntest tests::test_double ... FAILED\ntest result: FAILED. 0 passed; 1 failed;")
    sys.exit(101)
"#,
            log_file.display(),
            lock_file.display()
        ),
    )
    .unwrap();

    let fake_bin = tmp.path().join("fake_bin");
    write_exec_shim(&fake_bin, "cargo", &shim_py);

    env.set("PATH", prepend_to_path(&fake_bin));
    env.set("CARGO_BUILD_JOBS", "2");
    env.set("CARGO_TARGET_DIR", tmp.path().join("live_ide_target"));
    env.remove("CARGO_ENCODED_RUSTFLAGS");
    env.remove("RUSTFLAGS");

    // Run lib test with `::` selector (neither RUSTFLAGS nor CARGO_ENCODED_RUSTFLAGS set -> reads `.cargo/config.toml`)
    let res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:src/lib.rs::double",
        "src/lib.rs::tests::test_double",
        Some("src/lib.rs"),
        true,
        1,
        None,
    );
    assert!(res.pytest_passed && res.proof_status == "pass", "{:?}", res);

    let recs = read_jsonl_records(&log_file);
    assert!(
        recs.len() >= 2,
        "Expected baseline + sandbox cargo calls, got {}",
        recs.len()
    );

    let baseline = &recs[0];
    let baseline_args: Vec<&str> = baseline["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(baseline_args.contains(&"--lib"), "{:?}", baseline_args);
    assert!(
        baseline_args.contains(&"tests::test_double"),
        "{:?}",
        baseline_args
    );
    assert_eq!(
        baseline["CARGO_BUILD_JOBS"].as_str(),
        Some("2"),
        "CARGO_BUILD_JOBS must NOT be forced to 1"
    );
    assert_eq!(
        baseline["CARGO_ENCODED_RUSTFLAGS"].as_str(),
        None,
        "Sandboxed Baseline must NOT inject CARGO_ENCODED_RUSTFLAGS (--cap-lints=allow)"
    );
    assert_eq!(
        baseline["lock_exists"].as_bool(),
        Some(true),
        "Sandboxed Baseline must hold external per-repo Cargo lock"
    );

    let sandbox_call = recs.last().unwrap();
    assert_eq!(
        sandbox_call["CARGO_BUILD_JOBS"].as_str(),
        Some("2"),
        "Sandbox Cargo must NOT force CARGO_BUILD_JOBS=1"
    );
    assert_eq!(
        sandbox_call["CARGO_ENCODED_RUSTFLAGS"].as_str(),
        Some("-C\x1flink-arg=-fuse-ld=lld\x1f--cfg\x1ftokio_unstable\x1f--cap-lints=allow"),
        "Sandbox Cargo must preserve `.cargo/config.toml` rustflags and append `--cap-lints=allow`"
    );
    assert_eq!(sandbox_call["RUSTFLAGS"].as_str(), None);
    assert_eq!(
        sandbox_call["lock_exists"].as_bool(),
        Some(true),
        "Per-repo Cargo lock must be held BEFORE Cargo runs"
    );
    let sandbox_target = sandbox_call["CARGO_TARGET_DIR"].as_str().unwrap();
    assert!(
        sandbox_target.contains("mut_target") && sandbox_target.ends_with(&cache_key),
        "Sandbox Cargo must redirect CARGO_TARGET_DIR to external OS-cache mut_target/<sha12>, got: {}",
        sandbox_target
    );

    // Also verify integration test target (`--test it_check`) + RUSTFLAGS preservation
    fs::write(&log_file, "").unwrap();
    env.set("RUSTFLAGS", "-C debuginfo=1");
    let it_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:src/lib.rs::double",
        "tests/it_check.rs::test_it",
        Some("src/lib.rs"),
        true,
        1,
        None,
    );
    assert!(it_res.pytest_passed, "{:?}", it_res);
    let it_recs = read_jsonl_records(&log_file);
    let it_sandbox = it_recs.last().unwrap();
    let it_args: Vec<&str> = it_sandbox["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        it_args.windows(2).any(|w| w == ["--test", "it_check"]),
        "Expected `--test it_check` in {:?}",
        it_args
    );
    assert_eq!(
        it_sandbox["CARGO_ENCODED_RUSTFLAGS"].as_str(),
        Some("-C\x1fdebuginfo=1\x1f--cap-lints=allow")
    );

    // Also verify existing CARGO_ENCODED_RUSTFLAGS takes precedence and appends `--cap-lints=allow`
    fs::write(&log_file, "").unwrap();
    env.set("CARGO_ENCODED_RUSTFLAGS", "-C\x1fopt-level=2");
    let enc_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:src/lib.rs::double",
        "tests/it_check.rs::test_it",
        Some("src/lib.rs"),
        true,
        1,
        None,
    );
    assert!(enc_res.pytest_passed, "{:?}", enc_res);
    let enc_recs = read_jsonl_records(&log_file);
    let enc_sandbox = enc_recs.last().unwrap();
    assert_eq!(
        enc_sandbox["CARGO_ENCODED_RUSTFLAGS"].as_str(),
        Some("-C\x1fopt-level=2\x1f--cap-lints=allow")
    );
}

#[test]
fn test_python_runner_wires_pyshim_and_sandbox_redirect_env_vars() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("py_editable_repo");
    fs::create_dir_all(repo.join("src/my_pkg")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("src/my_pkg/__init__.py"), "").unwrap();
    fs::write(
        repo.join("src/my_pkg/calc.py"),
        "def compute(x):\n    return x + 10\n",
    )
    .unwrap();

    let env_log = tmp.path().join("py_sandbox_env.jsonl");
    let orig_src_str = repo.join("src").to_string_lossy().replace('\\', "\\\\");
    let env_log_str = env_log.to_string_lossy().replace('\\', "\\\\");
    // Simulate an editable install where orig_repo/src is injected at sys.path[0].
    // With pyshim/sitecustomize.py prepended ahead of sandbox_root in PYTHONPATH (using
    // closure-local redirect literals — NEVER leaking REBUT_ORIG_REPO / REBUT_SANDBOX_REPO
    // into child os.environ), RebutSandboxMetaFinder redirects the import to the mutated sandbox!
    fs::write(
        repo.join("tests/test_calc.py"),
        format!(
            r#"import json, os, sys

ORIG_SRC = "{}"
if ORIG_SRC not in sys.path:
    sys.path.insert(0, ORIG_SRC)

from my_pkg.calc import compute

def test_compute():
    rec = {{
        "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
        "REBUT_ORIG_REPO": os.environ.get("REBUT_ORIG_REPO"),
        "REBUT_SANDBOX_REPO": os.environ.get("REBUT_SANDBOX_REPO"),
        "has_meta_finder": any(type(f).__name__ == "RebutSandboxMetaFinder" for f in sys.meta_path),
        "calc_file": sys.modules["my_pkg.calc"].__file__,
    }}
    with open("{}", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    assert compute(5) == 15
"#,
            orig_src_str, env_log_str
        ),
    )
    .unwrap();

    let res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:src/my_pkg/calc.py::compute",
        "tests/test_calc.py",
        Some("src/my_pkg/calc.py"),
        true,
        2,
        None,
    );
    assert!(
        res.pytest_passed && res.proof_status == "pass",
        "Python editable-style test must pass and kill mutants in sandbox: {:?}",
        res
    );
    let mut_proof = res.mutation_proof.expect("mutation_proof expected");
    assert!(
        mut_proof.mutants_killed > 0,
        "Sandbox pyshim must redirect editable imports so mutants are killed: {:?}",
        mut_proof
    );

    let recs = read_jsonl_records(&env_log);
    assert!(
        !recs.is_empty(),
        "Sandbox Python run must have recorded pyshim telemetry"
    );
    let first = &recs[0];
    assert_eq!(
        first["has_meta_finder"].as_bool(),
        Some(true),
        "pyshim/sitecustomize.py must install RebutSandboxMetaFinder"
    );
    assert!(
        first["REBUT_ORIG_REPO"].is_null(),
        "Pillar 2: REBUT_ORIG_REPO must NEVER be exposed in child os.environ"
    );
    assert!(
        first["REBUT_SANDBOX_REPO"].is_null(),
        "Pillar 2: REBUT_SANDBOX_REPO must NEVER be exposed in child os.environ"
    );

    let py_paths: Vec<PathBuf> = std::env::split_paths(first["PYTHONPATH"].as_str().unwrap()).collect();
    assert!(
        py_paths.len() >= 2,
        "PYTHONPATH must have pyshim + sandbox_root: {:?}",
        py_paths
    );
    assert!(
        py_paths[0]
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("rebut_mut_pyshim_")),
        "PYTHONPATH[0] must be pyshim dir ahead of sandbox_root, got: {:?}",
        py_paths
    );
    assert!(
        py_paths[1]
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("rebut_mut_sandbox_")),
        "PYTHONPATH[1] must be sandbox_root, got: {:?}",
        py_paths
    );
    let calc_file_low = first["calc_file"].as_str().unwrap_or("").to_ascii_lowercase();
    assert!(
        calc_file_low.contains("rebut_mut_sandbox_"),
        "Editable import must resolve inside sandbox, got: {}",
        calc_file_low
    );
}

#[test]
fn test_ts_js_monorepo_upward_node_bin_selector_and_mts_cts_cjs() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("ts_monorepo");
    let pkg_a = repo.join("packages/pkg-a");
    fs::create_dir_all(pkg_a.join("node_modules/.bin")).unwrap();
    fs::create_dir_all(pkg_a.join("src")).unwrap();
    fs::create_dir_all(pkg_a.join("tests")).unwrap();

    fs::write(
        pkg_a.join("src/math.mts"),
        "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
    )
    .unwrap();
    fs::write(
        pkg_a.join("tests/math.test.mts"),
        "import { add } from '../src/math.mts';\nexpect(add(2, 3)).toBe(5);\n",
    )
    .unwrap();
    fs::write(
        pkg_a.join("tests/math.test.cts"),
        "const { add } = require('../src/math.mts');\nexpect(add(2, 3)).toBe(5);\n",
    )
    .unwrap();
    fs::write(
        pkg_a.join("tests/math.test.cjs"),
        "const { add } = require('../src/math.mts');\nexpect(add(2, 3)).toBe(5);\n",
    )
    .unwrap();

    let log_file = tmp.path().join("vitest_calls.jsonl");
    let shim_py = tmp.path().join("fake_vitest.py");
    fs::write(
        &shim_py,
        format!(
            r#"import json, os, sys
rec = {{"cwd": os.getcwd(), "args": sys.argv[1:]}}
with open(r"{}", "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")
math_path = os.path.join(os.getcwd(), "src", "math.mts")
src = open(math_path, encoding="utf-8").read() if os.path.exists(math_path) else ""
if "__REBUT_PROBE__" in src:
    sys.stderr.write("__REBUT_PROBE__\n")
    sys.exit(1)
print("PASS")
sys.exit(0)
"#,
            log_file.display()
        ),
    )
    .unwrap();
    write_exec_shim(&pkg_a.join("node_modules/.bin"), "vitest", &shim_py);

    // 1. `.mts` with `-t <selector>`
    let mts_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:packages/pkg-a/src/math.mts::add",
        "packages/pkg-a/tests/math.test.mts::adds numbers",
        Some("packages/pkg-a/src/math.mts"),
        false,
        1,
        None,
    );
    assert!(mts_res.pytest_passed, "mts run failed: {:?}", mts_res);

    // 2. `.cts`
    let cts_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:packages/pkg-a/src/math.mts::add",
        "packages/pkg-a/tests/math.test.cts",
        Some("packages/pkg-a/src/math.mts"),
        false,
        1,
        None,
    );
    assert!(cts_res.pytest_passed, "cts run failed: {:?}", cts_res);

    // 3. `.cjs`
    let cjs_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:packages/pkg-a/src/math.mts::add",
        "packages/pkg-a/tests/math.test.cjs",
        Some("packages/pkg-a/src/math.mts"),
        false,
        1,
        None,
    );
    assert!(cjs_res.pytest_passed, "cjs run failed: {:?}", cjs_res);

    let recs = read_jsonl_records(&log_file);
    assert_eq!(
        recs.len(),
        6,
        "All 3 extensions (.mts, .cts, .cjs) must invoke upward pkg-a vitest bin (baseline + unconditional Entry-Trap probe each)"
    );

    let base_cwd_norm = recs[0]["cwd"].as_str().unwrap().replace('\\', "/");
    assert!(
        base_cwd_norm.ends_with("/packages/pkg-a"),
        "Sandboxed vitest baseline cwd must resolve to packages/pkg-a inside sandbox, got: {}",
        base_cwd_norm
    );
    let _ = &pkg_a;
    let mts_args: Vec<&str> = recs[0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        mts_args,
        vec!["run", "tests/math.test.mts", "-t", "adds numbers"]
    );

    let cts_args: Vec<&str> = recs[2]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cts_args, vec!["run", "tests/math.test.cts"]);

    let cjs_args: Vec<&str> = recs[4]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cjs_args, vec!["run", "tests/math.test.cjs"]);
}

#[test]
fn test_go_runner_nearest_go_mod_count1_vet_off_and_zero_test_rejection() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut env = EnvGuard::new();

    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("go_monorepo");
    let svc_dir = repo.join("services/billing");
    let pkg_dir = svc_dir.join("pkg/calc");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        svc_dir.join("go.mod"),
        "module example.com/billing\n\ngo 1.22\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("calc.go"),
        "package calc\n\nfunc Add(a int, b int) int {\n\treturn a + b\n}\n",
    )
    .unwrap();
    fs::write(
        pkg_dir.join("calc_test.go"),
        r#"package calc

import "testing"

func TestAdd(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatalf("unexpected result")
	}
}
"#,
    )
    .unwrap();

    let log_file = tmp.path().join("go_calls.jsonl");
    let mode_file = tmp.path().join("go_mode.txt");
    fs::write(&mode_file, "normal").unwrap();

    let shim_py = tmp.path().join("fake_go.py");
    fs::write(
        &shim_py,
        format!(
            r#"import json, os, sys
log_path = r"{}"
mode_path = r"{}"
mode = open(mode_path, encoding="utf-8").read().strip()
rec = {{
    "cwd": os.getcwd(),
    "args": sys.argv[1:],
    "GO111MODULE": os.environ.get("GO111MODULE"),
    "GOCACHE": os.environ.get("GOCACHE"),
}}
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")

if mode == "no_test_files":
    print("?   \texample.com/billing/pkg/calc\t[no test files]")
    sys.exit(0)
if mode == "no_tests_to_run":
    print("testing: warning: no tests to run")
    print("PASS")
    print("ok  \texample.com/billing/pkg/calc\t0.001s")
    sys.exit(0)

# Normal mode: inspect calc.go in cwd/pkg/calc (or cwd) to kill mutants!
calc_candidates = [
    os.path.join(os.getcwd(), "pkg", "calc", "calc.go"),
    os.path.join(os.getcwd(), "calc.go"),
]
src = ""
for p in calc_candidates:
    if os.path.exists(p):
        src = open(p, encoding="utf-8").read()
        break
if "__REBUT_PROBE__" in src:
    sys.stderr.write("__REBUT_PROBE__\n")
    print("--- FAIL: TestAdd (0.00s)\nFAIL\texample.com/billing/pkg/calc\t0.002s")
    sys.exit(1)
elif "a + b" in src:
    print("ok  \texample.com/billing/pkg/calc\t0.002s")
    sys.exit(0)
else:
    print("--- FAIL: TestAdd (0.00s)\nFAIL\texample.com/billing/pkg/calc\t0.002s")
    sys.exit(1)
"#,
            log_file.display(),
            mode_file.display()
        ),
    )
    .unwrap();

    let fake_bin = tmp.path().join("fake_go_bin");
    write_exec_shim(&fake_bin, "go", &shim_py);

    env.remove("GOROOT");
    env.remove("GO111MODULE");
    env.remove("GOCACHE");
    env.set("PATH", prepend_to_path(&fake_bin));

    // 1. Submodule with `services/billing/go.mod`: baseline + mutant
    let res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:services/billing/pkg/calc/calc.go::Add",
        "services/billing/pkg/calc/calc_test.go",
        Some("services/billing/pkg/calc/calc.go"),
        true,
        1,
        None,
    );
    assert!(
        res.pytest_passed && res.proof_status == "pass",
        "Go module test should pass: {:?}",
        res
    );

    let recs = read_jsonl_records(&log_file);
    assert!(
        recs.len() >= 2,
        "Expected baseline + sandbox go calls, got {}",
        recs.len()
    );

    let base_rec = &recs[0];
    let base_args: Vec<&str> = base_rec["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let go_base_cwd = base_rec["cwd"].as_str().unwrap().replace('\\', "/");
    assert!(
        go_base_cwd.ends_with("/services/billing"),
        "Sandboxed Go cwd must be nearest go.mod directory (services/billing), got: {}",
        go_base_cwd
    );
    let _ = &svc_dir;
    assert_eq!(
        base_rec["GO111MODULE"].as_str(),
        None,
        "GO111MODULE must NOT be set to off when nearest go.mod exists"
    );
    assert_eq!(
        base_rec["GOCACHE"].as_str(),
        None,
        "System GOCACHE must NOT be overwritten"
    );
    assert!(
        base_args.contains(&"-count=1"),
        "Baseline Go call must pass -count=1: {:?}",
        base_args
    );
    assert!(
        !base_args.contains(&"-vet=off"),
        "Baseline Go call must NEVER pass -vet=off: {:?}",
        base_args
    );
    assert!(
        base_args.contains(&"./pkg/calc"),
        "Go pkg_arg must be ./pkg/calc relative to nearest go.mod: {:?}",
        base_args
    );

    let mut_rec = recs.last().unwrap();
    let mut_args: Vec<&str> = mut_rec["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        mut_args.contains(&"-count=1"),
        "Mutant Go call must pass -count=1: {:?}",
        mut_args
    );
    assert!(
        mut_args.contains(&"-vet=off"),
        "Mutant/Probe Go call MUST pass -vet=off: {:?}",
        mut_args
    );
    assert_eq!(
        mut_rec["GO111MODULE"].as_str(),
        None,
        "GO111MODULE must NOT be set to off in sandbox when go.mod exists"
    );

    // 2. `[no test files]` baseline rejection
    fs::write(&mode_file, "no_test_files").unwrap();
    let no_files_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:services/billing/pkg/calc/calc.go::Add",
        "services/billing/pkg/calc/calc_test.go",
        Some("services/billing/pkg/calc/calc.go"),
        false,
        1,
        None,
    );
    assert!(
        !no_files_res.pytest_passed && no_files_res.proof_status == "fail",
        "`[no test files]` must fail baseline: {:?}",
        no_files_res
    );
    assert!(
        no_files_res.message.contains("ran 0 tests"),
        "Expected 0-test message for `[no test files]`, got: {}",
        no_files_res.message
    );

    // 3. `testing: warning: no tests to run` baseline rejection
    fs::write(&mode_file, "no_tests_to_run").unwrap();
    let no_run_res = MicroMutationGate::verify_proof(
        &repo,
        "FUNC:services/billing/pkg/calc/calc.go::Add",
        "services/billing/pkg/calc/calc_test.go",
        Some("services/billing/pkg/calc/calc.go"),
        false,
        1,
        None,
    );
    assert!(
        !no_run_res.pytest_passed && no_run_res.proof_status == "fail",
        "`testing: warning: no tests to run` must fail baseline: {:?}",
        no_run_res
    );
    assert!(
        no_run_res.message.contains("ran 0 tests"),
        "Expected 0-test message for `no tests to run`, got: {}",
        no_run_res.message
    );

    // 4. Standalone Go repo with NO `go.mod` -> sets GO111MODULE=off
    fs::write(&mode_file, "normal").unwrap();
    fs::write(&log_file, "").unwrap();
    let no_mod_repo = tmp.path().join("go_no_mod");
    fs::create_dir_all(&no_mod_repo).unwrap();
    fs::write(
        no_mod_repo.join("calc.go"),
        "package calc\n\nfunc Add(a int, b int) int {\n\treturn a + b\n}\n",
    )
    .unwrap();
    fs::write(
        no_mod_repo.join("calc_test.go"),
        "package calc\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal() } }\n",
    )
    .unwrap();

    let no_mod_res = MicroMutationGate::verify_proof(
        &no_mod_repo,
        "FUNC:calc.go::Add",
        "calc_test.go",
        Some("calc.go"),
        false,
        1,
        None,
    );
    assert!(no_mod_res.pytest_passed, "{:?}", no_mod_res);
    let no_mod_recs = read_jsonl_records(&log_file);
    assert_eq!(no_mod_recs[0]["GO111MODULE"].as_str(), Some("off"));
}

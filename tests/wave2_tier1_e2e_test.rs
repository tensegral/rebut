use rebut::analyzers::mutation::{MicroMutationGate, MutationSandbox};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::SystemTime;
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
        // SAFETY: All in-process env mutations hold `ENV_LOCK` and execute under `--test-threads=1`.
        unsafe {
            std::env::set_var(key, val);
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, orig) in self.saved.iter().rev() {
            // SAFETY: Restoring original environment state under `ENV_LOCK`.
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

fn parse_rebut_json(stdout: &[u8]) -> serde_json::Value {
    let raw = String::from_utf8_lossy(stdout);
    serde_json::from_str(raw.trim()).unwrap_or_else(|e| {
        panic!("Failed to parse rebut JSON output ({}):\n{}", e, raw);
    })
}

fn snapshot_dir_entries(dir: &Path) -> Vec<(String, Option<SystemTime>)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, Option<SystemTime>)> = entries
        .flatten()
        .map(|ent| {
            let name = ent.file_name().to_string_lossy().to_string();
            let mtime = ent.metadata().ok().and_then(|m| m.modified().ok());
            (name, mtime)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn git_status_porcelain(repo: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["status", "--porcelain"])
        .output()
        .expect("git status --porcelain failed");
    assert!(
        out.status.success(),
        "git status failed for {}: {}",
        repo.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// Wave 2 Exit Gate #1: Real Rust 80-crate dogfood on `C:\Users\nguye\Project\rebut` itself.
/// Proves Cargo warmup + isolated `REBUT_STATE_DIR/mut_target` + sandbox baseline + mutant
/// evaluation succeed without timeout, with 0 bytes touched in the live working tree and 0 writes
/// to live `target/` during sandbox mutation.
#[test]
fn test_e2e_rust_dogfood_rebut_80_crates_live_tree_and_target_untouched() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut env = EnvGuard::new();

    let rebut_repo = {
        let live = PathBuf::from(r"C:\Users\nguye\Project\rebut");
        if live.join("Cargo.toml").is_file() && live.join("src/foundation/diag.rs").is_file() {
            live
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        }
    };

    let state_tmp = tempdir().expect("create REBUT_STATE_DIR tempdir");
    env.set("REBUT_STATE_DIR", state_tmp.path());
    // Thermal safety cap for nested Cargo compilation.
    env.set("CARGO_BUILD_JOBS", "2");
    env.set("RAYON_NUM_THREADS", "2");

    let diag_rs_path = rebut_repo.join("src/foundation/diag.rs");
    let diag_bytes_before = fs::read(&diag_rs_path).expect("read src/foundation/diag.rs");
    let diag_mtime_before = fs::metadata(&diag_rs_path)
        .expect("stat src/foundation/diag.rs")
        .modified()
        .expect("mtime src/foundation/diag.rs");
    let git_status_before = git_status_porcelain(&rebut_repo);

    // 1. Full `verify_proof` on real `rebut` crate (`src/foundation/diag.rs::debug_enabled_for_value`).
    let res = MicroMutationGate::verify_proof(
        &rebut_repo,
        "FUNC:src/foundation/diag.rs::debug_enabled_for_value",
        "src/foundation/diag.rs::foundation::diag::tests::test_debug_filter_parsing",
        Some("src/foundation/diag.rs"),
        true,
        2,
        None,
    );

    assert!(
        res.pytest_passed,
        "rebut dogfood baseline must pass: {}",
        res.message
    );
    assert_eq!(
        res.proof_status, "pass",
        "rebut dogfood verify_proof must pass without timeout: {:?}",
        res
    );
    let mproof = res
        .mutation_proof
        .as_ref()
        .expect("mutation_proof must be populated");
    assert!(
        mproof.mutants_total >= 1 && mproof.mutants_killed >= 1,
        "rebut dogfood must evaluate and kill real mutants (no timeout): {:?}",
        mproof
    );
    assert!(
        state_tmp.path().join("mut_target").is_dir(),
        "Rust sandbox warmup/mutants must compile into isolated REBUT_STATE_DIR/mut_target"
    );
    assert!(
        !state_tmp.path().join(".cargo_mut_target.lock").exists(),
        ".cargo_mut_target.lock must be released cleanly"
    );

    // 2. Verify sandbox mutation leaves live `target/` 100% untouched (fast warm run ~2s).
    let live_target_deps = rebut_repo.join("target").join("debug").join("deps");
    let deps_before = snapshot_dir_entries(&live_target_deps);

    let eval_res = MicroMutationGate::evaluate_mutations(
        &rebut_repo,
        "FUNC:src/foundation/diag.rs::debug_enabled_for_value",
        "src/foundation/diag.rs",
        "src/foundation/diag.rs::foundation::diag::tests::test_debug_filter_parsing",
        1,
        None,
    );
    assert!(
        eval_res.mutants_killed >= 1,
        "Warm sandbox evaluate_mutations must kill mutant: {:?}",
        eval_res
    );

    let deps_after = snapshot_dir_entries(&live_target_deps);
    assert_eq!(
        deps_before, deps_after,
        "Sandbox mutation MUST NOT touch a single file in live target/debug/deps!"
    );

    // 3. Live working tree must remain 100% untouched (0 bytes modified).
    assert_eq!(
        git_status_porcelain(&rebut_repo),
        git_status_before,
        "rebut dogfood must leave `git status --porcelain` completely unchanged"
    );
    assert_eq!(
        fs::read(&diag_rs_path).unwrap(),
        diag_bytes_before,
        "Live src/foundation/diag.rs bytes must be untouched"
    );
    assert_eq!(
        fs::metadata(&diag_rs_path).unwrap().modified().unwrap(),
        diag_mtime_before,
        "Live src/foundation/diag.rs mtime must be untouched"
    );
}

/// Wave 2 Exit Gate #2: Python editable package (`.pth` editable install mechanism used by
/// `uv` / `pip install -e .`). The package lives in a non-standard `packages/` dir reachable ONLY
/// via an external `site_pkgs/editable_billing.pth` pointing at `orig_repo/packages`;
/// `pyshim/sitecustomize.py` MUST intercept the editable import into the sandbox so mutants are
/// killed while `orig_repo` stays untouched.
#[test]
fn test_e2e_python_editable_pth_install_kills_mutants_via_pyshim() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("orig_py_repo");
    let pkg_dir = repo.join("packages/editable_billing");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    fs::write(pkg_dir.join("__init__.py"), "").unwrap();
    let orig_calc = "def total_with_tax(amount: int, tax: int) -> int:\n    return amount + tax\n";
    let calc_path = pkg_dir.join("calc.py");
    fs::write(&calc_path, orig_calc).unwrap();

    // Create external `site_pkgs` directory containing a real `.pth` pointing at
    // `orig_repo/packages` (exact editable install mechanism of `pip install -e .` / `uv`),
    // and load it via stdlib `site.addsitedir` in `conftest.py` without hiding the user's
    // installed `pytest` under `PYTHONUSERBASE`.
    let site_pkgs = dir.path().join("external_site_pkgs");
    fs::create_dir_all(&site_pkgs).unwrap();
    let orig_packages_canon =
        MutationSandbox::strip_windows_verbatim_prefix(fs::canonicalize(repo.join("packages")).unwrap());
    fs::write(
        site_pkgs.join("editable_billing.pth"),
        format!("{}\n", orig_packages_canon.display()),
    )
    .unwrap();

    fs::write(
        repo.join("rebut.toml"),
        "[runners]\nsandbox_env_allowlist = [\"REBUT_TEST_EDITABLE_SITE\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/conftest.py"),
        r#"import os, site

editable_site = os.environ.get("REBUT_TEST_EDITABLE_SITE")
if editable_site:
    site.addsitedir(editable_site)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_billing.py"),
        r#"from editable_billing.calc import total_with_tax

def test_total_with_tax():
    assert total_with_tax(100, 15) == 115
    assert total_with_tax(20, 5) == 25
"#,
    )
    .unwrap();

    let mtime_before = fs::metadata(&calc_path).unwrap().modified().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "verify-proof",
            "--path",
            &repo.to_string_lossy(),
            "--target",
            "FUNC:packages/editable_billing/calc.py::total_with_tax",
            "--test",
            "tests/test_billing.py",
            "--file",
            "packages/editable_billing/calc.py",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--trust-repo-config",
            "--json",
        ])
        .env("REBUT_TEST_EDITABLE_SITE", &site_pkgs)
        .env("PYTHONPATH", &site_pkgs)
        .output()
        .expect("run rebut verify-proof for Python editable package");

    assert!(
        out.status.success(),
        "rebut CLI failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let json = parse_rebut_json(&out.stdout);
    assert_eq!(json["proof_status"], "pass", "{}", json);
    assert_eq!(json["proof_grade"], "TITANIUM", "{}", json);
    assert!(
        json["mutation_proof"]["mutants_killed"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "pyshim/sitecustomize.py must intercept .pth editable import so mutants are killed: {}",
        json
    );
    assert_eq!(json["mutation_proof"]["mutants_survived"], 0, "{}", json);
    assert!(
        !json.to_string().contains("Unexpected vitest args"),
        "Vitest shim MUST execute tests/math.test.js cleanly rather than failing arg checks: {}",
        json
    );

    // Original live repo file must remain 100% untouched.
    assert_eq!(fs::read_to_string(&calc_path).unwrap(), orig_calc);
    assert_eq!(
        fs::metadata(&calc_path).unwrap().modified().unwrap(),
        mtime_before
    );
}

/// Wave 2 Exit Gate #3: TypeScript/JS monorepo (`packages/pkg-a/node_modules/.bin/vitest` +
/// depth-2 `packages/pkg-a/node_modules/helper-lib` dependency) executed via real `node`!
#[test]
fn test_e2e_ts_js_monorepo_upward_bin_and_depth3_node_modules() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("ts_monorepo_e2e");
    let pkg_a = repo.join("packages/pkg-a");
    fs::create_dir_all(pkg_a.join("src")).unwrap();
    fs::create_dir_all(pkg_a.join("tests")).unwrap();
    fs::create_dir_all(pkg_a.join("node_modules/.bin")).unwrap();
    fs::create_dir_all(pkg_a.join("node_modules/helper-lib")).unwrap();

    fs::write(
        pkg_a.join("node_modules/helper-lib/index.js"),
        "module.exports = { bonus: 10 };\n",
    )
    .unwrap();

    let orig_math = "function computeTotal(a, b) {\n  return a + b;\n}\nmodule.exports = { computeTotal };\n";
    let math_path = pkg_a.join("src/math.js");
    fs::write(&math_path, orig_math).unwrap();

    fs::write(
        pkg_a.join("tests/math.test.js"),
        r#"const assert = require("assert");
const { bonus } = require("helper-lib");
const { computeTotal } = require("../src/math.js");

assert.strictEqual(computeTotal(4, 6) + bonus, 20);
assert.strictEqual(computeTotal(2, 3), 5);
console.log("PASS: math.test.js");
"#,
    )
    .unwrap();

    // Real Node-backed `packages/pkg-a/node_modules/.bin/vitest` validating upward `.bin`
    // discovery, package cwd, `-t <selector>`, and depth-2 `node_modules` resolution.
    let vitest_js = dir.path().join("node_vitest_runner.js");
    fs::write(
        &vitest_js,
        r#"const { execFileSync } = require("child_process");
const path = require("path");
const args = process.argv.slice(2);
if (args[0] !== "run" || args[1] !== "tests/math.test.js" || args[2] !== "-t" || args[3] !== "adds totals") {
  console.error("Unexpected vitest args:", JSON.stringify(args));
  process.exit(2);
}
try {
  execFileSync(process.execPath, [path.join(process.cwd(), args[1])], {
    cwd: process.cwd(),
    stdio: "inherit",
  });
} catch (err) {
  process.exit(err.status || 1);
}
"#,
    )
    .unwrap();

    let bin_dir = pkg_a.join("node_modules/.bin");
    #[cfg(windows)]
    {
        fs::write(
            bin_dir.join("vitest.cmd"),
            format!("@echo off\r\nnode \"{}\" %*\r\n", vitest_js.display()),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = bin_dir.join("vitest");
        fs::write(
            &shim,
            format!("#!/bin/sh\nexec node \"{}\" \"$@\"\n", vitest_js.display()),
        )
        .unwrap();
        let mut perms = fs::metadata(&shim).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&shim, perms).unwrap();
    }

    let out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "verify-proof",
            "--path",
            &repo.to_string_lossy(),
            "--target",
            "FUNC:packages/pkg-a/src/math.js::computeTotal",
            "--test",
            "packages/pkg-a/tests/math.test.js::adds totals",
            "--file",
            "packages/pkg-a/src/math.js",
            "--mutation-check",
            "--max-mutants",
            "2",
            "--trust-repo-config",
            "--json",
        ])
        .output()
        .expect("run rebut verify-proof on TS/JS monorepo");

    assert!(
        out.status.success(),
        "TS/JS monorepo verify-proof failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let json = parse_rebut_json(&out.stdout);
    assert_eq!(json["proof_status"], "pass", "{}", json);
    assert_eq!(json["proof_grade"], "TITANIUM", "{}", json);
    assert!(
        json["mutation_proof"]["mutants_killed"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "Expected TS/JS monorepo mutants to be killed: {}",
        json
    );
    assert_eq!(json["mutation_proof"]["mutants_survived"], 0, "{}", json);
    assert!(
        !json.to_string().contains("Unexpected vitest args"),
        "Vitest shim MUST execute tests/math.test.js cleanly rather than failing arg checks: {}",
        json
    );

    // Original source & `node_modules` dependency must remain untouched after sandbox drop.
    assert_eq!(fs::read_to_string(&math_path).unwrap(), orig_math);
    assert_eq!(
        fs::read_to_string(pkg_a.join("node_modules/helper-lib/index.js")).unwrap(),
        "module.exports = { bonus: 10 };\n"
    );
}

/// Wave 2 Exit Gate #4: Go subpackage (`internal/calc`) under root `go.mod` exercising ALL 3
/// phases (`Baseline`, `Probe` via dynamic map dispatch, and `Mutant`):
/// - Rejects `GO111MODULE=off` when `go.mod` exists up-tree
/// - Defeats `(cached)` false-survivals via `-count=1` on every phase
/// - Omits `-vet=off` on Baseline, passes `-vet=off` on Probe & Mutant
/// - Kills mutants cleanly while leaving live `internal/calc/calc.go` untouched.
#[test]
fn test_e2e_go_subpackage_go_mod_count1_and_vet_off_probe_mutant() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("go_e2e_repo");
    let pkg_dir = repo.join("internal/calc");
    fs::create_dir_all(&pkg_dir).unwrap();

    fs::write(repo.join("go.mod"), "module example.com/e2ego\n\ngo 1.22\n").unwrap();
    // Indirect dispatch via `ops` map forces Entry-Trap (`RunnerPhase::Probe`) before mutation loop!
    let orig_go = r#"package calc

func Compute(a int, b int) int {
	return a + b
}

var Ops = map[string]func(int, int) int{
	"add": Compute,
}
"#;
    let calc_go = pkg_dir.join("calc.go");
    fs::write(&calc_go, orig_go).unwrap();

    fs::write(
        pkg_dir.join("calc_test.go"),
        r#"package calc

import "testing"

func TestDispatch(t *testing.T) {
	if Ops["add"](2, 3) != 5 {
		t.Fatalf("expected 5")
	}
}
"#,
    )
    .unwrap();

    // Check whether a real `go` binary is installed; when absent on Windows host, use a strict
    // Python-backed `go` shim that enforces GO111MODULE, `-count=1` cache defeat, `-vet=off`
    // phase policy, and evaluates `internal/calc/calc.go` in cwd.
    let has_real_go = Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());

    let log_path = dir.path().join("go_e2e_invocations.jsonl");
    let cache_path = dir.path().join("go_e2e_cache.json");
    let fake_bin = dir.path().join("go_shim_bin");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rebut"));
    cmd.args([
        "verify-proof",
        "--path",
        &repo.to_string_lossy(),
        "--target",
        "FUNC:internal/calc/calc.go::Compute",
        "--test",
        "internal/calc/calc_test.go",
        "--file",
        "internal/calc/calc.go",
        "--mutation-check",
        "--max-mutants",
        "2",
        "--json",
    ]);

    if !has_real_go {
        cmd.args(["--jobs", "1"]);
        fs::create_dir_all(&fake_bin).unwrap();
        let shim_py = dir.path().join("realistic_go_shim.py");
        fs::write(
            &shim_py,
            format!(
                r##"import json, os, sys

log_path = r"{}"
cache_path = r"{}"
args = sys.argv[1:]
cwd = os.getcwd()
rec = {{
    "cwd": cwd,
    "args": args,
    "GO111MODULE": os.environ.get("GO111MODULE"),
}}
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(rec) + "\n")

# (a) Fail if GO111MODULE=off when go.mod exists in cwd/up-tree.
if os.path.isfile(os.path.join(cwd, "go.mod")) and os.environ.get("GO111MODULE") == "off":
    print("go: GO111MODULE=off forbidden when go.mod is present", file=sys.stderr)
    sys.exit(2)

# (b) Simulate Go test caching: if -count=1 is missing and we saw a prior PASS, return (cached)!
has_count1 = "-count=1" in args
has_vet_off = "-vet=off" in args
cache = {{}}
if os.path.isfile(cache_path):
    cache = json.loads(open(cache_path, encoding="utf-8").read())
if not has_count1 and cache.get("passed"):
    print("ok  \texample.com/e2ego/internal/calc\t(cached)")
    sys.exit(0)

src_path = os.path.join(cwd, "internal", "calc", "calc.go")
src = open(src_path, encoding="utf-8").read()

# (c) Enforce `go vet` behavior: reject unreachable probe code unless `-vet=off` is supplied!
if "__REBUT_PROBE__" in src:
    if not has_vet_off:
        print("# example.com/e2ego/internal/calc\ninternal/calc/calc.go:4:2: unreachable code\nFAIL\texample.com/e2ego/internal/calc [build failed]")
        sys.exit(2)
    print("--- FAIL: TestDispatch (0.00s)\npanic: __REBUT_PROBE__\nFAIL\texample.com/e2ego/internal/calc\t0.001s")
    sys.exit(1)

# (d) Actually evaluate `Compute(2, 3) == 5` from `calc.go` in cwd.
if "return a + b" in src:
    cache["passed"] = True
    open(cache_path, "w", encoding="utf-8").write(json.dumps(cache))
    print("--- PASS: TestDispatch (0.00s)\nPASS\nok  \texample.com/e2ego/internal/calc\t0.002s")
    sys.exit(0)
else:
    print("--- FAIL: TestDispatch (0.00s)\n    calc_test.go:7: expected 5\nFAIL\texample.com/e2ego/internal/calc\t0.002s")
    sys.exit(1)
"##,
                log_path.display(),
                cache_path.display()
            ),
        )
        .unwrap();

        #[cfg(windows)]
        {
            fs::write(
                fake_bin.join("go.cmd"),
                format!("@echo off\r\npython \"{}\" %*\r\n", shim_py.display()),
            )
            .unwrap();
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let shim = fake_bin.join("go");
            fs::write(
                &shim,
                format!("#!/bin/sh\nexec python3 \"{}\" \"$@\"\n", shim_py.display()),
            )
            .unwrap();
            let mut perms = fs::metadata(&shim).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&shim, perms).unwrap();
        }
        cmd.env("PATH", prepend_to_path(&fake_bin));
    }

    let out = cmd
        .output()
        .expect("run rebut verify-proof on Go subpackage");
    assert!(
        out.status.success(),
        "Go subpackage verify-proof failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let json = parse_rebut_json(&out.stdout);
    assert_eq!(json["proof_status"], "pass", "{}", json);
    assert_eq!(json["proof_grade"], "TITANIUM", "{}", json);
    assert!(
        json["message"]
            .as_str()
            .unwrap_or("")
            .contains("entry-trap probe"),
        "Expected runtime entry-trap probe confirmation in message: {}",
        json
    );
    assert!(
        json["mutation_proof"]["mutants_killed"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "Expected Go subpackage mutants to be killed: {}",
        json
    );
    assert_eq!(json["mutation_proof"]["mutants_survived"], 0, "{}", json);
    assert!(
        !json.to_string().contains("Unexpected vitest args"),
        "Vitest shim MUST execute tests/math.test.js cleanly rather than failing arg checks: {}",
        json
    );

    if !has_real_go {
        let raw = fs::read_to_string(&log_path).expect("read go shim log");
        let recs: Vec<serde_json::Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // Expect Baseline + Entry-Trap Probe + >=1 Mutant
        assert!(
            recs.len() >= 3,
            "Expected Baseline + Probe + Mutant Go calls, got {}",
            recs.len()
        );
        let args_of = |rec: &serde_json::Value| -> Vec<String> {
            rec["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        let baseline_args = args_of(&recs[0]);
        assert!(baseline_args.contains(&"-count=1".to_string()));
        assert!(
            !baseline_args.contains(&"-vet=off".to_string()),
            "Baseline Go run must NOT pass -vet=off: {:?}",
            baseline_args
        );
        assert_ne!(recs[0]["GO111MODULE"].as_str(), Some("off"));

        for rec in &recs[1..] {
            let a = args_of(rec);
            assert!(
                a.contains(&"-count=1".to_string()),
                "Probe/Mutant Go call must pass -count=1: {:?}",
                a
            );
            assert!(
                a.contains(&"-vet=off".to_string()),
                "Probe/Mutant Go call must pass -vet=off: {:?}",
                a
            );
            assert_ne!(rec["GO111MODULE"].as_str(), Some("off"));
        }
    }

    assert_eq!(fs::read_to_string(&calc_go).unwrap(), orig_go);
}

/// Wave 2 Exit Gate #5: Fail-closed `sandbox = true` guarantee (never falls back to mutating the
/// live working tree on sandbox failure) AND `--keep-sandbox` CLI flag retains sandbox dirs on disk.
#[test]
fn test_e2e_fail_closed_sandbox_and_keep_sandbox_cli_flag() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("py_fail_closed_repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    let orig_src = "def inc(x: int) -> int:\n    return x + 1\n";
    let src_path = repo.join("src/inc.py");
    fs::write(&src_path, orig_src).unwrap();
    fs::write(
        repo.join("tests/test_inc.py"),
        "from src.inc import inc\n\ndef test_inc():\n    assert inc(5) == 6\n",
    )
    .unwrap();

    // Part A: Force `MutationSandbox::create` to fail by pointing OS temp dir env vars at a
    // regular file; `verify-proof` MUST fail closed with SANDBOX_ERROR and touch 0 bytes in repo.
    let temp_blocker = dir.path().join("not_a_temp_dir");
    fs::write(&temp_blocker, "blocker").unwrap();
    let mtime_before = fs::metadata(&src_path).unwrap().modified().unwrap();

    let fail_out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "verify-proof",
            "--path",
            &repo.to_string_lossy(),
            "--target",
            "FUNC:src/inc.py::inc",
            "--test",
            "tests/test_inc.py",
            "--file",
            "src/inc.py",
            "--mutation-check",
            "--max-mutants",
            "1",
            "--json",
        ])
        .env("TEMP", &temp_blocker)
        .env("TMP", &temp_blocker)
        .env("TMPDIR", &temp_blocker)
        .output()
        .expect("run rebut verify-proof with blocked temp dir");

    let fail_json = parse_rebut_json(&fail_out.stdout);
    assert_eq!(fail_json["status"], "error", "{}", fail_json);
    assert_eq!(fail_json["proof_status"], "fail", "{}", fail_json);
    assert_eq!(fail_json["proof_grade"], "FAILED", "{}", fail_json);
    assert!(
        fail_json["message"]
            .as_str()
            .unwrap_or("")
            .contains("SANDBOX_ERROR"),
        "Expected explicit SANDBOX_ERROR on sandbox failure, got: {}",
        fail_json
    );
    assert_eq!(fs::read_to_string(&src_path).unwrap(), orig_src);
    assert_eq!(
        fs::metadata(&src_path).unwrap().modified().unwrap(),
        mtime_before,
        "Fail-closed sandbox failure MUST NEVER touch live working tree"
    );

    // Part B: Verify `--keep-sandbox` CLI flag retains BOTH sandbox_dir and pyshim_dir on disk.
    let keep_tmp = tempdir().unwrap();
    let keep_out = Command::new(env!("CARGO_BIN_EXE_rebut"))
        .args([
            "--keep-sandbox",
            "-v",
            "verify-proof",
            "--path",
            &repo.to_string_lossy(),
            "--target",
            "FUNC:src/inc.py::inc",
            "--test",
            "tests/test_inc.py",
            "--file",
            "src/inc.py",
            "--mutation-check",
            "--max-mutants",
            "1",
            "--json",
        ])
        .env("TEMP", keep_tmp.path())
        .env("TMP", keep_tmp.path())
        .env("TMPDIR", keep_tmp.path())
        .output()
        .expect("run rebut --keep-sandbox verify-proof");

    assert!(
        keep_out.status.success(),
        "--keep-sandbox CLI run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&keep_out.stdout),
        String::from_utf8_lossy(&keep_out.stderr)
    );

    let keep_json = parse_rebut_json(&keep_out.stdout);
    assert_eq!(keep_json["proof_status"], "pass", "{}", keep_json);
    assert_eq!(keep_json["proof_grade"], "TITANIUM", "{}", keep_json);

    let stderr_str = String::from_utf8_lossy(&keep_out.stderr);
    assert!(
        stderr_str.contains("Keeping mutation sandbox"),
        "Expected debug log noting kept sandbox in stderr:\n{}",
        stderr_str
    );

    let kept_entries: Vec<String> = fs::read_dir(keep_tmp.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        kept_entries.iter().any(|n| n.starts_with("rebut_mut_sandbox_")),
        "--keep-sandbox must retain rebut_mut_sandbox_* dir on disk; found: {:?}",
        kept_entries
    );
    assert!(
        kept_entries.iter().any(|n| n.starts_with("rebut_mut_pyshim_")),
        "--keep-sandbox must retain rebut_mut_pyshim_* dir on disk; found: {:?}",
        kept_entries
    );
}

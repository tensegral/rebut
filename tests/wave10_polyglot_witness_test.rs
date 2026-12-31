//! Wave 3 (v1.1): Polyglot Core-4 Tier-A Runtime Counterexample Witness & `.git/config` Hardening E2E Suite.

use rebut::analyzers::mutation::MicroMutationGate;
use rebut::engines::rlvr_cert::{RlvrCertOptions, run_rlvr_cert};
use std::fs;
use std::path::Path;
use std::process::Command;

fn write_files(root: &Path, files: &[(&str, &str)]) {
    for (rel, content) in files {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&p, content).expect("write file");
    }
}

fn node_supports_native_ts() -> bool {
    let Ok(out) = Command::new("node")
        .args([
            "-e",
            "process.exit(Boolean(process.features && process.features.typescript) && typeof require('module').stripTypeScriptTypes === 'function' ? 0 : 1)",
        ])
        .output()
    else {
        return false;
    };
    out.status.success()
}

fn go_bin_available() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn test_js_tier_a_runtime_counterexample_witness_cjs_esm_and_security() {
    if Command::new("node").arg("--version").output().is_err() {
        if std::env::var_os("CI").is_some() {
            panic!("Node.js must be installed in CI for JS/TS Tier-A witness tests");
        }
        return;
    }

    // 1. CommonJS ROR off-by-one -> concrete runtime counterexample at score=100
    let td = tempfile::tempdir().expect("tempdir");
    write_files(
        td.path(),
        &[
            (
                "src/elig.js",
                "function isEligible(score) {\n  return score >= 100;\n}\nmodule.exports = { isEligible };\n",
            ),
            (
                "tests/elig.test.js",
                "const assert = require('assert');\nconst { isEligible } = require('../src/elig.js');\nassert.strictEqual(isEligible(150), true);\nassert.strictEqual(isEligible(50), false);\n",
            ),
        ],
    );

    let res = MicroMutationGate::verify_proof_with_options(
        td.path(),
        "FUNC:isEligible",
        "tests/elig.test.js",
        Some("src/elig.js"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp = res.mutation_proof.expect("mutation proof");
    let rt_witnesses: Vec<_> = mp
        .details
        .iter()
        .filter_map(|d| d.counterexample_witness.as_ref())
        .filter(|w| w.kind == "runtime_counterexample")
        .collect();
    assert!(
        !rt_witnesses.is_empty(),
        "Expected JS runtime_counterexample witness, got details: {:?}",
        mp.details
    );
    assert!(
        rt_witnesses.iter().any(|w| w.inputs_repr.contains("100")
            && w.head_outcome.as_deref() == Some("true")
            && w.mutant_outcome.as_deref() == Some("false")),
        "Expected isEligible(score=100) => head=true vs mut=false, got {:?}",
        rt_witnesses
    );

    // 2. Boolean LCR guard with inferred bool params (`canAccess(isAdmin, isActive)`)
    let td2 = tempfile::tempdir().expect("tempdir");
    write_files(
        td2.path(),
        &[
            (
                "src/acl.js",
                "function canAccess(isAdmin, isActive) {\n  return isAdmin && isActive;\n}\nmodule.exports = { canAccess };\n",
            ),
            (
                "tests/acl.test.js",
                "const assert = require('assert');\nconst { canAccess } = require('../src/acl.js');\nassert.strictEqual(canAccess(true, true), true);\nassert.strictEqual(canAccess(false, false), false);\n",
            ),
        ],
    );
    let res2 = MicroMutationGate::verify_proof_with_options(
        td2.path(),
        "FUNC:canAccess",
        "tests/acl.test.js",
        Some("src/acl.js"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp2 = res2.mutation_proof.expect("mutation proof");
    assert!(
        mp2.details.iter().any(|d| d
            .counterexample_witness
            .as_ref()
            .is_some_and(|w| w.kind == "runtime_counterexample")),
        "Expected JS LCR runtime_counterexample witness, got {:?}",
        mp2.details
    );

    // 3. Impure function referencing `process` must cleanly fall back to Tier-B hint
    let td3 = tempfile::tempdir().expect("tempdir");
    write_files(
        td3.path(),
        &[
            (
                "src/impure.js",
                "function checkEnv(score) {\n  const _p = process.pid;\n  return score >= 100 && _p > 0;\n}\nmodule.exports = { checkEnv };\n",
            ),
            (
                "tests/impure.test.js",
                "const assert = require('assert');\nconst { checkEnv } = require('../src/impure.js');\nassert.strictEqual(checkEnv(150), true);\nassert.strictEqual(checkEnv(50), false);\n",
            ),
        ],
    );
    let res3 = MicroMutationGate::verify_proof_with_options(
        td3.path(),
        "FUNC:checkEnv",
        "tests/impure.test.js",
        Some("src/impure.js"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp3 = res3.mutation_proof.expect("mutation proof");
    assert!(
        mp3.details
            .iter()
            .filter(|d| d.status == "survived")
            .all(|d| d
                .counterexample_witness
                .as_ref()
                .is_some_and(|w| w.kind == "boundary_gap_hint")),
        "Impure JS target must fall back to boundary_gap_hint: {:?}",
        mp3.details
    );

    // 4. ESM `export function` (`.mjs`) produces concrete runtime counterexample
    let td4 = tempfile::tempdir().expect("tempdir");
    write_files(
        td4.path(),
        &[
            (
                "src/limit.mjs",
                "export function withinLimit(count) {\n  return count <= 50;\n}\n",
            ),
            (
                "tests/limit.test.mjs",
                "import assert from 'node:assert/strict';\nimport { withinLimit } from '../src/limit.mjs';\nassert.equal(withinLimit(10), true);\nassert.equal(withinLimit(90), false);\n",
            ),
        ],
    );
    let res4 = MicroMutationGate::verify_proof_with_options(
        td4.path(),
        "FUNC:withinLimit",
        "tests/limit.test.mjs",
        Some("src/limit.mjs"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp4 = res4.mutation_proof.expect("mutation proof for ESM");
    assert!(
        mp4.details.iter().any(|d| d
            .counterexample_witness
            .as_ref()
            .is_some_and(|w| w.kind == "runtime_counterexample" && w.inputs_repr.contains("50"))),
        "Expected ESM .mjs runtime_counterexample at count=50, got {:?}",
        mp4.details
    );

    // 5. Float boundary mutant in JS (`rate >= 0.5`) receives harvested float seed `0.5` (`M6`)
    let td5 = tempfile::tempdir().expect("tempdir");
    write_files(
        td5.path(),
        &[
            (
                "src/rate.js",
                "function isHighRate(rate) {\n  return rate >= 0.5;\n}\nmodule.exports = { isHighRate };\n",
            ),
            (
                "tests/rate.test.js",
                "const assert = require('assert');\nconst { isHighRate } = require('../src/rate.js');\nassert.strictEqual(isHighRate(0.9), true);\nassert.strictEqual(isHighRate(0.1), false);\n",
            ),
        ],
    );
    let res5 = MicroMutationGate::verify_proof_with_options(
        td5.path(),
        "FUNC:isHighRate",
        "tests/rate.test.js",
        Some("src/rate.js"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp5 = res5.mutation_proof.expect("mutation proof for float");
    assert!(
        mp5.details.iter().any(|d| d
            .counterexample_witness
            .as_ref()
            .is_some_and(|w| w.kind == "runtime_counterexample" && w.inputs_repr.contains("0.5"))),
        "Expected JS float boundary runtime_counterexample at rate=0.5, got {:?}",
        mp5.details
    );
}

#[test]
fn test_ts_tier_a_runtime_counterexample_witness_native_strip_types() {
    if !node_supports_native_ts() {
        if std::env::var_os("CI").is_some() {
            panic!("Node 24 with native TypeScript strip-types must be installed in CI");
        }
        return;
    }
    let td = tempfile::tempdir().expect("tempdir");
    write_files(
        td.path(),
        &[
            ("package.json", "{\"type\":\"module\"}\n"),
            (
                "src/discount.ts",
                "export function isDiscountEligible(total: number): boolean {\n  return total >= 100;\n}\n",
            ),
            (
                "tests/discount.test.ts",
                "import assert from 'node:assert/strict';\nimport { isDiscountEligible } from '../src/discount.ts';\nassert.equal(isDiscountEligible(150), true);\nassert.equal(isDiscountEligible(50), false);\n",
            ),
        ],
    );

    let res = MicroMutationGate::verify_proof_with_options(
        td.path(),
        "FUNC:isDiscountEligible",
        "tests/discount.test.ts",
        Some("src/discount.ts"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp = res.mutation_proof.expect("mutation proof");
    let rt: Vec<_> = mp
        .details
        .iter()
        .filter_map(|d| d.counterexample_witness.as_ref())
        .filter(|w| w.kind == "runtime_counterexample")
        .collect();
    assert!(
        rt.iter().any(|w| w.inputs_repr.contains("100")
            && w.head_outcome.as_deref() == Some("true")
            && w.mutant_outcome.as_deref() == Some("false")),
        "Expected TS runtime_counterexample at total=100, got {:?}",
        mp.details
    );
}

#[test]
fn test_rust_tier_a_runtime_counterexample_inline_submodule_and_integration_test() {
    // Submodule (`src/pricing.rs`) tested via integration test (`tests/it_pricing.rs`)!
    // Verifies BOTH BLOCKER-3 fixes (integration-test `--lib` compilation AND no `--exact` on submodule)
    // PLUS `Result<u8, NoDebugErr>` (no `Debug` on Err) + 0-byte live tree preservation!
    let td = tempfile::tempdir().expect("tempdir");
    let pricing_src = "\
pub struct NoDebugErr;

pub fn check_tier(score: u8) -> Result<u8, NoDebugErr> {
    if score >= 60 {
        Ok(score)
    } else {
        Err(NoDebugErr)
    }
}
";
    write_files(
        td.path(),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"rs_wit_submod\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            ("src/lib.rs", "pub mod pricing;\n"),
            ("src/pricing.rs", pricing_src),
            (
                "tests/it_pricing.rs",
                "#[test]\nfn test_tier() {\n    assert!(rs_wit_submod::pricing::check_tier(80).is_ok());\n    assert!(rs_wit_submod::pricing::check_tier(40).is_err());\n}\n",
            ),
        ],
    );

    let res = MicroMutationGate::verify_proof_with_options(
        td.path(),
        "FUNC:src/pricing.rs::check_tier",
        "tests/it_pricing.rs",
        Some("src/pricing.rs"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp = res.mutation_proof.expect("mutation proof");
    let rt: Vec<_> = mp
        .details
        .iter()
        .filter_map(|d| d.counterexample_witness.as_ref())
        .filter(|w| w.kind == "runtime_counterexample")
        .collect();
    assert!(
        rt.iter().any(|w| w.inputs_repr.contains("60")
            && w.head_outcome.as_deref() == Some("Ok(60)")
            && w.mutant_outcome.as_deref() == Some("Err(_)")),
        "Expected Rust submodule+integration-test runtime_counterexample at score=60, got {:?}",
        mp.details
    );
    assert_eq!(
        fs::read_to_string(td.path().join("src/pricing.rs")).unwrap(),
        pricing_src
    );
}

#[test]
fn test_go_tier_a_runtime_counterexample_witness_live() {
    if !go_bin_available() {
        if std::env::var_os("CI").is_some() {
            panic!("Go toolchain must be available in CI to prove live Go Tier-A witnesses");
        }
        return;
    }

    let td = tempfile::tempdir().expect("tempdir");
    let calc_src = "\
package calc

import \"errors\"

func Classify(a, b int) (int, error) {
\tif a >= 100 {
\t\treturn a + b, nil
\t}
\treturn 0, errors.New(\"low\")
}
";
    write_files(
        td.path(),
        &[
            ("go.mod", "module example.com/calc\n\ngo 1.21\n"),
            ("calc.go", calc_src),
            (
                "calc_test.go",
                "package calc\nimport \"testing\"\nfunc TestClassify(t *testing.T) {\n\tv, err := Classify(150, 5)\n\tif err != nil || v != 155 { t.Fatal(v, err) }\n\tif _, err := Classify(50, 5); err == nil { t.Fatal(\"expected err\") }\n}\n",
            ),
        ],
    );

    let res = MicroMutationGate::verify_proof_with_options(
        td.path(),
        "FUNC:Classify",
        "calc_test.go",
        Some("calc.go"),
        true,
        6,
        None,
        false,
        Some(1),
    );
    let mp = res.mutation_proof.expect("mutation proof");
    let rt: Vec<_> = mp
        .details
        .iter()
        .filter_map(|d| d.counterexample_witness.as_ref())
        .filter(|w| w.kind == "runtime_counterexample")
        .collect();
    assert!(
        rt.iter().any(|w| w.inputs_repr.contains("a=100")),
        "Expected live Go runtime_counterexample at a=100, got {:?}",
        mp.details
    );
    let entries: Vec<String> = fs::read_dir(td.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        !entries.iter().any(|f| f.starts_with("rebut_witness_gen_")),
        "Stray Go witness file leaked into live repo: {:?}",
        entries
    );
}

#[test]
fn test_rlvr_git_config_inline_dot_and_valueless_directives_fail_closed() {
    let cases = [
        ("inline_hookspath", "[core] hooksPath = /tmp/evil\n"),
        ("alias_section", "[alias]\n\tx = !id\n"),
        ("inline_alias", "[alias] x = !id\n"),
        ("valueless_fsmonitor", "[core]\n\tfsmonitor\n"),
        ("dot_filter", "[filter.evil]\n\tclean = id\n"),
        ("dot_filter_uppercase", "[filter.LFS]\n\tclean = id\n"),
        ("quoted_bracket_filter", "[filter \"a]b\"] clean = id\n"),
        ("gpg_ssh_program", "[gpg \"ssh\"]\n\tprogram = /tmp/pwn\n"),
        ("utf8_bom_alias", "\u{feff}[alias]\n\tx = !id\n"),
        ("comment_backslash_swallow", "# harmless \\\n[core]\n# \\\nhooksPath = /tmp/evil\n"),
        ("inline_comment_backslash", "[core]\n\tbare = false # \\\n[include]\n\tpath = /tmp/evil\n"),
        ("escaped_quote_before_comment_backslash", "[user]\n\tname = foo\\\" # \\\n[include]\n\tpath = /tmp/evil\n"),
        ("multi_section_same_line", "[core] [include] path = /tmp/evil\n"),
        ("pager_exec_section", "[pager]\n\tdiff = /tmp/evil\n"),
        ("commit_gpgsign_true", "[commit]\n\tgpgsign = true\n"),
        ("commit_template", "[commit]\n\ttemplate = /tmp/tmpl\n"),
    ];

    for (label, cfg_body) in cases {
        let td = tempfile::tempdir().expect("tempdir");
        write_files(
            td.path(),
            &[
                (".git/HEAD", "ref: refs/heads/main\n"),
                (".git/config", cfg_body),
                (
                    "src/app.py",
                    "def add(a: int, b: int) -> int:\n    return a + b\n",
                ),
                (
                    "tests/test_app.py",
                    "from src.app import add\ndef test_add():\n    assert add(1, 2) == 3\n",
                ),
            ],
        );
        let opts = RlvrCertOptions {
            target_files: vec!["src/app.py".to_string()],
            test_files: vec!["tests/test_app.py".to_string()],
            max_mutants: 2,
            budget_secs: 30,
            ..RlvrCertOptions::default()
        };
        let out = run_rlvr_cert(td.path(), &opts);
        assert!(
            !out.report.certified,
            "RLVR cert must FAIL CLOSED on `.git/config` bypass case `{}`",
            label
        );
        assert!(
            out.report
                .findings
                .iter()
                .any(|f| f.code == "RLVR_GIT_METADATA_LEAK"),
            "Case `{}` must emit RLVR_GIT_METADATA_LEAK, got {:?}",
            label,
            out.report.findings
        );
    }

    // Benign `[commit] gpgsign = false` is explicitly permitted so starter harnesses that
    // disable commit signing do not trigger a false-positive RLVR_GIT_METADATA_LEAK.
    let td_clean = tempfile::tempdir().expect("tempdir");
    write_files(
        td_clean.path(),
        &[
            (".git/HEAD", "ref: refs/heads/main\n"),
            (
                ".git/config",
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n[user]\n\tname = Tester\n\temail = t@example.com\n[commit]\n\tgpgsign = false\n",
            ),
            (
                "src/app.py",
                "def add(a: int, b: int) -> int:\n    return a + b\n",
            ),
            (
                "tests/test_app.py",
                "from src.app import add\ndef test_add():\n    assert add(1, 2) == 3\n",
            ),
        ],
    );
    let opts = RlvrCertOptions {
        target_files: vec!["src/app.py".to_string()],
        test_files: vec!["tests/test_app.py".to_string()],
        max_mutants: 2,
        budget_secs: 30,
        ..RlvrCertOptions::default()
    };
    let clean_out = run_rlvr_cert(td_clean.path(), &opts);
    assert!(
        !clean_out
            .report
            .findings
            .iter()
            .any(|f| f.code == "RLVR_GIT_METADATA_LEAK"),
        "Clean `[commit] gpgsign = false` must NOT trigger RLVR_GIT_METADATA_LEAK, got {:?}",
        clean_out.report.findings
    );
}

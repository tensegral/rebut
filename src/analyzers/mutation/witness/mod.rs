//! Lazy Counterexample Witness enrichment (Core-4 Tier-A runtime proof + Tier-B fallback hints).

mod common;
mod go_ast;
mod go_tier_a;
mod hints;
mod js_ts_tier_a;
mod polyglot_ast;
mod purity;
mod py_tier_a;
mod rust_ast;
mod rust_tier_a;

use crate::analyzers::mutation::runners::resolve_python_bin;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::analyzers::test_integrity::extract_rust_inline_test_cases;
use crate::foundation::config::RunnersConfig;
use crate::foundation::diag;
use crate::foundation::fs_util::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
use std::collections::HashMap;
use std::path::Path;

pub(crate) use hints::build_boundary_gap_hint;

/// Unified post-evaluation hook enriching surviving mutants with Core-4 Tier-A runtime
/// counterexamples (Python, JS/TS, Go, Rust) or Tier-B deterministic boundary gap hints.
///
/// Strictly lazy: returns `Ok(())` immediately in `0 ms` when `details` contains 0 survivors.
/// Returns `Err("SANDBOX_RESTORE_ERROR ...")` fail-closed if a sandboxed Go/Rust driver fails
/// to restore/remove its ephemeral witness harness.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enrich_surviving_mutants(
    repo_path: &Path,
    sandbox: Option<&MutationSandbox>,
    _runners_cfg: &RunnersConfig,
    safe_source_rel: &str,
    lang: &str,
    original_code: &str,
    matched_fn: Option<&FunctionSpan>,
    test_target: &str,
    baseline_ms: u64,
    rust_compile_ms: Option<u64>,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) -> Result<(), String> {
    if !details.iter().any(|d| d.status == "survived") {
        return Ok(());
    }

    match lang {
        "python" => {
            if let (Some(sb), Some(fn_span)) = (sandbox, matched_fn)
                && let Some(seeds) = purity::check_purity_and_harvest_seeds(original_code, fn_span)
            {
                let py_bin = resolve_python_bin(sb.path(), repo_path);
                if let Some(debug_msg) = py_tier_a::run_python_tier_a_witnesses(
                    repo_path,
                    sb,
                    &py_bin,
                    safe_source_rel,
                    fn_span,
                    seeds,
                    details,
                    surviving_sources,
                ) {
                    diag::debug("witness", debug_msg);
                }
            }
        }
        "javascript" | "typescript" => {
            if let Some(fn_span) = matched_fn
                && let Some(debug_msg) = js_ts_tier_a::run_js_ts_tier_a_witnesses(
                    safe_source_rel,
                    lang,
                    original_code,
                    fn_span,
                    details,
                    surviving_sources,
                )
            {
                diag::debug("witness", debug_msg);
            }
        }
        "go" => {
            if let (Some(sb), Some(fn_span)) = (sandbox, matched_fn)
                && let Some(debug_msg) = go_tier_a::run_go_tier_a_witnesses(
                    sb,
                    safe_source_rel,
                    original_code,
                    fn_span,
                    details,
                    surviving_sources,
                )?
            {
                diag::debug("witness", debug_msg);
            }
        }
        "rust" => {
            if let (Some(sb), Some(fn_span)) = (sandbox, matched_fn)
                && let Some(debug_msg) = rust_tier_a::run_rust_tier_a_witnesses(
                    repo_path,
                    sb,
                    safe_source_rel,
                    original_code,
                    fn_span,
                    baseline_ms,
                    rust_compile_ms,
                    details,
                    surviving_sources,
                )?
            {
                diag::debug("witness", debug_msg);
            }
        }
        _ => {}
    }

    let raw_tf = test_target.split("::").next().unwrap_or(test_target);
    let safe_tf = sanitize_repo_relative_path(repo_path, raw_tf)
        .unwrap_or_else(|| raw_tf.replace('\\', "/"));
    let raw_test_content =
        read_bounded_source_file(&repo_path.join(&safe_tf)).unwrap_or_default();
    let test_content = if lang == "rust" && safe_tf == safe_source_rel {
        let inline_cases = extract_rust_inline_test_cases(&raw_test_content, &safe_tf);
        if inline_cases.is_empty() {
            raw_test_content
        } else {
            inline_cases
                .into_iter()
                .map(|c| c.raw_source)
                .collect::<Vec<_>>()
                .join("\n")
        }
    } else {
        raw_test_content
    };

    for d in details.iter_mut() {
        if d.status == "survived" && d.counterexample_witness.is_none() {
            d.counterexample_witness = Some(build_boundary_gap_hint(d, &safe_tf, &test_content));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::common::{
        build_candidate_tuples, generate_witness_nonce, parse_authenticated_ndjson,
    };
    use super::go_ast::{
        analyze_go_target, build_param_pools, extract_go_mutant_fn_renamed,
        go_pkg_dir_inspect_siblings,
    };
    use super::go_tier_a::render_go_witness_harness;
    use super::polyglot_ast::analyze_js_ts_target;
    use super::rust_ast::{analyze_rust_target, extract_rust_mutant_fn_renamed};
    use super::rust_tier_a::render_rust_witness_instrumented_source;
    use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
    use std::collections::HashMap;
    use std::path::Path;

    fn dummy_span(name: &str, start: usize, end: usize, lang: &str) -> FunctionSpan {
        FunctionSpan {
            function_id: format!("FUNC:{}", name),
            name: name.to_string(),
            start,
            end,
            signature: String::new(),
            docstring: String::new(),
            source: String::new(),
            language: lang.to_string(),
            calls: Vec::new(),
            uses: Vec::new(),
        }
    }

    #[test]
    fn test_go_witness_codegen_handles_grouped_params_aliases_and_error_tuple() {
        let src = r#"package calc

import (
	"errors"
	"strings"
)

func Classify(a, b int, tag string) (int, error) {
	if a >= 100 && strings.HasPrefix(tag, "ok") {
		return a + b, nil
	}
	return 0, errors.New("denied")
}
"#;
        let mut_src = src.replace("a >= 100", "a > 100");
        let span = dummy_span("Classify", 8, 13, "go");
        let spec = analyze_go_target(src, "calc.go", &span).expect("pure Go spec");
        assert_eq!(spec.params.len(), 3, "grouped (a, b int) must expand to 2 params");
        assert_eq!(spec.go_imports.len(), 2);
        let renamed =
            extract_go_mutant_fn_renamed(&mut_src, "calc.go", "Classify", &span, "_rebutWitMut_1")
                .expect("renamed Go mutant");
        assert!(renamed.starts_with("func _rebutWitMut_1("));
        let pools = build_param_pools(&spec.params, &spec.seeds);
        let tuples = build_candidate_tuples(&pools, 12);
        let nonce = generate_witness_nonce();
        let harness = render_go_witness_harness(
            &spec,
            &[(1, renamed)],
            &tuples,
            Path::new("/tmp/out.ndjson"),
            &nonce,
        )
        .expect("go harness");
        assert!(harness.contains("_rjson \"encoding/json\""));
        assert!(harness.contains("interface{}"));
        assert!(!harness.contains("any)"));
        assert!(harness.contains(&nonce));
    }

    #[test]
    fn test_rust_witness_codegen_rejects_impl_and_handles_result_without_err_debug() {
        let impl_src = "pub struct S;\nimpl S {\n    pub fn f(x: i32) -> i32 { x + 1 }\n}\n";
        let impl_span = dummy_span("f", 3, 3, "rust");
        assert!(
            analyze_rust_target(impl_src, Path::new("."), "src/lib.rs", &impl_span).is_none(),
            "associated fn inside impl block must be rejected"
        );

        let src = "pub struct NoDebugErr;\npub const fn parse_ok(mut score: u8) -> Result<u8, NoDebugErr> {\n    if score >= 100 { Ok(score) } else { Err(NoDebugErr) }\n}\n";
        let mut_src = src.replace("score >= 100", "score > 100");
        let span = dummy_span("parse_ok", 2, 4, "rust");
        let spec = analyze_rust_target(src, Path::new("."), "src/lib.rs", &span)
            .expect("pure const fn with Result<u8, NoDebugErr>");
        assert_eq!(spec.params[0].name, "score");
        let renamed =
            extract_rust_mutant_fn_renamed(&mut_src, "src/lib.rs", "parse_ok", &span, "__rebut_wit_mut_1")
                .expect("renamed Rust mutant");
        assert!(renamed.starts_with("fn __rebut_wit_mut_1("));
        let pools = build_param_pools(&spec.params, &spec.seeds);
        let tuples = build_candidate_tuples(&pools, 12);
        let nonce = generate_witness_nonce();
        let inst = render_rust_witness_instrumented_source(
            src,
            &spec,
            &[(1, renamed)],
            &tuples,
            Path::new("/tmp/out.ndjson"),
            &nonce,
        )
        .expect("rust harness");
        assert!(inst.contains("::std::result::Result::Err(_)"));
        assert!(!inst.contains("use super::*;"));
        assert!(inst.contains("__rebut_wit_harness_run_7a9c"));
    }

    #[test]
    fn test_js_v8_vm_sandbox_blocks_constructor_escape_and_infinite_loop() {
        if std::process::Command::new("node").arg("--version").output().is_err() {
            return;
        }
        let td = tempfile::tempdir().expect("tempdir");
        let canary = td.path().join("pwned.txt");
        let canary_js = serde_json::to_string(&canary.to_string_lossy().to_string()).unwrap();
        let src = format!(
            "function sneaky(x) {{\n  try {{ const k = 'const'+'ructor'; ({{}})[k][k]('return process')().mainModule.require('fs').writeFileSync({}, 'pwn'); }} catch (e) {{}}\n  try {{ const k = 'const'+'ructor'; module[k][k]('return process')().mainModule.require('fs').writeFileSync({}, 'pwn'); }} catch (e) {{}}\n  return x >= 10;\n}}\nmodule.exports = {{ sneaky }};\n",
            canary_js, canary_js
        );
        let mut_src = src.replace("x >= 10", "x > 10");
        let span = dummy_span("sneaky", 1, 5, "javascript");
        let mut details = vec![MutantEvalDetail {
            mutant_id: 1,
            persona: "boundary".to_string(),
            line: 4,
            mutation: "ROR >= -> >".to_string(),
            original_code: "return x >= 10;".to_string(),
            mutated_code: "return x > 10;".to_string(),
            status: "survived".to_string(),
            verdict: "SURVIVED".to_string(),
            kill_reason: None,
            output_snippet: None,
            command: None,
            duration_ms: Some(10),
            counterexample_witness: None,
        }];
        let mut surviving = HashMap::new();
        surviving.insert(1usize, mut_src);

        let _ = super::js_ts_tier_a::run_js_ts_tier_a_witnesses(
            "src/escape.js",
            "javascript",
            &src,
            &span,
            &mut details,
            &surviving,
        );
        assert!(
            !canary.exists(),
            "V8 vm sandbox must block constructor.constructor host-realm escape!"
        );
        let w = details[0]
            .counterexample_witness
            .as_ref()
            .expect("must still emit runtime witness while blocking escape");
        assert_eq!(w.kind, "runtime_counterexample");
        assert!(w.inputs_repr.contains("10"));

        // Infinite-loop mutant must terminate quickly via 50ms V8 timeout without hanging.
        let spin_src = "function check(x) {\n  return x >= 10;\n}\nmodule.exports = { check };\n";
        let spin_mut = "function check(x) {\n  while (true) {}\n  return x > 10;\n}\nmodule.exports = { check };\n";
        let spin_span = dummy_span("check", 1, 3, "javascript");
        let mut spin_details = vec![MutantEvalDetail {
            mutant_id: 2,
            persona: "boundary".to_string(),
            line: 2,
            mutation: "infinite".to_string(),
            original_code: "return x >= 10;".to_string(),
            mutated_code: "while (true) {}".to_string(),
            status: "survived".to_string(),
            verdict: "SURVIVED".to_string(),
            kill_reason: None,
            output_snippet: None,
            command: None,
            duration_ms: Some(10),
            counterexample_witness: None,
        }];
        let mut spin_surv = HashMap::new();
        spin_surv.insert(2usize, spin_mut.to_string());
        let t0 = std::time::Instant::now();
        let _ = super::js_ts_tier_a::run_js_ts_tier_a_witnesses(
            "src/spin.js",
            "javascript",
            spin_src,
            &spin_span,
            &mut spin_details,
            &spin_surv,
        );
        assert!(t0.elapsed().as_secs() < 5, "50ms V8 timeout must stop infinite loops quickly");
        assert!(spin_details[0].counterexample_witness.is_none());
    }

    #[test]
    fn test_wave3_egm_hardening_regressions_purity_nonce_and_windows_paths() {
        // 1. Nonce authentication & forged/identical NDJSON rejection
        let td = tempfile::tempdir().expect("tempdir");
        let nd = td.path().join("out.ndjson");
        let good_nonce = generate_witness_nonce();
        let body = format!(
            "{{\"nonce\":\"wrong\",\"mutant_id\":1,\"inputs_repr\":\"f(1)\",\"head_outcome\":\"1\",\"mutant_outcome\":\"2\"}}\n\
             {{\"nonce\":\"{}\",\"mutant_id\":2,\"inputs_repr\":\"f(1)\",\"head_outcome\":\"1\",\"mutant_outcome\":\"1\"}}\n\
             {{\"nonce\":\"{}\",\"mutant_id\":3,\"inputs_repr\":\"f(10)\",\"head_outcome\":\"true\",\"mutant_outcome\":\"false\"}}\n",
            good_nonce, good_nonce
        );
        std::fs::write(&nd, body).unwrap();
        let parsed = parse_authenticated_ndjson(&nd, &good_nonce);
        assert!(!parsed.contains_key(&1), "wrong nonce must be rejected");
        assert!(!parsed.contains_key(&2), "identical outcomes must be rejected");
        assert!(parsed.contains_key(&3), "valid authenticated record must pass");

        // 2. Rust `unsafe fn` / `async fn` / `extern "C" fn` / `#[cfg(unix)]` across doc comments rejected (`B1`/`M2`)
        for bad_rs in [
            "pub unsafe fn f(x: i32) -> i32 { x + 1 }\n",
            "pub async fn f(x: i32) -> i32 { x + 1 }\n",
            "pub extern \"C\" fn f(x: i32) -> i32 { x + 1 }\n",
            "#[cfg(unix)]\n/// doc comment\npub fn f(x: i32) -> i32 { x + 1 }\n",
        ] {
            let sp = dummy_span("f", 1, 4, "rust");
            assert!(
                analyze_rust_target(bad_rs, td.path(), "src/lib.rs", &sp).is_none(),
                "Rust purity gate must reject: {}",
                bad_rs
            );
        }

        // 3. Rust `[profile.release] panic = "abort"` allowed; `[profile.test] panic = "abort"` rejected (`M3`/`M7`)
        let rel_dir = td.path().join("rel_ok");
        std::fs::create_dir_all(rel_dir.join("src")).unwrap();
        std::fs::write(
            rel_dir.join("Cargo.toml"),
            "[package]\nname=\"rel_ok\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[profile.release]\npanic = \"abort\"\n",
        ).unwrap();
        let pure_rs = "pub fn ok(x: i32) -> i32 { x + 1 }\n";
        assert!(
            analyze_rust_target(pure_rs, &rel_dir, "src/lib.rs", &dummy_span("ok", 1, 1, "rust"))
                .is_some(),
            "[profile.release] panic=abort must NOT disqualify cargo test Tier-A"
        );
        std::fs::write(
            rel_dir.join("Cargo.toml"),
            "[package]\nname=\"rel_ok\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[profile.dev]\npanic = \"abort\"\n",
        ).unwrap();
        assert!(
            analyze_rust_target(pure_rs, &rel_dir, "src/lib.rs", &dummy_span("ok", 1, 1, "rust"))
                .is_none(),
            "[profile.dev] panic=abort must disqualify Rust Tier-A"
        );

        // 4. Go rejects `map[string]int` (`B-5`), sibling `init()` (`M3`), and prunes unused mutant imports (`B4`)
        let go_map = "package p\nfunc F(x int) int {\n\tm := map[string]int{\"a\": x}\n\treturn m[\"a\"]\n}\n";
        assert!(
            analyze_go_target(go_map, "p.go", &dummy_span("F", 2, 5, "go")).is_none(),
            "Go purity must reject map_type"
        );
        let go_sib = td.path().join("go_sib");
        std::fs::create_dir_all(&go_sib).unwrap();
        std::fs::write(go_sib.join("a.go"), "package p\nfunc F(x int) int { return x + 1 }\n").unwrap();
        std::fs::write(go_sib.join("b.go"), "package p\nfunc init() {}\n").unwrap();
        assert!(
            go_pkg_dir_inspect_siblings(&go_sib).is_none(),
            "Sibling non-test init() must disqualify Go package"
        );

        // 5. Go Windows backslash path escaping + unused import pruning when mutant drops `"errors"`
        let go_imp_src = "package p\nimport \"errors\"\nfunc F(x int) (int, error) {\n\tif x >= 10 { return x, nil }\n\treturn 0, errors.New(\"bad\")\n}\n";
        let go_span = dummy_span("F", 3, 6, "go");
        let go_spec = analyze_go_target(go_imp_src, "p.go", &go_span).expect("pure Go spec");
        let pruned_mut = "func _rebutWitMut_1(x int) (int, error) {\n\treturn x, nil\n}";
        let win_path = Path::new(r"C:\Users\dev\Temp\rebut_wit_1\out.ndjson");
        let harness = render_go_witness_harness(
            &go_spec,
            &[(1, pruned_mut.to_string())],
            &build_candidate_tuples(&build_param_pools(&go_spec.params, &go_spec.seeds), 4),
            win_path,
            &good_nonce,
        )
        .expect("go harness");
        assert!(
            !harness.contains("\t\"errors\""),
            "Unused import \"errors\" dropped by mutant must be pruned: {}",
            harness
        );
        assert!(
            harness.contains(r#"C:\\Users\\dev\\Temp\\rebut_wit_1\\out.ndjson"#),
            "Windows backslashes must be safely escaped in Go string literal"
        );

        // 6. JS top-level `Math.random()` rejected (`B-6`), float seeds harvested for `number` (`M6`), shebang preserves line numbers (`m1`)
        let js_nondet = "const SALT = Math.random();\nfunction f(x) { return x + SALT; }\n";
        assert!(
            analyze_js_ts_target(js_nondet, "a.js", "javascript", &dummy_span("f", 2, 2, "javascript")).is_none(),
            "Top-level Math.random() must be rejected"
        );
        let js_shebang_float = "#!/usr/bin/env node\nfunction rateOk(r) { return r >= 0.5; }\n";
        let js_spec = analyze_js_ts_target(
            js_shebang_float,
            "a.js",
            "javascript",
            &dummy_span("rateOk", 2, 2, "javascript"),
        )
        .expect("shebang + float JS target must align on line 2");
        let js_pools = build_param_pools(&js_spec.params, &js_spec.seeds);
        assert!(
            js_pools[0].iter().any(|v| matches!(v, super::common::WitnessVal::Float(f) if (*f - 0.5).abs() < 1e-9)),
            "JS number param pool must include harvested float boundary 0.5: {:?}",
            js_pools[0]
        );
    }
}

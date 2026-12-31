//! 1-run fast-crate Rust Tier-A counterexample witness driver (`<= 5/6` internal fan-out).
//!
//! Security & correctness invariants:
//! - Fast-crate gated (`rust_compile_ms.unwrap_or(baseline_ms) <= 15_000 ms`) so 80-crate workspaces
//!   skip immediately in `0 ms` and fall back to Tier-B hints.
//! - Uses `build_rust_cargo_test_plan(sandbox.path(), safe_source_rel, "")` (NOT `test_target`) so
//!   crates tested via `tests/*.rs` integration tests still compile `#[cfg(test)]`, and omits `--exact`
//!   so submodules (`src/math.rs`, `src/a/b.rs`) and nested `mod`s always match.
//! - Emits `#[cfg(test)] fn __rebut_wit_mut_{id}` as siblings of `matched_fn` (preserving `super::`
//!   depth) and qualifies all std items with `::std::...` (zero `use super::*;` shadowing).
//! - Formats outcomes *inside* `catch_unwind` on a `50 ms` channel-bounded worker thread, normalizing
//!   `-0.0`/`NaN`, matching `Result::Ok(v)/Err(_)` without `E: Debug`, running 2x determinism verification,
//!   authenticating NDJSON with an embedded cryptographic nonce, acquiring a 2s short Cargo lock,
//!   enforcing `CARGO_NET_OFFLINE=true`, and failing closed on `sb.restore_rel` errors.

use super::common::{
    MAX_TIER_A_MUTANTS, MAX_WITNESS_CANDIDATES, PrivateTempDirGuard, WitnessVal,
    apply_witness_records, build_candidate_tuples, format_call_repr, generate_witness_nonce,
    parse_authenticated_ndjson,
};
use super::rust_ast::{
    ParamTypeKind, PolyglotFnSpec, ReturnTypeKind, analyze_rust_target, build_param_pools,
    extract_rust_mutant_fn_renamed,
};
use crate::analyzers::mutation::runners::{
    acquire_cargo_mut_lock_with_timeout, build_cargo_encoded_rustflags, build_resolved_command,
    build_rust_cargo_test_plan, ensure_sandbox_cargo_paths_rewritten, prep_strict_witness_cmd,
    resolve_rust_mut_target_dir, run_witness_cmd_with_timeout,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
use std::collections::HashMap;
use std::fmt::Write;
use std::path::Path;

const RUST_WITNESS_MAX_COMPILE_MS: u64 = 15_000;
const RUST_WITNESS_LOCK_TIMEOUT_MS: u64 = 2_000;
const TIER_A_RUST_TIMEOUT_MS: u64 = 30_000;

struct RustSandboxRestoreGuard<'a> {
    sandbox: &'a MutationSandbox,
    safe_source_rel: &'a str,
    original_code: &'a str,
    disarmed: bool,
}

impl<'a> RustSandboxRestoreGuard<'a> {
    fn restore_now(mut self) -> Result<(), String> {
        self.disarmed = true;
        restore_sandbox_with_retry(self.sandbox, self.safe_source_rel, self.original_code)
    }
}

impl Drop for RustSandboxRestoreGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ =
                restore_sandbox_with_retry(self.sandbox, self.safe_source_rel, self.original_code);
        }
    }
}

fn restore_sandbox_with_retry(
    sandbox: &MutationSandbox,
    safe_source_rel: &str,
    original_code: &str,
) -> Result<(), String> {
    let mut last_err = None;
    for attempt in 0..5u64 {
        match sandbox.restore_rel(safe_source_rel, original_code) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
                }
            }
        }
    }
    Err(format!(
        "SANDBOX_RESTORE_ERROR (rust witness): {}",
        last_err.unwrap_or_else(|| "unknown restore failure".to_string())
    ))
}

fn rust_string_lit(s: &str) -> String {
    format!("{:?}", s)
}

fn format_rust_val_expr(val: &WitnessVal, param_kind: &ParamTypeKind) -> String {
    match (val, param_kind) {
        (WitnessVal::Bool(b), _) => b.to_string(),
        (WitnessVal::Int(i), ParamTypeKind::Int(_, ty)) => format!("{}_{}", i, ty),
        (WitnessVal::Int(i), _) => format!("{}_i64", i),
        (WitnessVal::Float(f), ParamTypeKind::Float(ty)) => {
            let raw = format!("{:?}", f);
            let with_dot = if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                raw
            } else {
                format!("{}.0", raw)
            };
            format!("{}_{}", with_dot, ty)
        }
        (WitnessVal::Float(f), _) => {
            let raw = format!("{:?}", f);
            if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                format!("{}_f64", raw)
            } else {
                format!("{}.0_f64", raw)
            }
        }
        (WitnessVal::Str(s), ParamTypeKind::Str { owned: true }) => {
            format!("::std::string::String::from({})", rust_string_lit(s))
        }
        (WitnessVal::Str(s), _) => rust_string_lit(s),
        (WitnessVal::SliceInt(v), ParamTypeKind::SliceInt { elem_ty, owned }) => {
            let elems: Vec<String> = v.iter().map(|x| format!("{}_{}", x, elem_ty)).collect();
            if *owned {
                format!("::std::vec![{}]", elems.join(", "))
            } else {
                format!("&[{}][..]", elems.join(", "))
            }
        }
        _ => "0".to_string(),
    }
}

fn format_rust_outcome_expr(call_expr: &str, ret_kind: &ReturnTypeKind) -> String {
    match ret_kind {
        ReturnTypeKind::RustPrim { is_float: false } | ReturnTypeKind::RustStr => {
            format!("::std::format!(\"{{:?}}\", {})", call_expr)
        }
        ReturnTypeKind::RustPrim { is_float: true } => {
            format!("__rebut_fmt_float(({}) as f64)", call_expr)
        }
        ReturnTypeKind::RustOption { is_float: false } => format!(
            "match ({}) {{ ::std::option::Option::Some(v) => ::std::format!(\"Some({{:?}})\", v), ::std::option::Option::None => ::std::string::String::from(\"None\") }}",
            call_expr
        ),
        ReturnTypeKind::RustOption { is_float: true } => format!(
            "match ({}) {{ ::std::option::Option::Some(v) => ::std::format!(\"Some({{}})\", __rebut_fmt_float(v as f64)), ::std::option::Option::None => ::std::string::String::from(\"None\") }}",
            call_expr
        ),
        ReturnTypeKind::RustResult { is_float: false } => format!(
            "match ({}) {{ ::std::result::Result::Ok(v) => ::std::format!(\"Ok({{:?}})\", v), ::std::result::Result::Err(_) => ::std::string::String::from(\"Err(_)\") }}",
            call_expr
        ),
        ReturnTypeKind::RustResult { is_float: true } => format!(
            "match ({}) {{ ::std::result::Result::Ok(v) => ::std::format!(\"Ok({{}})\", __rebut_fmt_float(v as f64)), ::std::result::Result::Err(_) => ::std::string::String::from(\"Err(_)\") }}",
            call_expr
        ),
        _ => format!("::std::format!(\"{{:?}}\", {})", call_expr),
    }
}

/// Renders sibling `#[cfg(test)] fn __rebut_wit_mut_{id}` functions plus the isolated
/// `#[cfg(test)] mod __rebut_witness_harness` block inserted at `spec.rust_insert_offset`.
pub(crate) fn render_rust_witness_instrumented_source(
    original_code: &str,
    spec: &PolyglotFnSpec,
    renamed_mutants: &[(usize, String)],
    tuples: &[Vec<WitnessVal>],
    out_path: &Path,
    nonce: &str,
) -> Option<String> {
    if spec.rust_insert_offset > original_code.len() {
        return None;
    }
    let param_names: Vec<String> = spec.params.iter().map(|p| p.name.clone()).collect();
    let mut inject = String::with_capacity(4096);
    inject.push_str("\n\n");

    // Sibling mutant copies preserve exact `super::` / `self::` / `use` module depth!
    for (_mid, fn_src) in renamed_mutants {
        inject.push_str("#[cfg(test)]\n#[allow(dead_code, unused_variables, non_snake_case, clippy::all)]\n");
        inject.push_str(fn_src);
        inject.push_str("\n\n");
    }

    inject.push_str(
        "#[cfg(test)]\n#[allow(dead_code, unused_imports, unused_variables, non_snake_case, clippy::all)]\nmod __rebut_witness_harness {\n",
    );
    let _ = writeln!(
        inject,
        "    const __REBUT_OUT_PATH: &str = {};",
        rust_string_lit(&out_path.to_string_lossy())
    );
    let _ = writeln!(
        inject,
        "    const __REBUT_NONCE: &str = {};",
        rust_string_lit(nonce)
    );
    inject.push_str(
        r#"    fn __rebut_fmt_float(v: f64) -> ::std::string::String {
        if v.is_nan() {
            return ::std::string::String::from("NaN");
        }
        let norm = if v == 0.0 { 0.0_f64 } else { v };
        ::std::format!("{:?}", norm)
    }

    fn __rebut_trunc_chars(s: &str, max_chars: usize) -> ::std::string::String {
        if s.chars().count() <= max_chars {
            return ::std::string::String::from(s);
        }
        let mut out: ::std::string::String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }

    fn __rebut_json_esc(s: &str) -> ::std::string::String {
        let mut out = ::std::string::String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = ::std::fmt::Write::write_fmt(&mut out, ::std::format_args!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }

    fn __rebut_run_timed<F>(f: F, detached: &mut usize) -> ::std::option::Option<::std::string::String>
    where
        F: ::std::ops::FnOnce() -> ::std::string::String + ::std::marker::Send + 'static,
    {
        if *detached >= 5 {
            return ::std::option::Option::None;
        }
        let (tx, rx) = ::std::sync::mpsc::channel();
        let _ = ::std::thread::spawn(move || {
            let res = match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(f)) {
                ::std::result::Result::Ok(s) => s,
                ::std::result::Result::Err(_) => ::std::string::String::from("panics"),
            };
            let _ = tx.send(res);
        });
        match rx.recv_timeout(::std::time::Duration::from_millis(50)) {
            ::std::result::Result::Ok(s) => ::std::option::Option::Some(s),
            ::std::result::Result::Err(_) => {
                *detached += 1;
                ::std::option::Option::None
            }
        }
    }

    fn __rebut_eval_head(idx: usize, detached: &mut usize) -> ::std::option::Option<::std::string::String> {
        match idx {
"#,
    );

    for (idx, row) in tuples.iter().enumerate() {
        let arg_exprs: Vec<String> = row
            .iter()
            .zip(spec.params.iter())
            .map(|(v, p)| format_rust_val_expr(v, &p.kind))
            .collect();
        let call = format!("super::{}({})", spec.short_name, arg_exprs.join(", "));
        let fmt_expr = format_rust_outcome_expr(&call, &spec.return_kind);
        let _ = writeln!(
            inject,
            "            {} => __rebut_run_timed(move || {{ {} }}, detached),",
            idx, fmt_expr
        );
    }
    inject.push_str("            _ => ::std::option::Option::None,\n        }\n    }\n\n");

    inject.push_str(
        "    fn __rebut_eval_mut(mid: usize, idx: usize, detached: &mut usize) -> ::std::option::Option<::std::string::String> {\n        match (mid, idx) {\n",
    );
    for (mid, _) in renamed_mutants {
        let mname = format!("__rebut_wit_mut_{}", mid);
        for (idx, row) in tuples.iter().enumerate() {
            let arg_exprs: Vec<String> = row
                .iter()
                .zip(spec.params.iter())
                .map(|(v, p)| format_rust_val_expr(v, &p.kind))
                .collect();
            let call = format!("super::{}({})", mname, arg_exprs.join(", "));
            let fmt_expr = format_rust_outcome_expr(&call, &spec.return_kind);
            let _ = writeln!(
                inject,
                "            ({}, {}) => __rebut_run_timed(move || {{ {} }}, detached),",
                mid, idx, fmt_expr
            );
        }
    }
    inject.push_str("            _ => ::std::option::Option::None,\n        }\n    }\n\n");

    inject.push_str("    #[test]\n    fn __rebut_wit_harness_run_7a9c() {\n");
    inject.push_str(
        "        let ::std::result::Result::Ok(mut out_f) = ::std::fs::File::create(__REBUT_OUT_PATH) else { return; };\n",
    );
    inject.push_str("        let deadline = ::std::time::Instant::now() + ::std::time::Duration::from_millis(2000);\n");
    let mut_ids: Vec<String> = renamed_mutants.iter().map(|(id, _)| id.to_string()).collect();
    let _ = writeln!(inject, "        let mut_ids: &[usize] = &[{}];", mut_ids.join(", "));
    inject.push_str("        let input_reprs: &[&str] = &[\n");
    for row in tuples {
        let repr = format_call_repr(&spec.short_name, &param_names, row);
        let _ = writeln!(inject, "            {},", rust_string_lit(&repr));
    }
    inject.push_str("        ];\n");
    inject.push_str(
        r#"        let mut head_cache: ::std::vec::Vec<::std::option::Option<::std::option::Option<::std::string::String>>> = ::std::vec![::std::option::Option::None; input_reprs.len()];
        let mut detached: usize = 0;

        for &mid in mut_ids {
            if ::std::time::Instant::now() >= deadline || detached >= 5 {
                break;
            }
            let mut mut_consec_timeouts: usize = 0;
            for (idx, repr) in input_reprs.iter().enumerate() {
                if ::std::time::Instant::now() >= deadline || detached >= 5 {
                    break;
                }
                if head_cache[idx].is_none() {
                    // Consecutive 2x head determinism check prevents period-2 shared-state FP.
                    let h_entry = match __rebut_eval_head(idx, &mut detached) {
                        ::std::option::Option::Some(h1) => match __rebut_eval_head(idx, &mut detached) {
                            ::std::option::Option::Some(h2) if h1 == h2 => ::std::option::Option::Some(h1),
                            _ => ::std::option::Option::None,
                        },
                        ::std::option::Option::None => ::std::option::Option::None,
                    };
                    head_cache[idx] = ::std::option::Option::Some(h_entry);
                }
                let ::std::option::Option::Some(::std::option::Option::Some(ref h1)) = head_cache[idx] else {
                    continue;
                };
                let ::std::option::Option::Some(m1) = __rebut_eval_mut(mid, idx, &mut detached) else {
                    mut_consec_timeouts += 1;
                    if mut_consec_timeouts >= 3 {
                        break;
                    }
                    continue;
                };
                mut_consec_timeouts = 0;
                if h1 == &m1 {
                    continue;
                }
                // Consecutive 2x mutant determinism verification with fresh inputs.
                let ::std::option::Option::Some(m2) = __rebut_eval_mut(mid, idx, &mut detached) else {
                    continue;
                };
                if m2 != m1 {
                    continue;
                }
                let h_disp = __rebut_trunc_chars(h1, 60);
                let m_disp = __rebut_trunc_chars(&m1, 60);
                if h_disp.is_empty() || m_disp.is_empty() || h_disp == m_disp {
                    continue;
                }
                let line = ::std::format!(
                    "{{\"nonce\":{},\"mutant_id\":{},\"inputs_repr\":{},\"head_outcome\":{},\"mutant_outcome\":{}}}\n",
                    __rebut_json_esc(__REBUT_NONCE),
                    mid,
                    __rebut_json_esc(repr),
                    __rebut_json_esc(&h_disp),
                    __rebut_json_esc(&m_disp),
                );
                let _ = ::std::io::Write::write_all(&mut out_f, line.as_bytes());
                let _ = ::std::io::Write::flush(&mut out_f);
                break;
            }
        }
    }
}
"#,
    );

    let mut full = String::with_capacity(original_code.len() + inject.len());
    full.push_str(&original_code[..spec.rust_insert_offset]);
    full.push_str(&inject);
    full.push_str(&original_code[spec.rust_insert_offset..]);
    Some(full)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_rust_tier_a_witnesses(
    repo_path: &Path,
    sandbox: &MutationSandbox,
    safe_source_rel: &str,
    original_code: &str,
    matched_fn: &FunctionSpan,
    baseline_ms: u64,
    rust_compile_ms: Option<u64>,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) -> Result<Option<String>, String> {
    // Fast-crate guard using true Cargo compile cost when available (prevents 80-crate slowdown).
    if rust_compile_ms.unwrap_or(baseline_ms) > RUST_WITNESS_MAX_COMPILE_MS {
        return Ok(None);
    }

    let Some(spec) = analyze_rust_target(original_code, sandbox.path(), safe_source_rel, matched_fn)
    else {
        return Ok(None);
    };

    let mut renamed_mutants: Vec<(usize, String)> = Vec::new();
    for d in details.iter() {
        if d.status != "survived" || d.counterexample_witness.is_some() {
            continue;
        }
        if renamed_mutants.len() >= MAX_TIER_A_MUTANTS {
            break;
        }
        if let Some(msrc) = surviving_sources.get(&d.mutant_id) {
            let new_name = format!("__rebut_wit_mut_{}", d.mutant_id);
            if let Some(fn_src) = extract_rust_mutant_fn_renamed(
                msrc,
                safe_source_rel,
                &spec.short_name,
                matched_fn,
                &new_name,
            ) {
                renamed_mutants.push((d.mutant_id, fn_src));
            }
        }
    }
    if renamed_mutants.is_empty() {
        return Ok(None);
    }

    let pools = build_param_pools(&spec.params, &spec.seeds);
    let tuples = build_candidate_tuples(&pools, MAX_WITNESS_CANDIDATES);
    if tuples.is_empty() {
        return Ok(None);
    }

    let nonce = generate_witness_nonce();
    let Ok(tmp_dir) = PrivateTempDirGuard::create(&nonce) else {
        return Ok(None);
    };
    let out_path = tmp_dir.path().join("out.ndjson");
    let Some(instrumented) = render_rust_witness_instrumented_source(
        original_code,
        &spec,
        &renamed_mutants,
        &tuples,
        &out_path,
        &nonce,
    ) else {
        return Ok(None);
    };

    if ensure_sandbox_cargo_paths_rewritten(sandbox.path(), repo_path).is_err() {
        return Ok(None);
    }
    let mut_target = resolve_rust_mut_target_dir(repo_path, None);
    let Ok(_cargo_lock) =
        acquire_cargo_mut_lock_with_timeout(repo_path, &mut_target, RUST_WITNESS_LOCK_TIMEOUT_MS)
    else {
        // Contended lock -> fall back cleanly to Tier-B rather than waiting 300s.
        return Ok(None);
    };

    // Build plan from `safe_source_rel` (NOT `test_target`) so `tests/*.rs` crates compile `#[cfg(test)]`.
    let plan = build_rust_cargo_test_plan(sandbox.path(), safe_source_rel, "");
    let encoded_rustflags = build_cargo_encoded_rustflags(&plan.manifest_dir, sandbox.path());

    let mut cargo_args: Vec<String> = vec!["test".to_string(), "--quiet".to_string()];
    if let Some(pkg) = plan.package_name.as_deref() {
        cargo_args.push("-p".to_string());
        cargo_args.push(pkg.to_string());
    }
    cargo_args.extend(plan.target_args);
    // Omit `--exact` so submodules (`src/math.rs`) & nested `mod`s match cleanly.
    cargo_args.push("__rebut_witness_harness::__rebut_wit_harness_run_7a9c".to_string());
    cargo_args.push("--".to_string());
    cargo_args.push("--nocapture".to_string());
    cargo_args.push("--test-threads=1".to_string());

    // Use `restore_rel` so the `.rs` file mtime bumps past prior schemata/restore ticks (`M4`),
    // preventing Cargo fingerprint staleness from skipping the instrumented harness compile.
    if sandbox
        .restore_rel(safe_source_rel, &instrumented)
        .is_err()
    {
        return Ok(None);
    }
    let restore_guard = RustSandboxRestoreGuard {
        sandbox,
        safe_source_rel,
        original_code,
        disarmed: false,
    };

    let mut cmd = build_resolved_command("cargo", &cargo_args);
    prep_strict_witness_cmd(&mut cmd);
    if let Some(jobs) = std::env::var_os("CARGO_BUILD_JOBS") {
        cmd.env("CARGO_BUILD_JOBS", jobs);
    } else {
        cmd.env("CARGO_BUILD_JOBS", "4");
    }
    cmd.current_dir(&plan.cwd)
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", &mut_target)
        .env("CARGO_ENCODED_RUSTFLAGS", &encoded_rustflags)
        .env_remove("RUSTFLAGS");

    let (ok, code, out_log) = run_witness_cmd_with_timeout(&mut cmd, TIER_A_RUST_TIMEOUT_MS);

    // Fail-closed restore BEFORE parsing output so hoisted sandboxes stay 100% clean.
    restore_guard.restore_now()?;

    let debug_note = (!ok).then(|| {
        format!(
            "Tier-A Rust witness driver exited {} for {}: {}",
            code,
            safe_source_rel,
            out_log.lines().take(3).collect::<Vec<_>>().join(" | ")
        )
    });

    let mut found = parse_authenticated_ndjson(&out_path, &nonce);
    apply_witness_records(details, &mut found);
    Ok(debug_note)
}

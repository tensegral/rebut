use super::policy::{
    HookOutcome, extract_hook_fields, is_non_code_or_doc_path, is_test_file_path,
    normalize_rel_path, normalized_ast_sha256, read_repo_file, safe_git_command,
    sanitize_repo_relative_path, symbols_match,
};
use crate::analyzers::ast_index::{
    detect_language_for_ext, parse_source_content, suggest_test_file,
};
use crate::analyzers::code_guard::check_code_files;
use crate::analyzers::test_graph::{
    TestGraphStore, get_registered_test_files, is_proof_qualifying, is_registered_test_file,
    load_test_graph_store,
};
use crate::analyzers::test_integrity::{
    AuditStrictness, audit_all_registered_tests_on_disk_with_policy, body_contains_assertions,
    extract_test_cases, is_binding_qualifying_for_stop,
};
use crate::foundation::config::{RebutConfig, SessionState, assess_file_risk_tier, is_high_risk_path};
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;

pub(super) fn gather_modified_source_files(repo_path: &Path, state: &SessionState) -> Vec<String> {
    let mut set = HashSet::new();
    let mut out = Vec::new();

    for f in &state.modified_files {
        let norm = normalize_rel_path(f);
        if !norm.is_empty()
            && !is_test_file_path(&norm)
            && !is_non_code_or_doc_path(&norm)
            && repo_path.join(&norm).is_file()
            && set.insert(norm.clone())
        {
            out.push(norm);
        }
    }

    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = safe_git_command(repo_path).args(&args).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line)
                        && !is_test_file_path(&safe)
                        && !is_non_code_or_doc_path(&safe)
                        && repo_path.join(&safe).is_file()
                        && set.insert(safe.clone())
                    {
                        out.push(safe);
                    }
                }
            }
        }
    }

    out.sort();
    out
}

pub(super) fn collect_unverified_modified_function_cmds(
    repo_path: &Path,
    state: &SessionState,
    test_store: &TestGraphStore,
    candidates: &[String],
) -> Vec<String> {
    let mut missing_verify_cmds = Vec::new();
    for rel_file in candidates {
        let Some(content) = read_repo_file(repo_path, rel_file) else {
            continue;
        };
        let f_risk = assess_file_risk_tier(repo_path, rel_file, Some(&content), 0);
        if f_risk == "LOW" {
            continue;
        }
        let ext = Path::new(rel_file)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("py");
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let parsed = parse_source_content(&content, rel_file, lang);
        let norm_rel = normalize_rel_path(rel_file);

        for fn_span in &parsed.functions {
            let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short.starts_with("test_")
                || matches!(short, "__init__" | "__repr__" | "new" | "default")
            {
                continue;
            }
            let reg_tests = get_registered_test_files(repo_path, rel_file, Some(&fn_span.name));
            let target_test = reg_tests
                .first()
                .cloned()
                .unwrap_or_else(|| suggest_test_file(rel_file));
            let ast_hash = normalized_ast_sha256(&fn_span.source, lang);

            let matching_bindings: Vec<_> = test_store
                .bindings
                .iter()
                .filter(|tb| {
                    normalize_rel_path(&tb.source_file) == norm_rel
                        && symbols_match(&tb.symbol_id, &fn_span.name)
                })
                .collect();

            let in_test_graph = matching_bindings
                .iter()
                .any(|tb| is_binding_qualifying_for_stop(repo_path, tb, &ast_hash, &f_risk));

            let has_non_qualifying_current_binding = !in_test_graph
                && matching_bindings
                    .iter()
                    .any(|tb| tb.ast_sha256 == ast_hash);

            let session_val = state
                .verified_targets
                .get(&format!("{}::{}", norm_rel, short))
                .or_else(|| state.verified_targets.get(&format!("{}::{}", norm_rel, fn_span.name)))
                .or_else(|| {
                    state
                        .verified_targets
                        .get(&format!("{}::FUNC:{}", norm_rel, short))
                })
                .or_else(|| {
                    state
                        .verified_targets
                        .get(&format!("{}::FUNC:{}", norm_rel, fn_span.name))
                })
                .or_else(|| state.verified_targets.get(&norm_rel));

            let in_session = session_val.is_some_and(|raw_val| {
                let grade = if let Some((g, hash)) = raw_val.split_once(':') {
                    if hash != ast_hash {
                        return false;
                    }
                    g
                } else {
                    raw_val.as_str()
                };
                match grade {
                    "TITANIUM" | "HUNK_NO_MUTANTS" => !has_non_qualifying_current_binding,
                    "SILVER" => in_test_graph && !has_non_qualifying_current_binding,
                    "NO_MUTANTS" => {
                        !has_non_qualifying_current_binding
                            && is_proof_qualifying("NO_MUTANTS", None, &f_risk, true, true)
                    }
                    _ => false,
                }
            });

            if !in_session && !in_test_graph {
                missing_verify_cmds.push(format!(
                    "rebut verify-proof --target \"{}\" --test \"{}\" --file \"{}\" --mutation-check --json",
                    fn_span.function_id, target_test, rel_file
                ));
            }
        }
    }
    missing_verify_cmds
}

fn gather_test_files_for_blind_stop(
    repo_path: &Path,
    state: &SessionState,
    test_store: &TestGraphStore,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_if_test = |rel: &str| {
        let norm = normalize_rel_path(rel);
        if !norm.is_empty()
            && (is_test_file_path(&norm) || is_registered_test_file(repo_path, &norm))
            && repo_path.join(&norm).is_file()
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    };

    for tb in &test_store.bindings {
        push_if_test(&tb.test_file);
    }
    for f in &state.modified_files {
        push_if_test(f);
    }
    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = safe_git_command(repo_path).args(&args).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line) {
                        push_if_test(&safe);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

fn check_registered_tests_stop(
    repo_path: &Path,
    cfg: &RebutConfig,
    ev_lower: &str,
    role: Option<&str>,
) -> Option<HookOutcome> {
    let reg_issues = audit_all_registered_tests_on_disk_with_policy(repo_path, |tb| {
        if cfg.gate.mode == "strict"
            || role == Some("verifier_blind")
            || is_high_risk_path(cfg, &tb.source_file)
            || is_high_risk_path(cfg, &tb.test_file)
        {
            AuditStrictness::StrictOrRlvr
        } else {
            AuditStrictness::VerifyDefault
        }
    });
    if reg_issues.is_empty() {
        return None;
    }
    let items: Vec<String> = reg_issues
        .iter()
        .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
        .collect();
    let msg = format!(
        "REBUT {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
        ev_lower.to_uppercase(),
        items.join("\n")
    );
    let mut outcome = HookOutcome::block(
        repo_path,
        "STOP_REGRESSION_TEST_DROPPED",
        "REGRESSION_TEST_DROPPED",
        ev_lower,
        role,
        None,
        msg,
        "Restore deleted/weakened certified test cases or unbind via `rebut test unbind`.",
    );
    if let Some(ref mut v) = outcome.stdout_json {
        v["issues"] = json!(reg_issues);
    }
    Some(outcome)
}

fn check_code_guard_stop(
    repo_path: &Path,
    ev_lower: &str,
    role: Option<&str>,
    candidates: &[String],
) -> Result<String, HookOutcome> {
    let report = check_code_files(repo_path, candidates);
    if report.passed {
        return Ok(report.risk_tier);
    }
    let items: Vec<String> = report
        .violations
        .iter()
        .filter(|v| v.severity == "error")
        .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
        .collect();
    let msg = format!(
        "REBUT {} GATE BLOCKED (CODE_GUARD_CATCH: {} violation(s)):\n{}",
        ev_lower.to_uppercase(),
        items.len().max(report.unverified_business_rules.len()),
        items.join("\n")
    );
    let mut outcome = HookOutcome::block(
        repo_path,
        "STOP_CODE_GUARD_CATCH",
        "CODE_GUARD_CATCH",
        ev_lower,
        role,
        None,
        msg,
        "Fix all static CodeGuard violations before completing.",
    );
    if let Some(ref mut v) = outcome.stdout_json {
        v["check_report"] = json!(report);
    }
    Err(outcome)
}

fn handle_verifier_blind_stop(
    repo_path: &Path,
    cfg: &RebutConfig,
    ev_lower: &str,
    state: &SessionState,
    test_store: &TestGraphStore,
) -> HookOutcome {
    if let Some(blocked) = check_registered_tests_stop(repo_path, cfg, ev_lower, Some("verifier_blind"))
    {
        return blocked;
    }
    let test_files = gather_test_files_for_blind_stop(repo_path, state, test_store);
    let mut missing_assertion_issues = Vec::new();
    for tf in test_files {
        let Some(content) = read_repo_file(repo_path, &tf) else {
            continue;
        };
        let test_cases = extract_test_cases(&content, &tf);
        if test_cases.is_empty() {
            if !body_contains_assertions(&content) {
                missing_assertion_issues.push(format!(
                    "- `{}` contains 0 test functions and no assertions",
                    tf
                ));
            }
        } else {
            for tc in test_cases {
                if !tc.has_real_assertions {
                    missing_assertion_issues.push(format!(
                        "- `{}::{}` has zero assertions",
                        tf, tc.name
                    ));
                } else if tc.is_unconditionally_skipped {
                    missing_assertion_issues.push(format!(
                        "- `{}::{}` is unconditionally skipped ({})",
                        tf,
                        tc.name,
                        tc.skip_markers.join(", ")
                    ));
                }
            }
        }
    }
    if !missing_assertion_issues.is_empty() {
        let msg = format!(
            "REBUT {} GATE BLOCKED (TEST_MISSING_ASSERTIONS):\n{}",
            ev_lower.to_uppercase(),
            missing_assertion_issues.join("\n")
        );
        let mut outcome = HookOutcome::block(
            repo_path,
            "STOP_TEST_MISSING_ASSERTIONS",
            "TEST_MISSING_ASSERTIONS",
            ev_lower,
            Some("verifier_blind"),
            None,
            msg,
            "Add concrete assertions to every test function before finishing Phase A.",
        );
        if let Some(ref mut v) = outcome.stdout_json {
            v["missing_assertions"] = json!(missing_assertion_issues);
        }
        return outcome;
    }
    HookOutcome {
        exit_code: 0,
        stdout_json: None,
        stderr_msg: None,
    }
}

pub(super) fn handle_stop(
    repo_path: &Path,
    cfg: &RebutConfig,
    ev_lower: &str,
    stdin_payload: &str,
) -> HookOutcome {
    let fields = extract_hook_fields(stdin_payload);
    let role = fields.agent_role.as_deref();
    let state = SessionState::load(repo_path);
    let test_store = load_test_graph_store(repo_path);

    match role {
        Some("architect") | Some("planner") => {
            return HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            };
        }
        Some("coder") | Some("worker") => {
            let candidates = gather_modified_source_files(repo_path, &state);
            if !candidates.is_empty()
                && let Err(blocked) = check_code_guard_stop(repo_path, ev_lower, role, &candidates)
            {
                return blocked;
            }
            return HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            };
        }
        Some("verifier_blind") => {
            return handle_verifier_blind_stop(repo_path, cfg, ev_lower, &state, &test_store);
        }
        _ => {}
    }

    if let Some(blocked) = check_registered_tests_stop(repo_path, cfg, ev_lower, role) {
        return blocked;
    }

    let candidates = gather_modified_source_files(repo_path, &state);
    if candidates.is_empty() {
        return HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        };
    }

    let risk_tier = match check_code_guard_stop(repo_path, ev_lower, role, &candidates) {
        Ok(rt) => rt,
        Err(blocked) => return blocked,
    };

    let enforce_proof = cfg.gate.enforce_on_stop
        && (role == Some("verifier") || matches!(risk_tier.as_str(), "MEDIUM" | "HIGH"));
    if enforce_proof {
        let missing_verify_cmds =
            collect_unverified_modified_function_cmds(repo_path, &state, &test_store, &candidates);
        if !missing_verify_cmds.is_empty() {
            let msg = format!(
                "REBUT {} GATE BLOCKED (MUTATION_PROOF_REQUIRED, risk={}): Modified production function(s) require runtime + AST mutation proof before completion:\n- {}",
                ev_lower.to_uppercase(),
                risk_tier,
                missing_verify_cmds.join("\n- ")
            );
            let mut outcome = HookOutcome::block(
                repo_path,
                "STOP_MUTATION_PROOF_REQUIRED",
                "MUTATION_PROOF_REQUIRED",
                ev_lower,
                role,
                None,
                msg,
                "Run `rebut verify` or `rebut verify-proof --mutation-check` on all modified functions.",
            );
            if let Some(ref mut v) = outcome.stdout_json {
                v["required_verifications"] = json!(missing_verify_cmds);
            }
            return outcome;
        }
    }

    HookOutcome {
        exit_code: 0,
        stdout_json: None,
        stderr_msg: None,
    }
}

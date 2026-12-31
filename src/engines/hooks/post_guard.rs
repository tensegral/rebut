use super::policy::{
    HookOutcome, ResolvedRepoPath, classify_state_path, extract_hook_fields,
    is_non_code_or_doc_path, is_test_file_path, resolve_canonical_repo_path, warn_state,
};
use super::stop_guard::{collect_unverified_modified_function_cmds, gather_modified_source_files};
use crate::analyzers::code_guard::{
    AuditStrictness, CheckCodeOptions, check_code_files_with_config,
};
use crate::analyzers::test_graph::{is_registered_test_file, load_test_graph_store};
use crate::foundation::config::{RebutConfig, SessionState, is_high_risk_path};
use serde_json::json;
use std::path::Path;

fn is_raw_test_runner_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    if lower.contains("rebut")
        || lower.contains("verify_runtime_proof")
        || lower.contains("selftest")
    {
        return false;
    }
    for seg in lower.split([';', '|', '&', '\n']) {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        for (i, tok) in tokens.iter().enumerate() {
            let base = tok
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(tok)
                .trim_end_matches(".exe")
                .trim_end_matches(".cmd")
                .trim_end_matches(".bat");
            if matches!(base, "pytest" | "py.test" | "vitest" | "jest") {
                return true;
            }
            if matches!(base, "cargo" | "go" | "dotnet" | "mvn" | "gradle" | "gradlew")
                && tokens.get(i + 1) == Some(&"test")
            {
                return true;
            }
            if matches!(base, "node" | "tsx") && tokens[i + 1..].contains(&"--test") {
                return true;
            }
            if matches!(base, "python" | "python3" | "py")
                && tokens.get(i + 1) == Some(&"-m")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "unittest"))
            {
                return true;
            }
            if base == "uv"
                && tokens.get(i + 1) == Some(&"run")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "py.test"))
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn handle_post_tool(
    repo_path: &Path,
    cfg: &RebutConfig,
    ev_lower: &str,
    stdin_payload: &str,
) -> HookOutcome {
    let fields = extract_hook_fields(stdin_payload);
    let tool_l = fields.tool_name.to_lowercase();
    let is_shell_tool = tool_l.contains("bash")
        || tool_l.contains("shell")
        || tool_l.contains("command")
        || tool_l.contains("terminal")
        || ev_lower.contains("shell");

    if (is_shell_tool || fields.raw_file.trim().is_empty())
        && let Some(ref cmd_str) = fields.shell_command
        && is_raw_test_runner_command(cmd_str)
    {
        let state = SessionState::load(repo_path);
        let candidates = gather_modified_source_files(repo_path, &state);
        if !candidates.is_empty() {
            let test_store = load_test_graph_store(repo_path);
            let missing =
                collect_unverified_modified_function_cmds(repo_path, &state, &test_store, &candidates);
            if !missing.is_empty() {
                let msg = format!(
                    "REBUT TEST GOVERNANCE NUDGE: Raw test command (`{}`) ran while {} modified function(s) still lack TITANIUM AST mutation proof. Seal them before finishing:\n- {}",
                    cmd_str.trim(),
                    missing.len(),
                    missing.join("\n- ")
                );
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "additionalContext": msg,
                            "required_verifications": missing,
                        }
                    })),
                    stderr_msg: None,
                };
            }
        }
        return HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        };
    }

    let raw_file = fields.raw_file;
    let state_match = classify_state_path(repo_path, cfg, &raw_file);
    let rel_file_opt = match resolve_canonical_repo_path(repo_path, &raw_file) {
        ResolvedRepoPath::Inside(r) if r != "." => Some(r),
        ResolvedRepoPath::Outside(out_p) if state_match.is_none() => {
            return HookOutcome::block(
                repo_path,
                "PATH_TRAVERSAL_POST_TOOL",
                "PATH_TRAVERSAL_BLOCKED",
                "PostToolUse",
                fields.agent_role.as_deref(),
                Some(&raw_file),
                format!(
                    "REBUT PATH TRAVERSAL GUARD (PostToolUse): Path `{}` resolves outside repository (`{}`).",
                    raw_file,
                    out_p.display()
                ),
                "Keep file edits inside the repository root.",
            );
        }
        _ => None,
    };

    let Some(rel_file) = rel_file_opt else {
        return HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        };
    };

    if is_test_file_path(&rel_file) || is_registered_test_file(repo_path, &rel_file) {
        if fields.agent_role.as_deref() == Some("verifier_blind") {
            let mut state = SessionState::load(repo_path);
            SessionState::push_unique(&mut state.modified_files, &rel_file);
            if let Err(e) = state.save(repo_path) {
                warn_state(e);
            }
        }
        return HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        };
    }

    if is_non_code_or_doc_path(&rel_file) {
        return HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        };
    }

    let mut state = SessionState::load(repo_path);
    SessionState::push_unique(&mut state.modified_files, &rel_file);
    let target_prefix = format!("{}::", rel_file);
    state
        .verified_targets
        .retain(|k, _| k != &rel_file && !k.starts_with(&target_prefix));
    if let Err(e) = state.save(repo_path) {
        warn_state(e);
    }

    let strictness = if cfg.gate.mode == "strict" || is_high_risk_path(cfg, &rel_file) {
        AuditStrictness::StrictOrRlvr
    } else {
        AuditStrictness::VerifyDefault
    };
    let report = check_code_files_with_config(
        repo_path,
        std::slice::from_ref(&rel_file),
        &CheckCodeOptions {
            read_only: false,
            changed_lines: None,
            strictness,
        },
        Some(cfg),
    );
    let context_msg = if report.passed {
        format!(
            "REBUT CHECK-CODE PASSED (`{}` | risk={}): 0 violations.",
            rel_file, report.risk_tier
        )
    } else {
        let items: Vec<String> = report
            .violations
            .iter()
            .map(|v| format!("- [{}] {}: {} ({})", v.rule_id, v.file, v.message, v.remediation))
            .collect();
        format!(
            "REBUT CHECK-CODE VIOLATIONS in `{}` (risk={}):\n{}",
            rel_file,
            report.risk_tier,
            items.join("\n")
        )
    };

    HookOutcome {
        exit_code: 0,
        stdout_json: Some(json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": context_msg,
                "check_report": report,
            }
        })),
        stderr_msg: None,
    }
}

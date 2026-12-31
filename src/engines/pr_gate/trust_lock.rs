//! Runner adapter-script supply-chain tamper lock & single-point fail-closed trust resolution.

use super::diff_setup::PreparedPrContext;
use super::types::{PrGateFinding, PrGateOptions};
use crate::analyzers::git_diff::{
    are_repo_paths_dirty_in_worktree, git_show_bytes_at_ref, is_rebut_toml_dirty_in_worktree,
    normalize_security_rel_path,
};
use crate::analyzers::mutation::collect_external_runner_script_paths;
use crate::foundation::audit::record_audit_event;
use crate::foundation::config::SessionState;
use std::fs;
use std::path::Path;

fn core4_lang_for_ext(ext: &str) -> &'static str {
    match ext {
        "py" | "pyi" => "python",
        "ts" | "tsx" | "mts" | "cts" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "rs" => "rust",
        "go" => "go",
        _ => "",
    }
}

fn path_has_symlink_component(repo_root: &Path, rel: &str) -> bool {
    let mut cur = repo_root.to_path_buf();
    for seg in rel.replace('\\', "/").split('/').filter(|s| !s.is_empty() && *s != ".") {
        cur.push(seg);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

pub(super) fn enforce_runner_trust_policy(
    ctx: &mut PreparedPrContext,
    opts: &PrGateOptions,
    rebut_toml_modified_in_diff: bool,
    findings: &mut Vec<PrGateFinding>,
) -> bool {
    let referenced_adapter_scripts =
        collect_external_runner_script_paths(&ctx.repo_root, &ctx.cfg.runners);
    let mut adapter_script_tampered = false;
    if !referenced_adapter_scripts.is_empty() {
        let mut tampered_paths: Vec<String> = Vec::new();
        for script_rel in &referenced_adapter_scripts {
            let sec_script = normalize_security_rel_path(script_rel);
            let in_diff = ctx.diff.files.iter().any(|e| {
                normalize_security_rel_path(&e.path) == sec_script
                    || e.old_path
                        .as_deref()
                        .is_some_and(|op| normalize_security_rel_path(op) == sec_script)
            });
            let symlinked = path_has_symlink_component(&ctx.repo_root, script_rel);
            let commit_diff_disk_mismatch = !ctx.effective_worktree_mode && {
                let live_bytes = fs::read(ctx.repo_root.join(script_rel)).ok();
                let head_bytes = git_show_bytes_at_ref(
                    &ctx.repo_root,
                    &ctx.diff.head_resolved,
                    script_rel,
                );
                let base_bytes = git_show_bytes_at_ref(
                    &ctx.repo_root,
                    &ctx.diff.merge_base,
                    script_rel,
                );
                live_bytes != head_bytes || live_bytes != base_bytes
            };
            if in_diff || symlinked || commit_diff_disk_mismatch {
                tampered_paths.push(script_rel.clone());
            }
        }
        let dirty_adapter =
            are_repo_paths_dirty_in_worktree(&ctx.repo_root, &referenced_adapter_scripts);
        if !tampered_paths.is_empty() || dirty_adapter {
            adapter_script_tampered = true;
            if tampered_paths.is_empty() {
                tampered_paths.push(referenced_adapter_scripts[0].clone());
            }
            for tp in tampered_paths {
                findings.push(PrGateFinding {
                    category: "security".to_string(),
                    code: "RUNNER_CONFIG_TAMPER".to_string(),
                    severity: "error".to_string(),
                    file: tp.clone(),
                    line: Some(1),
                    symbol: None,
                    message: format!(
                        "Runner adapter script `{}` referenced by `rebut.toml` was modified or diverges from committed HEAD/base (blocked fail-closed to prevent supply-chain RCE).",
                        tp
                    ),
                    remediation: Some(
                        "Revert changes to configured runner adapter scripts; adapter modifications require human review outside untrusted PR execution."
                            .to_string(),
                    ),
                    witness: None,
                });
            }
        }
    }

    let dirty_rebut_toml = opts.trust_repo_config
        && !rebut_toml_modified_in_diff
        && !adapter_script_tampered
        && !ctx.effective_worktree_mode
        && is_rebut_toml_dirty_in_worktree(&ctx.repo_root);
    let effective_trust = opts.trust_repo_config
        && !rebut_toml_modified_in_diff
        && !dirty_rebut_toml
        && !adapter_script_tampered;
    let trust_audit = ctx.cfg.runners.apply_trust_policy(effective_trust);
    if trust_audit.has_blocks() {
        let has_mutation = !opts.mutate_paths.is_empty();
        let runs_any_subprocess = has_mutation || opts.enable_impact_tests;
        let blocked_custom_matches_lang = has_mutation
            && !trust_audit.blocked_custom_keys.is_empty()
            && ctx.diff.changed_code_files.iter().any(|cf| {
                let ext = Path::new(cf)
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let lang = core4_lang_for_ext(&ext);
                let alt_ts = ext == "jsx" || ext == "tsx";
                trust_audit.blocked_custom_keys.iter().any(|k| {
                    k.eq_ignore_ascii_case(lang)
                        || k.eq_ignore_ascii_case(&ext)
                        || (alt_ts && k.eq_ignore_ascii_case("typescript"))
                })
            });
        let blocked_protocol_matches_diff = has_mutation
            && !trust_audit.blocked_protocol_extensions.is_empty()
            && ctx.diff.files.iter().any(|e| {
                !e.is_binary
                    && e.status != "D"
                    && Path::new(&e.path)
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|ext| {
                            let dot = format!(".{}", ext.to_ascii_lowercase());
                            trust_audit
                                .blocked_protocol_extensions
                                .iter()
                                .any(|b| b.eq_ignore_ascii_case(&dot))
                        })
            });
        let sev = if blocked_custom_matches_lang
            || blocked_protocol_matches_diff
            || (trust_audit.forced_sandbox_on
                && (runs_any_subprocess || rebut_toml_modified_in_diff))
        {
            "error"
        } else {
            "warning"
        };
        let mut parts: Vec<String> = Vec::new();
        if !trust_audit.blocked_custom_keys.is_empty() {
            parts.push(format!(
                "[runners.custom] keys {:?}",
                trust_audit.blocked_custom_keys
            ));
        }
        if !trust_audit.blocked_protocol_keys.is_empty() {
            parts.push(format!(
                "[runners.protocol] keys {:?}",
                trust_audit.blocked_protocol_keys
            ));
        }
        if !trust_audit.blocked_env_keys.is_empty() {
            parts.push(format!(
                "[runners].sandbox_env_allowlist {:?}",
                trust_audit.blocked_env_keys
            ));
        }
        if trust_audit.forced_sandbox_on {
            parts.push("sandbox = false / sandbox_baseline = false".to_string());
        }
        let msg = format!(
            "Untrusted `rebut.toml` runner configuration stripped (fail-closed): {}.",
            parts.join(", ")
        );
        findings.push(PrGateFinding {
            category: "security".to_string(),
            code: "UNTRUSTED_CUSTOM_RUNNER_BLOCKED".to_string(),
            severity: sev.to_string(),
            file: "rebut.toml".to_string(),
            line: Some(1),
            symbol: None,
            message: msg.clone(),
            remediation: Some(if rebut_toml_modified_in_diff || adapter_script_tampered {
                "Revert `rebut.toml` or adapter script changes; external runners cannot be trusted when modified in the same PR.".to_string()
            } else {
                "Pass `--trust-repo-config` (or set `REBUT_TRUST_REPO_CONFIG=1`) ONLY on trusted repositories.".to_string()
            }),
            witness: None,
        });
        if opts.record_session_if_present && SessionState::exists_on_disk(&ctx.repo_root) {
            record_audit_event(
                &ctx.repo_root,
                "UNTRUSTED_CONFIG_BLOCKED",
                Some("rebut.toml"),
                None,
                &msg,
                Some(serde_json::json!({
                    "blocked_custom_keys": trust_audit.blocked_custom_keys,
                    "blocked_protocol_keys": trust_audit.blocked_protocol_keys,
                    "blocked_env_keys": trust_audit.blocked_env_keys,
                    "forced_sandbox_on": trust_audit.forced_sandbox_on,
                    "rebut_toml_modified_in_diff": rebut_toml_modified_in_diff,
                })),
            );
        }
    }

    effective_trust
}

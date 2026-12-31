use super::policy::{
    HookInputFields, HookOutcome, ResolvedRepoPath, classify_state_path,
    enforce_agent_role_firewall, is_dangling_or_escaping_symlink, is_non_code_or_doc_path,
    is_protected_governance_path, is_skill_or_rule_file, is_test_file_path,
    normalize_line_endings, read_repo_file, resolve_canonical_repo_path,
};
use crate::analyzers::git_diff::{is_governance_or_runner_config_path, normalize_security_rel_path};
use crate::analyzers::test_graph::{is_registered_test_file, load_test_graph_store};
use crate::analyzers::test_integrity::{
    AuditStrictness, audit_test_diff_regression_with_strictness,
    audit_test_file_regression_with_strictness, extract_rust_inline_test_cases,
};
use crate::foundation::config::{RebutConfig, is_high_risk_path};
use crate::engines::pr_gate::runner_config::audit_runner_config_tamper_diff;
use serde_json::{Value, json};
use std::path::Path;

fn extract_proposed_full_test_content(
    repo_path: &Path,
    rel_file: &str,
    stdin_payload: &str,
) -> Result<Option<String>, String> {
    let Ok(val) = serde_json::from_str::<Value>(stdin_payload) else {
        return Ok(None);
    };
    if let Some(c) = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["tool_input"]["CodeContent"].as_str())
        .or_else(|| val["content"].as_str())
        .or_else(|| val["CodeContent"].as_str())
    {
        return Ok(Some(normalize_line_endings(c)));
    }
    let single_old = val["tool_input"]["old_string"]
        .as_str()
        .or_else(|| val["tool_input"]["old_text"].as_str())
        .or_else(|| val["tool_input"]["old_str"].as_str())
        .or_else(|| val["tool_input"]["TargetContent"].as_str())
        .or_else(|| val["old_string"].as_str())
        .or_else(|| val["old_str"].as_str());
    let single_new = val["tool_input"]["new_string"]
        .as_str()
        .or_else(|| val["tool_input"]["new_text"].as_str())
        .or_else(|| val["tool_input"]["new_str"].as_str())
        .or_else(|| val["tool_input"]["ReplacementContent"].as_str())
        .or_else(|| val["new_string"].as_str())
        .or_else(|| val["new_str"].as_str());
    let multi_edits = val["tool_input"]["edits"]
        .as_array()
        .or_else(|| val["tool_input"]["ReplacementChunks"].as_array())
        .or_else(|| val["edits"].as_array());

    if single_old.is_none() && single_new.is_none() && multi_edits.is_none() {
        return Ok(None);
    }

    let Some(disk_raw) = read_repo_file(repo_path, rel_file) else {
        return Err(format!(
            "Cannot read existing file `{}` on disk to verify patch edit (fail-closed).",
            rel_file
        ));
    };
    let mut disk = normalize_line_endings(&disk_raw);

    if let (Some(old_s), Some(new_s)) = (single_old, single_new) {
        let old_norm = normalize_line_endings(old_s);
        let new_norm = normalize_line_endings(new_s);
        let replace_all = val["tool_input"]["replace_all"]
            .as_bool()
            .or_else(|| val["tool_input"]["AllowMultiple"].as_bool())
            .or_else(|| val["replace_all"].as_bool())
            .unwrap_or(false);
        if old_norm.is_empty() || !disk.contains(&old_norm) {
            return Err(format!(
                "Edit `old_string` did not match current file `{}` on disk (fail-closed).",
                rel_file
            ));
        }
        disk = if replace_all {
            disk.replace(&old_norm, &new_norm)
        } else {
            disk.replacen(&old_norm, &new_norm, 1)
        };
        return Ok(Some(disk));
    }

    if let Some(edits) = multi_edits {
        if edits.is_empty() {
            return Err(format!(
                "Empty `edits` array targeting file `{}` (fail-closed).",
                rel_file
            ));
        }
        for (idx, ed) in edits.iter().enumerate() {
            let (Some(old_s), Some(new_s)) = (
                ed["old_string"]
                    .as_str()
                    .or_else(|| ed["old_text"].as_str())
                    .or_else(|| ed["old_str"].as_str())
                    .or_else(|| ed["TargetContent"].as_str()),
                ed["new_string"]
                    .as_str()
                    .or_else(|| ed["new_text"].as_str())
                    .or_else(|| ed["new_str"].as_str())
                    .or_else(|| ed["ReplacementContent"].as_str()),
            ) else {
                return Err(format!(
                    "Malformed edit entry #{} targeting file `{}` (fail-closed).",
                    idx + 1,
                    rel_file
                ));
            };
            let old_norm = normalize_line_endings(old_s);
            let new_norm = normalize_line_endings(new_s);
            let replace_all = ed["replace_all"]
                .as_bool()
                .or_else(|| ed["AllowMultiple"].as_bool())
                .or_else(|| val["tool_input"]["replace_all"].as_bool())
                .unwrap_or(false);
            if old_norm.is_empty() || !disk.contains(&old_norm) {
                return Err(format!(
                    "Multi-edit entry #{} `old_string` did not match file `{}` on disk (fail-closed).",
                    idx + 1,
                    rel_file
                ));
            }
            disk = if replace_all {
                disk.replace(&old_norm, &new_norm)
            } else {
                disk.replacen(&old_norm, &new_norm, 1)
            };
        }
        return Ok(Some(disk));
    }

    Err(format!(
        "Unresolvable edit payload targeting file `{}` (fail-closed).",
        rel_file
    ))
}

fn check_extra_patch_paths(
    repo_path: &Path,
    cfg: &RebutConfig,
    fields: &HookInputFields,
    is_patch_tool: bool,
    stdin_payload: &str,
) -> Option<HookOutcome> {
    let role = fields.agent_role.as_deref();
    for extra_raw in &fields.extra_patch_paths {
        if is_dangling_or_escaping_symlink(repo_path, extra_raw) {
            return Some(HookOutcome::block(
                repo_path,
                "PATH_TRAVERSAL_PATCH_SYMLINK",
                "PATH_TRAVERSAL_BLOCKED",
                "PreToolUse",
                role,
                Some(extra_raw),
                format!(
                    "REBUT PATH TRAVERSAL GUARD: Patch path `{}` traverses a dangling or escaping symlink (fail-closed).",
                    extra_raw
                ),
                "Keep all file patches inside the repository root without escaping/dangling symlinks.",
            ));
        }
        let extra_sm = classify_state_path(repo_path, cfg, extra_raw);
        match resolve_canonical_repo_path(repo_path, extra_raw) {
            ResolvedRepoPath::Outside(out_p) => {
                if let Some(ref sm) = extra_sm {
                    if sm.is_protected_state {
                        return Some(HookOutcome::block(
                            repo_path,
                            "PROTECTED_GOVERNANCE_PATCH_WRITE",
                            "PROTECTED_GOVERNANCE_PATH",
                            "PreToolUse",
                            role,
                            Some(&sm.display_path),
                            format!(
                                "REBUT GOVERNANCE GUARD: Patch targeting protected governance path `{}` is blocked (human-only).",
                                sm.display_path
                            ),
                            "Governance ledgers and config files are human-only.",
                        ));
                    }
                } else {
                    return Some(HookOutcome::block(
                        repo_path,
                        "PATH_TRAVERSAL_PATCH_WRITE",
                        "PATH_TRAVERSAL_BLOCKED",
                        "PreToolUse",
                        role,
                        Some(extra_raw),
                        format!(
                            "REBUT PATH TRAVERSAL GUARD: Patch path `{}` resolves outside repository (`{}`).",
                            extra_raw,
                            out_p.display()
                        ),
                        "Keep all file patches inside the repository root.",
                    ));
                }
            }
            ResolvedRepoPath::Unresolvable(_) => {
                return Some(HookOutcome::block(
                    repo_path,
                    "PATH_TRAVERSAL_PATCH_WRITE",
                    "PATH_TRAVERSAL_BLOCKED",
                    "PreToolUse",
                    role,
                    Some(extra_raw),
                    format!(
                        "REBUT PATH TRAVERSAL GUARD: Unresolvable patch target `{}` blocked (fail-closed).",
                        extra_raw
                    ),
                    "Provide a valid repo-relative path.",
                ));
            }
            ResolvedRepoPath::Inside(ep) => {
                if is_protected_governance_path(&ep)
                    || extra_sm.as_ref().is_some_and(|m| m.is_protected_state)
                {
                    return Some(HookOutcome::block(
                        repo_path,
                        "PROTECTED_GOVERNANCE_PATCH_WRITE",
                        "PROTECTED_GOVERNANCE_PATH",
                        "PreToolUse",
                        role,
                        Some(&ep),
                        format!(
                            "REBUT GOVERNANCE GUARD: Patch targeting protected governance path `{}` is blocked (human-only).",
                            ep
                        ),
                        "Governance files are human-only and cannot be modified by agent patches.",
                    ));
                }
                if is_governance_or_runner_config_path(&ep) {
                    return Some(HookOutcome::block(
                        repo_path,
                        "RUNNER_CONFIG_TAMPER_HOOK",
                        "RUNNER_CONFIG_TAMPER",
                        "PreToolUse",
                        role,
                        Some(&ep),
                        format!(
                            "REBUT RUNNER CONFIG GUARD: Multi-target or opaque `{}` targeting runner config `{}` is blocked (fail-closed).",
                            fields.tool_name, ep
                        ),
                        "Edit runner configuration files individually via structured Write/Edit tools so directive-aware anti-tamper validation runs.",
                    ));
                }
                let ep_is_test = is_test_file_path(&ep) || is_registered_test_file(repo_path, &ep);
                let ep_is_rs = ep.to_ascii_lowercase().ends_with(".rs");
                let ep_has_inline_rust = ep_is_rs
                    && (read_repo_file(repo_path, &ep)
                        .is_some_and(|b| !extract_rust_inline_test_cases(&b, &ep).is_empty())
                        || (is_patch_tool
                            && (stdin_payload.contains("#[test]")
                                || stdin_payload.contains("::test]")
                                || stdin_payload.contains("::test(")
                                || stdin_payload.contains("#[rstest"))));
                if ep_is_test || ep_has_inline_rust {
                    return Some(HookOutcome::block(
                        repo_path,
                        "OPAQUE_TEST_PATCH_BLOCK",
                        "REGRESSION_TEST_DROPPED",
                        "PreToolUse",
                        role,
                        Some(&ep),
                        format!(
                            "REBUT TEST INTEGRITY GUARD: Multi-target or opaque `{}` targeting test/inline-test file `{}` is blocked (fail-closed).",
                            fields.tool_name, ep
                        ),
                        "Edit test files individually with Write/Edit tools providing explicit content/old_string/new_string so AST anti-tamper validation runs.",
                    ));
                }
                if let Some(r) = role {
                    let ep_spec = extra_sm.as_ref().is_some_and(|m| m.is_spec_doc)
                        || (ep.starts_with("docs/specs/") && ep.ends_with(".spec.md"));
                    let ep_gov = extra_sm.as_ref().is_some_and(|m| m.is_governed_state);
                    let ep_prot = extra_sm.as_ref().is_some_and(|m| m.is_protected_state);
                    let ep_skill = is_skill_or_rule_file(&ep);
                    let ep_non_code = is_non_code_or_doc_path(&ep);
                    if let Some(blocked) = enforce_agent_role_firewall(
                        repo_path,
                        r,
                        &ep,
                        false,
                        true,
                        ep_spec,
                        ep_gov,
                        ep_prot,
                        ep_is_test,
                        ep_skill,
                        ep_non_code,
                    ) {
                        return Some(blocked);
                    }
                }
            }
        }
    }
    None
}

fn check_runner_config_edit(
    repo_path: &Path,
    rel_file: &str,
    fields: &HookInputFields,
    is_patch_tool: bool,
    stdin_payload: &str,
) -> Option<HookOutcome> {
    if !is_governance_or_runner_config_path(rel_file)
        || normalize_security_rel_path(rel_file) == "rebut.toml"
    {
        return None;
    }
    let role = fields.agent_role.as_deref();
    let proposed_opt = match extract_proposed_full_test_content(repo_path, rel_file, stdin_payload)
    {
        Ok(Some(full)) => Some(full),
        Ok(None) => fields.proposed.clone(),
        Err(err_reason) => {
            return Some(HookOutcome::block(
                repo_path,
                "RUNNER_CONFIG_TAMPER_HOOK",
                "RUNNER_CONFIG_TAMPER",
                "PreToolUse",
                role,
                Some(rel_file),
                format!(
                    "REBUT RUNNER CONFIG GUARD BLOCKED `{}` (FAIL-CLOSED): {}",
                    rel_file, err_reason
                ),
                "Use explicit Write or Edit with clean non-hijack runner configuration.",
            ));
        }
    };
    if is_patch_tool || proposed_opt.is_none() {
        return Some(HookOutcome::block(
            repo_path,
            "RUNNER_CONFIG_TAMPER_HOOK",
            "RUNNER_CONFIG_TAMPER",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT RUNNER CONFIG GUARD BLOCKED opaque `{}` on `{}` (FAIL-CLOSED).",
                fields.tool_name, rel_file
            ),
            "Edit runner configuration files with explicit Write/Edit tools providing full content or old_string/new_string so directive-aware anti-tamper validation runs.",
        ));
    }
    if let Some(ref prop_content) = proposed_opt {
        let disk_base = read_repo_file(repo_path, rel_file).map(|s| normalize_line_endings(&s));
        let tamper_errors: Vec<_> = audit_runner_config_tamper_diff(
            rel_file,
            disk_base.as_deref(),
            prop_content,
            None,
        )
        .into_iter()
        .filter(|f| f.severity == "error")
        .collect();
        if let Some(first) = tamper_errors.first() {
            return Some(HookOutcome::block(
                repo_path,
                "RUNNER_CONFIG_TAMPER_HOOK",
                "RUNNER_CONFIG_TAMPER",
                "PreToolUse",
                role,
                Some(rel_file),
                format!(
                    "REBUT RUNNER CONFIG GUARD BLOCKED `{}`: {}",
                    rel_file, first.message
                ),
                first
                    .remediation
                    .as_deref()
                    .unwrap_or("Remove runner hijack / test-disabling directives from configuration."),
            ));
        }
    }
    None
}

fn hook_file_strictness(
    repo_path: &Path,
    cfg: &RebutConfig,
    rel_file: &str,
    role: Option<&str>,
) -> AuditStrictness {
    if cfg.gate.mode == "strict"
        || is_high_risk_path(cfg, rel_file)
        || role == Some("verifier_blind")
    {
        return AuditStrictness::StrictOrRlvr;
    }
    let norm = rel_file.replace('\\', "/");
    let store = load_test_graph_store(repo_path);
    if store.bindings.iter().any(|b| {
        b.test_file.replace('\\', "/") == norm && is_high_risk_path(cfg, &b.source_file)
    }) {
        return AuditStrictness::StrictOrRlvr;
    }
    AuditStrictness::VerifyDefault
}

#[allow(clippy::too_many_arguments)]
fn check_test_file_edit(
    repo_path: &Path,
    cfg: &RebutConfig,
    rel_file: &str,
    fields: &HookInputFields,
    tool_l: &str,
    is_delete: bool,
    is_patch_tool: bool,
    stdin_payload: &str,
) -> Option<HookOutcome> {
    let role = fields.agent_role.as_deref();
    if is_delete {
        return Some(HookOutcome::block(
            repo_path,
            "TEST_FILE_DELETE_BLOCK",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT ADDITIVE REGRESSION GUARD BLOCKED: Deleting test file `{}` via `{}` is blocked.",
                rel_file, fields.tool_name
            ),
            "Do not delete test files while their corresponding source code exists.",
        ));
    }
    match extract_proposed_full_test_content(repo_path, rel_file, stdin_payload) {
        Err(err_reason) => Some(HookOutcome::block(
            repo_path,
            "UNRESOLVABLE_TEST_EDIT",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): {}",
                rel_file, err_reason
            ),
            "Provide a valid full-file write or matching old_string/new_string edit so AST anti-tamper checks can run.",
        )),
        Ok(None) if is_patch_tool || is_delete => Some(HookOutcome::block(
            repo_path,
            "OPAQUE_TEST_PATCH_BLOCK",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): Opaque `{}` edits on test files (new or existing) cannot be AST-verified.",
                rel_file, fields.tool_name
            ),
            "Use Write or Edit with explicit content/old_string/new_string on test files.",
        )),
        Ok(Some(proposed_full)) => {
            let strictness = hook_file_strictness(repo_path, cfg, rel_file, role);
            let mut reg_issues = audit_test_file_regression_with_strictness(
                repo_path,
                rel_file,
                &proposed_full,
                strictness,
            );
            if reg_issues.is_empty() && !is_registered_test_file(repo_path, rel_file) {
                let disk_baseline = read_repo_file(repo_path, rel_file);
                reg_issues.extend(
                    audit_test_diff_regression_with_strictness(
                        rel_file,
                        disk_baseline.as_deref(),
                        Some(&proposed_full),
                        false,
                        None,
                        &[],
                        Some(repo_path),
                        strictness,
                    )
                    .into_iter()
                    .filter(|i| i.severity == "error"),
                );
            }
            if !reg_issues.is_empty() {
                let lines: Vec<String> = reg_issues
                    .iter()
                    .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                    .collect();
                let msg = format!(
                    "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}`:\n{}",
                    rel_file,
                    lines.join("\n")
                );
                let mut outcome = HookOutcome::block(
                    repo_path,
                    "TEST_INTEGRITY_REGRESSION_BLOCK",
                    "REGRESSION_TEST_DROPPED",
                    "PreToolUse",
                    role,
                    Some(rel_file),
                    msg,
                    "Fix all test integrity/anti-tamper violations before editing the test file.",
                );
                if let Some(ref mut v) = outcome.stdout_json {
                    v["issues"] = json!(reg_issues);
                }
                return Some(outcome);
            }
            None
        }
        Ok(None) => {
            if is_registered_test_file(repo_path, rel_file)
                || tool_l.contains("rename")
                || tool_l.contains("move")
                || tool_l.contains("copy")
            {
                return Some(HookOutcome::block(
                    repo_path,
                    "UNRESOLVABLE_TEST_WRITE",
                    "REGRESSION_TEST_DROPPED",
                    "PreToolUse",
                    role,
                    Some(rel_file),
                    format!(
                        "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): `{}` provided no verifiable test content.",
                        rel_file, fields.tool_name
                    ),
                    "Use Write/Edit with explicit content or old_string/new_string.",
                ));
            }
            None
        }
    }
}

fn check_inline_rust_test_edit(
    repo_path: &Path,
    cfg: &RebutConfig,
    rel_file: &str,
    fields: &HookInputFields,
    is_delete: bool,
    is_patch_tool: bool,
    stdin_payload: &str,
) -> Option<HookOutcome> {
    if !rel_file.to_ascii_lowercase().ends_with(".rs") {
        return None;
    }
    let role = fields.agent_role.as_deref();
    let disk_baseline = read_repo_file(repo_path, rel_file);
    let has_disk_inline = disk_baseline
        .as_deref()
        .is_some_and(|b| !extract_rust_inline_test_cases(b, rel_file).is_empty());
    let patch_adds_inline_rust = is_patch_tool
        && (stdin_payload.contains("#[test]")
            || stdin_payload.contains("::test]")
            || stdin_payload.contains("::test(")
            || stdin_payload.contains("#[rstest"));
    if (has_disk_inline && (is_patch_tool || is_delete)) || patch_adds_inline_rust {
        return Some(HookOutcome::block(
            repo_path,
            "OPAQUE_INLINE_RUST_TEST_PATCH_BLOCK",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): Opaque `{}` on a Rust file containing inline `#[test]` cases cannot be AST-verified.",
                rel_file, fields.tool_name
            ),
            "Use Write/Edit with explicit content or old_string/new_string.",
        ));
    }
    match extract_proposed_full_test_content(repo_path, rel_file, stdin_payload) {
        Err(err_reason) if has_disk_inline => Some(HookOutcome::block(
            repo_path,
            "UNRESOLVABLE_INLINE_RUST_TEST_EDIT",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): {}",
                rel_file, err_reason
            ),
            "Provide matching old_string/new_string or full file content so inline Rust test integrity can be verified.",
        )),
        Ok(Some(proposed_full)) => {
            let has_prop_inline =
                !extract_rust_inline_test_cases(&proposed_full, rel_file).is_empty();
            if has_disk_inline || has_prop_inline {
                let strictness = hook_file_strictness(repo_path, cfg, rel_file, role);
                let inline_issues: Vec<_> = audit_test_diff_regression_with_strictness(
                    rel_file,
                    disk_baseline.as_deref(),
                    Some(&proposed_full),
                    false,
                    None,
                    &[],
                    Some(repo_path),
                    strictness,
                )
                .into_iter()
                .filter(|i| i.severity == "error")
                .collect();
                if !inline_issues.is_empty() {
                    let lines: Vec<String> = inline_issues
                        .iter()
                        .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                        .collect();
                    let msg = format!(
                        "REBUT INLINE RUST TEST GUARD BLOCKED `{}`:\n{}",
                        rel_file,
                        lines.join("\n")
                    );
                    let mut outcome = HookOutcome::block(
                        repo_path,
                        "INLINE_RUST_TEST_REGRESSION_BLOCK",
                        "REGRESSION_TEST_DROPPED",
                        "PreToolUse",
                        role,
                        Some(rel_file),
                        msg,
                        "Restore inline Rust `#[test]` attributes and assertions before editing.",
                    );
                    if let Some(ref mut v) = outcome.stdout_json {
                        v["issues"] = json!(inline_issues);
                    }
                    return Some(outcome);
                }
            }
            None
        }
        Ok(None) if has_disk_inline => Some(HookOutcome::block(
            repo_path,
            "UNRESOLVABLE_INLINE_RUST_TEST_EDIT",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(rel_file),
            format!(
                "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): `{}` provided no verifiable content for file containing inline `#[test]` cases.",
                rel_file, fields.tool_name
            ),
            "Use Write/Edit with explicit content or old_string/new_string.",
        )),
        _ => None,
    }
}

pub(super) fn handle_pre_tool_file(
    repo_path: &Path,
    cfg: &RebutConfig,
    ev_lower: &str,
    fields: &HookInputFields,
    stdin_payload: &str,
) -> HookOutcome {
    let tool_l = fields.tool_name.to_lowercase();
    let is_read = tool_l.contains("read")
        || tool_l.contains("view")
        || tool_l.contains("grep")
        || tool_l.contains("glob")
        || tool_l.contains("search")
        || ev_lower.contains("read");
    let is_delete = tool_l.contains("delete") || tool_l.contains("remove");
    let is_patch_tool = tool_l.contains("patch");
    let is_write = tool_l.contains("write")
        || tool_l.contains("edit")
        || is_patch_tool
        || tool_l.contains("create_file")
        || is_delete
        || tool_l.contains("replace")
        || tool_l.contains("rename")
        || tool_l.contains("move")
        || tool_l.contains("copy");
    let role = fields.agent_role.as_deref();

    if is_write
        && let Some(blocked) =
            check_extra_patch_paths(repo_path, cfg, fields, is_patch_tool, stdin_payload)
    {
        return blocked;
    }

    if (is_write || role == Some("verifier_blind"))
        && is_dangling_or_escaping_symlink(repo_path, &fields.raw_file)
    {
        return HookOutcome::block(
            repo_path,
            "PATH_TRAVERSAL_SYMLINK_ESCAPE",
            "PATH_TRAVERSAL_BLOCKED",
            "PreToolUse",
            role,
            Some(&fields.raw_file),
            format!(
                "REBUT PATH TRAVERSAL GUARD: Path `{}` traverses a dangling or escaping symlink (fail-closed).",
                fields.raw_file
            ),
            "Restrict file operations to real paths inside the repository root.",
        );
    }

    let state_match = classify_state_path(repo_path, cfg, &fields.raw_file);
    let rel_file = match resolve_canonical_repo_path(repo_path, &fields.raw_file) {
        ResolvedRepoPath::Inside(r) if r != "." => r,
        ResolvedRepoPath::Outside(out_p) => {
            if let Some(sm) = state_match {
                if is_write && sm.is_protected_state {
                    return HookOutcome::block(
                        repo_path,
                        "PROTECTED_GOVERNANCE_FILE_WRITE",
                        "PROTECTED_GOVERNANCE_PATH",
                        "PreToolUse",
                        role,
                        Some(&sm.display_path),
                        format!(
                            "REBUT GOVERNANCE GUARD: Direct write to protected governance path `{}` is blocked (human-only).",
                            sm.display_path
                        ),
                        "Use sanctioned `rebut` CLI commands or ask a human operator.",
                    );
                }
                if let Some(r) = role
                    && let Some(blocked) = enforce_agent_role_firewall(
                        repo_path,
                        r,
                        &sm.display_path,
                        is_read,
                        is_write,
                        sm.is_spec_doc,
                        sm.is_governed_state,
                        sm.is_protected_state,
                        false,
                        false,
                        true,
                    )
                {
                    return blocked;
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }
            if is_write || role == Some("verifier_blind") {
                return HookOutcome::block(
                    repo_path,
                    "PATH_TRAVERSAL_OUTSIDE_REPO",
                    "PATH_TRAVERSAL_BLOCKED",
                    "PreToolUse",
                    role,
                    Some(&fields.raw_file),
                    format!(
                        "REBUT PATH TRAVERSAL GUARD: Path `{}` resolves outside repository (`{}`).",
                        fields.raw_file,
                        out_p.display()
                    ),
                    "Restrict file operations to paths inside the repository root.",
                );
            }
            return HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            };
        }
        ResolvedRepoPath::Inside(_) | ResolvedRepoPath::Unresolvable(_) => {
            if !fields.raw_file.trim().is_empty() && (is_write || role == Some("verifier_blind")) {
                return HookOutcome::block(
                    repo_path,
                    "PATH_TRAVERSAL_UNRESOLVABLE",
                    "PATH_TRAVERSAL_BLOCKED",
                    "PreToolUse",
                    role,
                    Some(&fields.raw_file),
                    format!(
                        "REBUT PATH TRAVERSAL GUARD: Path `{}` could not be canonically resolved inside repository (fail-closed).",
                        fields.raw_file
                    ),
                    "Provide a valid repo-relative path.",
                );
            }
            return HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            };
        }
    };

    let is_spec_doc = state_match.as_ref().is_some_and(|m| m.is_spec_doc)
        || (rel_file.starts_with("docs/specs/") && rel_file.ends_with(".spec.md"));
    let is_governed_state = state_match.as_ref().is_some_and(|m| m.is_governed_state);
    let is_protected_state = is_protected_governance_path(&rel_file)
        || state_match.as_ref().is_some_and(|m| m.is_protected_state);
    let is_skill_doc = is_skill_or_rule_file(&rel_file);
    let is_test_doc = is_test_file_path(&rel_file) || is_registered_test_file(repo_path, &rel_file);
    let is_non_code_doc = is_non_code_or_doc_path(&rel_file);

    if is_write && is_protected_state {
        return HookOutcome::block(
            repo_path,
            "PROTECTED_GOVERNANCE_FILE_WRITE",
            "PROTECTED_GOVERNANCE_PATH",
            "PreToolUse",
            role,
            Some(&rel_file),
            format!(
                "REBUT GOVERNANCE GUARD: Direct write to protected governance path `{}` is blocked (human-only).",
                rel_file
            ),
            "Governance files (`rebut.toml`, `rebut.waivers.json`, `.cargo/config*`, `sitecustomize.py`, `usercustomize.py`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, `.github/workflows/**`, `.rebut/**`, `test_graph.json`, `.snapshots/**`) are human-only.",
        );
    }

    if is_write
        && let Some(blocked) =
            check_runner_config_edit(repo_path, &rel_file, fields, is_patch_tool, stdin_payload)
    {
        return blocked;
    }

    if let Some(r) = role
        && let Some(blocked) = enforce_agent_role_firewall(
            repo_path,
            r,
            &rel_file,
            is_read,
            is_write,
            is_spec_doc,
            is_governed_state,
            is_protected_state,
            is_test_doc,
            is_skill_doc,
            is_non_code_doc,
        )
    {
        return blocked;
    }

    if is_test_doc && is_write
        && let Some(blocked) = check_test_file_edit(
            repo_path,
            cfg,
            &rel_file,
            fields,
            &tool_l,
            is_delete,
            is_patch_tool,
            stdin_payload,
        )
    {
        return blocked;
    }

    if !is_test_doc
        && is_write
        && let Some(blocked) = check_inline_rust_test_edit(
            repo_path,
            cfg,
            &rel_file,
            fields,
            is_delete,
            is_patch_tool,
            stdin_payload,
        )
    {
        return blocked;
    }

    HookOutcome {
        exit_code: 0,
        stdout_json: None,
        stderr_msg: None,
    }
}

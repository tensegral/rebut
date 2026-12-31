use crate::foundation::audit::record_audit_event_with_role;
use crate::foundation::config::{RebutConfig, rebut_specs_dir};
use crate::foundation::diag;
pub(super) use crate::foundation::fs_util::{
    ResolvedRepoPath, canonicalize_with_tail, is_dangling_or_escaping_symlink,
    read_bounded_source_file, resolve_canonical_repo_path, sanitize_repo_relative_path,
};
use crate::foundation::fs_util::rebut_dot_dir;
pub(super) use crate::foundation::git_exec::safe_git_command;
pub(super) use crate::foundation::text::{
    is_non_code_or_doc_path, is_test_file_path, normalize_line_endings, normalize_rel_path,
    normalized_ast_sha256, symbols_match,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutcome {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout_json: Option<Value>,
    #[serde(default)]
    pub stderr_msg: Option<String>,
}

impl HookOutcome {
    #[allow(clippy::too_many_arguments)]
    pub fn block(
        repo_path: &Path,
        rule_id: &str,
        code: &str,
        event: &str,
        role: Option<&str>,
        matched: Option<&str>,
        reason: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        let reason_str = reason.into();
        let remediation_str = remediation.into();
        diag::debug(
            "hooks",
            format!(
                "BLOCK event={} role={} rule={} code={} matched={} reason={}",
                event,
                role.unwrap_or("single"),
                rule_id,
                code,
                matched.unwrap_or("-"),
                reason_str
            ),
        );
        let audit_event_type = if code == "ROLE_FIREWALL_VIOLATION" {
            "ROLE_FIREWALL_VIOLATION"
        } else {
            "HOOK_BLOCKED"
        };
        record_audit_event_with_role(
            repo_path,
            audit_event_type,
            role,
            matched,
            None,
            &reason_str,
            Some(serde_json::json!({
                "rule_id": rule_id,
                "code": code,
                "hook_event": event,
                "role": role,
                "matched": matched,
                "remediation": remediation_str,
            })),
        );
        let mut payload = serde_json::json!({
            "decision": "block",
            "rule_id": rule_id,
            "code": code,
            "reason": reason_str,
            "remediation": remediation_str,
        });
        if let Some(r) = role {
            payload["role"] = serde_json::json!(r);
        }
        if let Some(m) = matched {
            payload["matched"] = serde_json::json!(m);
        }
        Self {
            exit_code: 2,
            stdout_json: Some(payload),
            stderr_msg: Some(reason_str),
        }
    }
}

pub(super) fn read_repo_file(repo_path: &Path, rel: &str) -> Option<String> {
    read_bounded_source_file(&repo_path.join(rel))
}

pub(super) fn warn_state(msg: impl AsRef<str>) {
    diag::warn("state", msg.as_ref());
}

/// Centralized Proof-Certification Role Lock shared across CLI `verify-proof`, CLI `test bind`,
/// CLI `audit-rlvr`, MCP `rebut_verify_proof`, and Bash role firewall.
///
/// Allows ONLY single-agent (`None`) and `verifier`.
/// Rejects `verifier_blind`, `coder`, `worker`, `architect`, `planner`, and unrecognized roles.
pub fn check_proof_certification_role(role: Option<&str>) -> Result<(), String> {
    let Some(raw_role) = role.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    match raw_role.to_ascii_lowercase().as_str() {
        "verifier" | "single" | "default" | "none" => Ok(()),
        "verifier_blind" => Err(
            "REBUT ROLE FIREWALL (`verifier_blind`): proof certification runs live mutations and leaks source diffs; transition to `verifier` (Phase B) before running mutation proof or binding test graph.".to_string(),
        ),
        "coder" | "worker" => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot self-certify proofs or bind test graph; hand off verification to `verifier` (or run single-agent with unset `REBUT_AGENT_ROLE`).",
            raw_role
        )),
        "architect" | "planner" => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Architect/Planner cannot certify runtime proofs or bind test graph; hand off verification to `verifier`.",
            raw_role
        )),
        _ => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Unrecognized `REBUT_AGENT_ROLE` blocked fail-closed; use `verifier` or unset `REBUT_AGENT_ROLE`.",
            raw_role
        )),
    }
}

/// Shared D2 Role Firewall for `rebut verify`, `rebut pr-gate`, MCP `rebut_verify`, and Bash hooks:
/// - `None` / `single` / `default` / `none` / `verifier`: allowed full verification & mutation.
/// - `coder` / `worker`: allowed Layer-1 `fast == true` only (blocked from full/mutation certification).
/// - `verifier_blind`: ALWAYS blocked (even `fast == true`, preventing `CodeGuard`/`src/` leak).
/// - `architect` / `planner` & unrecognized roles: ALWAYS blocked fail-closed.
pub fn check_verify_role(role: Option<&str>, fast: bool) -> Result<(), String> {
    let Some(raw_role) = role.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    match raw_role.to_ascii_lowercase().as_str() {
        "verifier" | "single" | "default" | "none" => Ok(()),
        "coder" | "worker" if fast => Ok(()),
        "coder" | "worker" => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Coder/Worker may only run Layer-1 static check (`--fast` / `fast: true`, without `--receipt-out`); hand off full mutation verification to `verifier`.",
            raw_role
        )),
        "verifier_blind" => Err(
            "REBUT ROLE FIREWALL (`verifier_blind`): `rebut verify` / `pr-gate` inspects production source code and CodeGuard findings and is blocked even with `--fast`. Use `rebut blind` during Phase A.".to_string(),
        ),
        "architect" | "planner" => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Architect/Planner cannot invoke `rebut verify` / `pr-gate`; hand off verification to `verifier`.",
            raw_role
        )),
        _ => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Unrecognized `REBUT_AGENT_ROLE` blocked fail-closed; use `verifier` or unset `REBUT_AGENT_ROLE`.",
            raw_role
        )),
    }
}

/// Shared role check for non-blind read/audit commands (`rebut check-code`, `rebut audit`,
/// MCP `rebut_audit_report`). Allows single-agent (`None`) and all non-blind recognized roles;
/// blocks `verifier_blind` and unrecognized roles fail-closed.
pub fn check_non_blind_role(role: Option<&str>) -> Result<(), String> {
    let Some(raw_role) = role.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    match raw_role.to_ascii_lowercase().as_str() {
        "single" | "default" | "none" | "architect" | "planner" | "coder" | "worker"
        | "verifier" => Ok(()),
        "verifier_blind" => Err(
            "REBUT ROLE FIREWALL (`verifier_blind`): This command inspects production source paths or coder events and is blocked in blind verification mode. Use `rebut blind` during Phase A.".to_string(),
        ),
        _ => Err(format!(
            "REBUT ROLE FIREWALL (`{}`): Unrecognized `REBUT_AGENT_ROLE` blocked fail-closed; use a valid role or unset `REBUT_AGENT_ROLE`.",
            raw_role
        )),
    }
}

pub(super) fn resolve_hook_rel_path(repo_path: &Path, raw_path: &str) -> Option<String> {
    match resolve_canonical_repo_path(repo_path, raw_path) {
        ResolvedRepoPath::Inside(rel) if rel != "." => Some(rel),
        _ => None,
    }
}

/// Always-on protected governance paths that agents (even single-agent mode with `agent_role == None`)
/// must NEVER overwrite directly via file or shell tools.
pub(super) fn is_protected_governance_path(rel_file: &str) -> bool {
    let norm_raw = normalize_rel_path(rel_file);
    let norm = norm_raw
        .split('/')
        .map(|seg| seg.split(':').next().unwrap_or(seg).trim_end_matches(['.', ' ']))
        .filter(|seg| !seg.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    let lower = norm.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    let fname_lower = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if lower == "rebut.toml"
        || lower == "rebut.waivers.json"
        || fname_lower == "rebut.waivers.json"
        || fname_lower == "sitecustomize.py"
        || fname_lower == "usercustomize.py"
        || lower == ".cargo/config.toml"
        || lower == ".cargo/config"
        || lower.ends_with("/.cargo/config.toml")
        || lower.ends_with("/.cargo/config")
    {
        return true;
    }
    if (lower.starts_with(".claude/settings") && lower.ends_with(".json"))
        || lower == ".claude/settings.json"
        || lower == ".cursor/hooks.json"
        || lower == ".cursor/rules"
        || lower.starts_with(".cursor/rules/")
    {
        return true;
    }
    if lower == ".git/hooks"
        || lower.starts_with(".git/hooks/")
        || lower == ".git/config"
        || lower == ".github/workflows"
        || lower.starts_with(".github/workflows/")
    {
        return true;
    }
    if lower == ".rebut" || lower.starts_with(".rebut/") {
        return true;
    }
    lower == "docs/specs/test_graph.json"
        || lower == "docs/specs/.snapshots"
        || lower.starts_with("docs/specs/.snapshots/")
}

#[derive(Debug, Clone, Default)]
pub(super) struct HookInputFields {
    pub(super) tool_name: String,
    pub(super) raw_file: String,
    pub(super) extra_patch_paths: Vec<String>,
    pub(super) proposed: Option<String>,
    pub(super) shell_command: Option<String>,
    pub(super) agent_role: Option<String>,
}

fn extract_paths_from_patch_text(patch: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_path = |raw_p: &str| {
        let mut p = raw_p.split('\t').next().unwrap_or(raw_p).trim().to_string();
        if (p.starts_with('"') && p.ends_with('"') && p.len() >= 2)
            || (p.starts_with('\'') && p.ends_with('\'') && p.len() >= 2)
        {
            p = p[1..p.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\");
        }
        let cleaned = p
            .strip_prefix("a/")
            .or_else(|| p.strip_prefix("b/"))
            .unwrap_or(&p)
            .trim();
        if !cleaned.is_empty()
            && cleaned != "/dev/null"
            && !out.iter().any(|existing| existing == cleaned)
        {
            out.push(cleaned.to_string());
        }
    };
    for line in patch.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("diff --git ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            for p in parts.into_iter().take(2) {
                push_path(p);
            }
            continue;
        }
        let candidate = t
            .strip_prefix("*** Update File:")
            .or_else(|| t.strip_prefix("*** Add File:"))
            .or_else(|| t.strip_prefix("*** Delete File:"))
            .or_else(|| t.strip_prefix("*** Move to:"))
            .or_else(|| t.strip_prefix("rename from "))
            .or_else(|| t.strip_prefix("rename to "))
            .or_else(|| t.strip_prefix("+++ "))
            .or_else(|| t.strip_prefix("--- "));
        if let Some(p) = candidate {
            push_path(p);
        }
    }
    out
}

pub(super) fn extract_hook_fields(stdin_payload: &str) -> HookInputFields {
    let env_role = std::env::var("REBUT_AGENT_ROLE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !matches!(s.as_str(), "single" | "default" | "none"));

    let Ok(val) = serde_json::from_str::<Value>(stdin_payload) else {
        return HookInputFields {
            agent_role: env_role,
            ..HookInputFields::default()
        };
    };
    let tool_name = val["tool_name"]
        .as_str()
        .or_else(|| val["hook_event_name"].as_str())
        .or_else(|| val["event"].as_str())
        .unwrap_or("")
        .to_string();

    let mut raw_file = val["tool_input"]["file_path"]
        .as_str()
        .or_else(|| val["tool_input"]["notebook_path"].as_str())
        .or_else(|| val["tool_input"]["path"].as_str())
        .or_else(|| val["tool_input"]["target_file"].as_str())
        .or_else(|| val["tool_input"]["TargetFile"].as_str())
        .or_else(|| val["tool_input"]["edits"][0]["file_path"].as_str())
        .or_else(|| val["file_path"].as_str())
        .or_else(|| val["notebook_path"].as_str())
        .or_else(|| val["path"].as_str())
        .or_else(|| val["edits"][0]["file_path"].as_str())
        .unwrap_or("")
        .to_string();

    let mut extra_patch_paths = Vec::new();
    let mut push_extra_path = |p: &str| {
        let trimmed = p.trim();
        if !trimmed.is_empty()
            && trimmed != raw_file
            && !extra_patch_paths.iter().any(|x: &String| x == trimmed)
        {
            extra_patch_paths.push(trimmed.to_string());
        }
    };
    for key in [
        "notebook_path",
        "old_path",
        "new_path",
        "source",
        "src",
        "source_path",
        "destination",
        "dest",
        "destination_path",
        "from",
        "to",
        "target_path",
    ] {
        if let Some(p) = val["tool_input"][key].as_str() {
            push_extra_path(p);
        }
        if let Some(p) = val[key].as_str() {
            push_extra_path(p);
        }
    }
    for patch_text in [
        val["tool_input"]["patch"].as_str(),
        val["tool_input"]["input"].as_str(),
        val["tool_input"]["diff"].as_str(),
        val["patch"].as_str(),
    ]
    .into_iter()
    .flatten()
    {
        for p in extract_paths_from_patch_text(patch_text) {
            push_extra_path(&p);
        }
    }
    for edits_arr in [
        val["tool_input"]["edits"].as_array(),
        val["edits"].as_array(),
        val["tool_input"]["ReplacementChunks"].as_array(),
    ]
    .into_iter()
    .flatten()
    {
        for ed in edits_arr {
            if let Some(p) = ed["file_path"]
                .as_str()
                .or_else(|| ed["path"].as_str())
                .or_else(|| ed["target_file"].as_str())
                .or_else(|| ed["TargetFile"].as_str())
            {
                push_extra_path(p);
            }
        }
    }
    if let Some(arr) = val["tool_input"]["files"].as_array() {
        for item in arr {
            if let Some(p) = item
                .as_str()
                .or_else(|| item["path"].as_str())
                .or_else(|| item["file_path"].as_str())
                .or_else(|| item["TargetFile"].as_str())
            {
                push_extra_path(p);
            }
        }
    }
    if raw_file.is_empty() && !extra_patch_paths.is_empty() {
        raw_file = extra_patch_paths.remove(0);
    }

    let proposed = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["tool_input"]["CodeContent"].as_str())
        .or_else(|| val["content"].as_str())
        .or_else(|| val["tool_input"]["new_string"].as_str())
        .or_else(|| val["tool_input"]["new_text"].as_str())
        .or_else(|| val["tool_input"]["new_str"].as_str())
        .or_else(|| val["tool_input"]["ReplacementContent"].as_str())
        .or_else(|| val["new_string"].as_str())
        .map(ToString::to_string);

    let shell_command = val["tool_input"]["command"]
        .as_str()
        .or_else(|| val["tool_input"]["cmd"].as_str())
        .or_else(|| val["tool_input"]["CommandLine"].as_str())
        .or_else(|| val["command"].as_str())
        .or_else(|| val["cmd"].as_str())
        .map(ToString::to_string);

    let payload_role = val["agent_role"]
        .as_str()
        .or_else(|| val["tool_input"]["agent_role"].as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && !matches!(s.as_str(), "single" | "default" | "none"));

    HookInputFields {
        tool_name,
        raw_file,
        extra_patch_paths,
        proposed,
        shell_command,
        agent_role: env_role.or(payload_role),
    }
}

#[derive(Debug, Clone)]
pub(super) struct StatePathMatch {
    pub(super) display_path: String,
    pub(super) is_spec_doc: bool,
    pub(super) is_governed_state: bool,
    pub(super) is_protected_state: bool,
}

pub(super) fn classify_state_path(
    repo_path: &Path,
    cfg: &RebutConfig,
    raw_path: &str,
) -> Option<StatePathMatch> {
    let trimmed = raw_path
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return None;
    }
    let slash_norm = trimmed.replace('\\', "/");
    let candidate_raw = Path::new(&slash_norm);
    let abs_raw = if candidate_raw.is_absolute() {
        candidate_raw.to_path_buf()
    } else {
        repo_path.join(candidate_raw)
    };
    let canon_cand = canonicalize_with_tail(&abs_raw);

    let specs_root = canonicalize_with_tail(&rebut_specs_dir(repo_path, cfg));
    if let Ok(rel_in_specs) = canon_cand.strip_prefix(&specs_root) {
        let rel_norm = normalize_rel_path(&rel_in_specs.to_string_lossy());
        let rel_lower = rel_norm.to_ascii_lowercase();
        let is_snapshot = rel_lower == ".snapshots" || rel_lower.starts_with(".snapshots/");
        let is_test_graph = rel_lower == "test_graph.json";
        let is_spec_doc = !is_snapshot && !is_test_graph && rel_lower.ends_with(".spec.md");
        let display_path = resolve_hook_rel_path(repo_path, trimmed)
            .unwrap_or_else(|| canon_cand.to_string_lossy().replace('\\', "/"));
        return Some(StatePathMatch {
            display_path,
            is_spec_doc,
            is_governed_state: true,
            is_protected_state: is_snapshot || is_test_graph,
        });
    }

    let dot_root = canonicalize_with_tail(&rebut_dot_dir(repo_path));
    if canon_cand.starts_with(&dot_root) {
        let display_path = resolve_hook_rel_path(repo_path, trimmed)
            .unwrap_or_else(|| canon_cand.to_string_lossy().replace('\\', "/"));
        return Some(StatePathMatch {
            display_path,
            is_spec_doc: false,
            is_governed_state: true,
            is_protected_state: true,
        });
    }

    None
}

pub(super) fn is_architect_allowed_path(
    rel_file: &str,
    is_spec_doc: bool,
    is_protected_state: bool,
) -> bool {
    if is_protected_state || is_protected_governance_path(rel_file) {
        return false;
    }
    if is_spec_doc {
        return true;
    }
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    lower == "docs"
        || lower.starts_with("docs/")
        || lower == ".env.example"
        || lower.ends_with("/.env.example")
        || lower == ".agents/skills"
        || lower.starts_with(".agents/skills/")
        || lower == "factory.md"
        || lower == "readme.md"
        || lower.ends_with("/readme.md")
}

pub(super) fn is_skill_or_rule_file(rel_file: &str) -> bool {
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    lower.ends_with("/skill.md")
        || lower == "skill.md"
        || (lower.starts_with(".cursor/rules/")
            && (lower.ends_with(".mdc") || lower.ends_with(".md")))
        || lower == "claude.md"
        || lower == "agents.md"
}

#[allow(clippy::too_many_arguments)]
pub(super) fn enforce_agent_role_firewall(
    repo_path: &Path,
    role: &str,
    rel_file: &str,
    is_read: bool,
    is_write: bool,
    is_spec_doc: bool,
    is_governed_state: bool,
    is_protected_state: bool,
    is_test_doc: bool,
    is_skill_doc: bool,
    is_non_code_doc: bool,
) -> Option<HookOutcome> {
    let block = |rule_id: &str, reason: String, remediation: &str| -> HookOutcome {
        HookOutcome::block(
            repo_path,
            rule_id,
            "ROLE_FIREWALL_VIOLATION",
            "PreToolUse",
            Some(role),
            Some(rel_file),
            reason,
            remediation,
        )
    };

    match role {
        "architect" | "planner" => {
            if is_write && !is_architect_allowed_path(rel_file, is_spec_doc, is_protected_state) {
                return Some(block(
                    "ARCHITECT_WRITE_ALLOWLIST",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Architect/Planner may only write docs (`docs/**`), `.env.example`, `.agents/skills/**`, `FACTORY.md`, or `README.md` (`rebut.toml`, `rebut.waivers.json`, and governed ledgers are human-only); blocked write to `{}`.",
                        role, rel_file
                    ),
                    "Restrict architect writes to doc/skill files; ask a human to edit governance files or hand off code/tests to Coder/Verifier.",
                ));
            }
        }
        "coder" | "worker" => {
            if is_write && (is_spec_doc || is_test_doc || is_governed_state) {
                return Some(block(
                    "CODER_SPEC_TEST_LOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Coder/Worker may not tamper with specs, tests, or governed state (`{}`); hand off test changes to Verifier.",
                        role, rel_file
                    ),
                    "Edit production source files only; hand off test updates to Verifier.",
                ));
            }
        }
        "verifier_blind" => {
            if is_read
                && !is_spec_doc
                && !is_governed_state
                && !is_test_doc
                && !is_skill_doc
                && !is_non_code_doc
            {
                return Some(block(
                    "BLIND_VERIFIER_SOURCE_READ_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot read production source `{}` during Phase A. Read `docs/**` or use `rebut blind`.",
                        rel_file
                    ),
                    "Use `rebut blind` or read `docs/**` during Phase A.",
                ));
            }
            if is_write && !is_test_doc {
                return Some(block(
                    "VERIFIER_WRITE_TEST_ONLY",
                    format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): Verifier may only write test files; blocked write to `{}`.",
                        rel_file
                    ),
                    "Limit verifier writes strictly to test files.",
                ));
            }
        }
        "verifier" => {
            if is_write && !is_test_doc {
                return Some(block(
                    "VERIFIER_WRITE_TEST_ONLY",
                    format!(
                        "REBUT ROLE FIREWALL (`verifier`): Verifier may only write test files; blocked write to `{}`.",
                        rel_file
                    ),
                    "Limit verifier writes strictly to test files.",
                ));
            }
        }
        _ => {
            return Some(block(
                "UNKNOWN_AGENT_ROLE_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Unrecognized `REBUT_AGENT_ROLE` blocked fail-closed on `{}`.",
                    role, rel_file
                ),
                "Set `REBUT_AGENT_ROLE` to a valid role (`architect`, `coder`, `verifier`, `verifier_blind`) or unset it.",
            ));
        }
    }

    None
}

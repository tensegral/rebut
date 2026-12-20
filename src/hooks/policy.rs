use super::HookOutcome;
use crate::config::{RebutConfig, glob_matches, normalize_rel_path, rebut_dot_dir, rebut_specs_dir};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ResolvedRepoPath {
    Inside(String),
    Outside(PathBuf),
    Unresolvable(String),
}

pub(super) fn canonicalize_with_tail(raw_path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in raw_path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }

    let mut probe = normalized.as_path();
    let mut tail_rev: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            break;
        };
        let Some(parent) = probe.parent() else {
            break;
        };
        tail_rev.push(name.to_os_string());
        if parent == probe {
            break;
        }
        probe = parent;
    }

    let mut base = if probe.exists() {
        probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf())
    } else {
        probe.to_path_buf()
    };
    for part in tail_rev.into_iter().rev() {
        base.push(part);
    }
    base
}

/// Resolves a raw path canonically (`canonicalize_with_tail` BEFORE `strip_prefix`) so
/// traversal vectors such as `src/../rebut.toml` normalize to `Inside("rebut.toml")` and
/// escapes such as `../../etc/passwd` resolve to `Outside(...)` rather than failing open.
pub(super) fn resolve_canonical_repo_path(repo_path: &Path, raw_path: &str) -> ResolvedRepoPath {
    let trimmed = raw_path
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if trimmed.is_empty() || trimmed.contains('\0') {
        return ResolvedRepoPath::Unresolvable(trimmed.to_string());
    }
    let slash_norm = trimmed.replace('\\', "/");
    let candidate = Path::new(&slash_norm);
    let abs_raw = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        repo_path.join(candidate)
    };
    let canon_repo = canonicalize_with_tail(repo_path);
    let canon_cand = canonicalize_with_tail(&abs_raw);

    if let Ok(rel) = canon_cand.strip_prefix(&canon_repo) {
        let rel_str = normalize_rel_path(&rel.to_string_lossy());
        if rel_str.is_empty() {
            return ResolvedRepoPath::Inside(".".to_string());
        }
        return ResolvedRepoPath::Inside(rel_str);
    }
    ResolvedRepoPath::Outside(canon_cand)
}

pub(super) fn resolve_hook_rel_path(repo_path: &Path, raw_path: &str) -> Option<String> {
    match resolve_canonical_repo_path(repo_path, raw_path) {
        ResolvedRepoPath::Inside(rel) if rel != "." => Some(rel),
        _ => None,
    }
}

/// Always-on protected governance paths that agents (even single-agent mode with `agent_role == None`)
/// must NEVER overwrite directly via file or shell tools.
pub(super) fn is_protected_governance_path(cfg: &RebutConfig, rel_file: &str) -> bool {
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    // 1. Human-only root config
    if lower == "rebut.toml" {
        return true;
    }
    // 2. Claude Code / Cursor hook & rule configurations
    if (lower.starts_with(".claude/settings") && lower.ends_with(".json"))
        || lower == ".claude/settings.json"
        || lower == ".cursor/hooks.json"
        || lower == ".cursor/rules"
        || lower.starts_with(".cursor/rules/")
    {
        return true;
    }
    // 3. Git hooks and CI gate workflow
    if lower == ".git/hooks"
        || lower.starts_with(".git/hooks/")
        || lower == ".github/workflows/rebut-gate.yml"
        || lower == ".github/workflows/rebut-gate.yaml"
    {
        return true;
    }
    // 4. Internal `.rebut/**` ledger/lock/session state
    if lower == ".rebut" || lower.starts_with(".rebut/") {
        return true;
    }
    // 5. Verified test graph and immutable spec snapshots
    let specs_dir = normalize_rel_path(&cfg.project.specs_dir)
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let specs_tg = format!("{}/test_graph.json", specs_dir);
    let specs_snaps = format!("{}/.snapshots", specs_dir);
    let specs_snaps_prefix = format!("{}/", specs_snaps);

    lower == "docs/specs/test_graph.json"
        || lower == "docs/specs/.snapshots"
        || lower.starts_with("docs/specs/.snapshots/")
        || lower == specs_tg
        || lower == specs_snaps
        || lower.starts_with(&specs_snaps_prefix)
}

#[derive(Debug, Clone, Default)]
pub(super) struct HookInputFields {
    pub(super) tool_name: String,
    pub(super) raw_file: String,
    pub(super) extra_patch_paths: Vec<String>,
    pub(super) proposed: Option<String>,
    pub(super) is_full_file: bool,
    pub(super) read_range: Option<(usize, usize)>,
    pub(super) shell_command: Option<String>,
    pub(super) agent_role: Option<String>,
}

fn parse_usize_json(v: &Value) -> Option<usize> {
    v.as_u64()
        .map(|n| n as usize)
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<usize>().ok()))
}

fn extract_paths_from_patch_text(patch: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in patch.lines() {
        let t = line.trim();
        let candidate = t
            .strip_prefix("*** Update File:")
            .or_else(|| t.strip_prefix("*** Add File:"))
            .or_else(|| t.strip_prefix("*** Delete File:"))
            .or_else(|| t.strip_prefix("*** Move to:"))
            .or_else(|| t.strip_prefix("+++ b/"))
            .or_else(|| t.strip_prefix("--- a/"))
            .map(str::trim);
        if let Some(p) = candidate
            && !p.is_empty()
            && p != "/dev/null"
            && !out.iter().any(|existing| existing == p)
        {
            out.push(p.to_string());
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
        .or_else(|| val["tool_input"]["path"].as_str())
        .or_else(|| val["tool_input"]["target_file"].as_str())
        .or_else(|| val["tool_input"]["TargetFile"].as_str())
        .or_else(|| val["file_path"].as_str())
        .or_else(|| val["path"].as_str())
        .or_else(|| val["edits"][0]["file_path"].as_str())
        .unwrap_or("")
        .to_string();

    let mut extra_patch_paths = Vec::new();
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
            if !extra_patch_paths.contains(&p) {
                extra_patch_paths.push(p);
            }
        }
    }
    if let Some(arr) = val["tool_input"]["files"].as_array() {
        for item in arr {
            if let Some(p) = item
                .as_str()
                .or_else(|| item["path"].as_str())
                .or_else(|| item["file_path"].as_str())
                && !p.trim().is_empty()
                && !extra_patch_paths.iter().any(|x| x == p)
            {
                extra_patch_paths.push(p.to_string());
            }
        }
    }
    if raw_file.is_empty() && !extra_patch_paths.is_empty() {
        raw_file = extra_patch_paths.remove(0);
    }

    let (proposed, is_full_file) = if let Some(c) = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["tool_input"]["CodeContent"].as_str())
        .or_else(|| val["content"].as_str())
    {
        (Some(c.to_string()), true)
    } else if let Some(ns) = val["tool_input"]["new_string"]
        .as_str()
        .or_else(|| val["tool_input"]["new_text"].as_str())
        .or_else(|| val["new_string"].as_str())
    {
        (Some(ns.to_string()), false)
    } else {
        (None, false)
    };

    let offset_opt = parse_usize_json(&val["tool_input"]["offset"])
        .or_else(|| parse_usize_json(&val["offset"]));
    let limit_opt =
        parse_usize_json(&val["tool_input"]["limit"]).or_else(|| parse_usize_json(&val["limit"]));
    let start_opt = parse_usize_json(&val["tool_input"]["start_line"])
        .or_else(|| parse_usize_json(&val["tool_input"]["StartLine"]))
        .or_else(|| parse_usize_json(&val["start_line"]))
        .or_else(|| parse_usize_json(&val["StartLine"]));
    let end_opt = parse_usize_json(&val["tool_input"]["end_line"])
        .or_else(|| parse_usize_json(&val["tool_input"]["EndLine"]))
        .or_else(|| parse_usize_json(&val["end_line"]))
        .or_else(|| parse_usize_json(&val["EndLine"]));

    let read_range = match (offset_opt, limit_opt) {
        (Some(off), Some(lim)) if lim > 0 => {
            let s = off.max(1);
            let e = s.saturating_add(lim.saturating_sub(1));
            Some((s, e))
        }
        (Some(off), None) => Some((off.max(1), usize::MAX)),
        (None, Some(lim)) if lim > 0 => Some((1, lim)),
        _ => match (start_opt, end_opt) {
            (Some(s), Some(e)) => Some((s.max(1), e.max(s.max(1)))),
            (Some(s), None) => Some((s.max(1), usize::MAX)),
            (None, Some(e)) => Some((1, e.max(1))),
            (None, None) => None,
        },
    };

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
        is_full_file,
        read_range,
        shell_command,
        agent_role: env_role.or(payload_role),
    }
}

#[derive(Debug, Clone)]
pub(super) struct StatePathMatch {
    pub(super) abs_path: PathBuf,
    pub(super) display_path: String,
    pub(super) is_spec_doc: bool,
    pub(super) source_rel_for_spec: Option<String>,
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
        let source_rel_for_spec = if is_spec_doc {
            rel_norm
                .strip_suffix(".spec.md")
                .map(normalize_rel_path)
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let display_path = if let Some(rel) = resolve_hook_rel_path(repo_path, trimmed) {
            rel
        } else {
            canon_cand.to_string_lossy().replace('\\', "/")
        };
        return Some(StatePathMatch {
            abs_path: canon_cand,
            display_path,
            is_spec_doc,
            source_rel_for_spec,
            is_governed_state: true,
            is_protected_state: is_snapshot || is_test_graph,
        });
    }

    let dot_root = canonicalize_with_tail(&rebut_dot_dir(repo_path));
    if canon_cand.starts_with(&dot_root) {
        let display_path = if let Some(rel) = resolve_hook_rel_path(repo_path, trimmed) {
            rel
        } else {
            canon_cand.to_string_lossy().replace('\\', "/")
        };
        return Some(StatePathMatch {
            abs_path: canon_cand,
            display_path,
            is_spec_doc: false,
            source_rel_for_spec: None,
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
    if is_protected_state {
        return false;
    }
    if is_spec_doc {
        return true;
    }
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    if lower == "rebut.toml"
        || lower == "docs/specs/test_graph.json"
        || lower == "docs/specs/.snapshots"
        || lower.starts_with("docs/specs/.snapshots/")
        || lower == ".rebut"
        || lower.starts_with(".rebut/")
    {
        return false;
    }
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
                        "REBUT ROLE FIREWALL (`{}`): Architect/Planner may only write specs (`docs/specs/**`), `docs/**`, `.env.example`, `.agents/skills/**`, `FACTORY.md`, or `README.md` (`rebut.toml` and governed ledgers are human-only); blocked write to `{}`.",
                        role, rel_file
                    ),
                    "Restrict architect writes to spec/doc/skill files; ask a human to edit `rebut.toml` or hand off code/tests to Coder/Verifier.",
                ));
            }
        }
        "coder" | "worker" => {
            if is_write && (is_spec_doc || is_test_doc || is_governed_state) {
                return Some(block(
                    "CODER_SPEC_TEST_LOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Coder/Worker may not tamper with specs, tests, or governed state (`{}`); hand off spec/test changes to Architect or Verifier.",
                        role, rel_file
                    ),
                    "Edit production source files only; hand off spec or test updates to Architect/Verifier.",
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
                        "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot read production source `{}` during Spec-First Phase A. Read `docs/specs/**` or use `rebut context --blind`.",
                        rel_file
                    ),
                    "Use `rebut context --blind` or read `docs/specs/**` during Phase A.",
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
        "verifier" if is_write && !is_test_doc => {
            return Some(block(
                "VERIFIER_WRITE_TEST_ONLY",
                format!(
                    "REBUT ROLE FIREWALL (`verifier`): Verifier may only write test files; blocked write to `{}`.",
                    rel_file
                ),
                "Limit verifier writes strictly to test files.",
            ));
        }
        _ => {}
    }

    None
}

pub(super) fn is_high_risk_configured_path(cfg: &RebutConfig, rel_file: &str) -> bool {
    cfg.gate
        .high_risk_paths
        .iter()
        .any(|pat| glob_matches(pat, rel_file))
}

pub(super) fn is_skill_or_rule_file(rel_file: &str) -> Option<String> {
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with("/skill.md") || lower == "skill.md" {
        let skill_dir = Path::new(&norm)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("skill")
            .to_lowercase();
        if skill_dir != "rebut" {
            return Some(skill_dir);
        }
    } else if lower.starts_with(".cursor/rules/")
        && (lower.ends_with(".mdc") || lower.ends_with(".md"))
    {
        let stem = Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_lowercase();
        return Some(stem);
    } else if lower == "claude.md" || lower == "agents.md" {
        return Some(lower.trim_end_matches(".md").to_string());
    }
    None
}

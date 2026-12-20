use super::HookOutcome;
use crate::ast_graph::sanitize_repo_relative_path;
use crate::config::{RebutConfig, glob_matches, normalize_rel_path, rebut_dot_dir, rebut_specs_dir};
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};

pub(super) fn resolve_hook_rel_path(repo_path: &Path, raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate_path = Path::new(trimmed);
    let rel_candidate = if candidate_path.is_absolute() {
        if let Ok(stripped) = candidate_path.strip_prefix(repo_path) {
            stripped.to_string_lossy().replace('\\', "/")
        } else if let (Ok(canon_repo), Ok(canon_cand)) =
            (repo_path.canonicalize(), candidate_path.canonicalize())
        {
            canon_cand
                .strip_prefix(&canon_repo)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/")
        } else {
            return None;
        }
    } else {
        trimmed.replace('\\', "/")
    };

    sanitize_repo_relative_path(repo_path, &rel_candidate)
}

#[derive(Debug, Clone, Default)]
pub(super) struct HookInputFields {
    pub(super) tool_name: String,
    pub(super) raw_file: String,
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

    let raw_file = val["tool_input"]["file_path"]
        .as_str()
        .or_else(|| val["tool_input"]["path"].as_str())
        .or_else(|| val["tool_input"]["target_file"].as_str())
        .or_else(|| val["file_path"].as_str())
        .or_else(|| val["path"].as_str())
        .or_else(|| val["edits"][0]["file_path"].as_str())
        .unwrap_or("")
        .to_string();

    let (proposed, is_full_file) = if let Some(c) = val["tool_input"]["content"]
        .as_str()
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
    let limit_opt = parse_usize_json(&val["tool_input"]["limit"])
        .or_else(|| parse_usize_json(&val["limit"]));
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

pub(super) fn classify_state_path(
    repo_path: &Path,
    cfg: &RebutConfig,
    raw_path: &str,
) -> Option<StatePathMatch> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate_raw = Path::new(trimmed);
    let abs_raw = if candidate_raw.is_absolute() {
        candidate_raw.to_path_buf()
    } else {
        repo_path.join(candidate_raw)
    };
    let canon_cand = canonicalize_with_tail(&abs_raw);

    let specs_root = canonicalize_with_tail(&rebut_specs_dir(repo_path, cfg));
    if let Ok(rel_in_specs) = canon_cand.strip_prefix(&specs_root) {
        let rel_norm = normalize_rel_path(&rel_in_specs.to_string_lossy());
        let is_snapshot = rel_norm == ".snapshots" || rel_norm.starts_with(".snapshots/");
        let is_spec_doc = !is_snapshot && rel_norm.ends_with(".spec.md");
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
        });
    }

    None
}

pub(super) fn is_architect_allowed_path(
    rel_file: &str,
    is_spec_doc: bool,
    is_governed_state: bool,
) -> bool {
    if is_spec_doc || is_governed_state {
        return true;
    }
    let norm = normalize_rel_path(rel_file);
    let lower = norm.to_ascii_lowercase();
    lower == "docs"
        || lower.starts_with("docs/")
        || lower == "rebut.toml"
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
    is_test_doc: bool,
    is_skill_doc: bool,
    is_non_code_doc: bool,
) -> Option<HookOutcome> {
    let block = |reason: String| -> HookOutcome {
        crate::audit::record_audit_event_with_role(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            Some(role),
            Some(rel_file),
            None,
            &reason,
            Some(json!({
                "tool_action": if is_write { "write" } else if is_read { "read" } else { "access" },
                "is_spec_doc": is_spec_doc,
                "is_test_doc": is_test_doc,
            })),
        );
        HookOutcome {
            exit_code: 2,
            stdout_json: Some(json!({
                "decision": "block",
                "code": "ROLE_FIREWALL_VIOLATION",
                "role": role,
                "reason": reason,
            })),
            stderr_msg: Some(reason),
        }
    };

    match role {
        "architect" | "planner" => {
            if is_write && !is_architect_allowed_path(rel_file, is_spec_doc, is_governed_state) {
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`{}`): Architect/Planner may only write specs (`docs/specs/**`), `docs/**`, `rebut.toml`, `.env.example`, `.agents/skills/**`, `FACTORY.md`, `README.md`, or `REBUT_STATE_DIR`; blocked write to `{}`.",
                    role, rel_file
                )));
            }
        }
        "coder" | "worker" => {
            if is_write && (is_spec_doc || is_test_doc || is_governed_state) {
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`{}`): Coder/Worker may not tamper with specs, tests, or governed state (`{}`); hand off spec/test changes to Architect or Verifier.",
                    role, rel_file
                )));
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
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot read production source `{}` during Spec-First Phase A. Read `docs/specs/**` or use `rebut context --blind`.",
                    rel_file
                )));
            }
            if is_write && !is_test_doc {
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`verifier_blind`): Verifier may only write test files; blocked write to `{}`.",
                    rel_file
                )));
            }
        }
        "verifier" if is_write && !is_test_doc => {
            return Some(block(format!(
                "REBUT ROLE FIREWALL (`verifier`): Verifier may only write test files; blocked write to `{}`.",
                rel_file
            )));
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
    } else if lower.starts_with(".cursor/rules/") && (lower.ends_with(".mdc") || lower.ends_with(".md"))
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

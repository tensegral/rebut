use crate::foundation::audit::record_audit_event_with_role;
use crate::foundation::config::{current_agent_role, env_trusts_repo_config};
use crate::foundation::fs_util::canon_starts_with_os;
use crate::foundation::git_exec::is_safe_git_ref;
use serde_json::{Value, json};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub full: bool,
    pub trust_repo_config: bool,
    pub locked_role: Option<String>,
}

impl McpServerConfig {
    pub fn from_env(full: bool) -> Self {
        Self {
            full,
            trust_repo_config: env_trusts_repo_config(),
            locked_role: current_agent_role(),
        }
    }
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self::from_env(false)
    }
}

pub fn parse_strict_mcp_role(raw_str: &str) -> Result<Option<String>, String> {
    let trimmed = raw_str.trim().to_ascii_lowercase();
    if trimmed.is_empty() || matches!(trimmed.as_str(), "single" | "default" | "none") {
        return Ok(None);
    }
    match trimmed.as_str() {
        "architect" | "planner" | "coder" | "worker" | "verifier" | "verifier_blind" => {
            Ok(Some(trimmed))
        }
        _ => Err(format!(
            "Unrecognized `agent_role` {:?}: expected one of architect, planner, coder, worker, verifier, verifier_blind, single, default, none.",
            raw_str
        )),
    }
}

pub(super) fn mcp_role_block(
    repo_path: &Path,
    role: &str,
    action: &str,
    file: Option<&str>,
    symbol: Option<&str>,
    reason: String,
) -> (Value, bool) {
    record_audit_event_with_role(
        repo_path,
        "ROLE_FIREWALL_VIOLATION",
        Some(role),
        file,
        symbol,
        &reason,
        Some(json!({ "source": "mcp", "action": action, "role": role })),
    );
    (
        json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": reason,
        }),
        true,
    )
}

pub(super) fn resolve_mcp_role_with_config(
    repo_path: &Path,
    config: &McpServerConfig,
    tool_name: &str,
    args: &Value,
) -> Result<Option<String>, (Value, bool)> {
    let locked = match config.locked_role.as_deref() {
        Some(raw_role) => match parse_strict_mcp_role(raw_role) {
            Ok(r) => r,
            Err(msg) => {
                return Err((
                    json!({
                        "status": "error",
                        "code": "INVALID_AGENT_ROLE",
                        "message": msg,
                    }),
                    true,
                ));
            }
        },
        None => None,
    };

    if let Some(client_raw) = args["agent_role"].as_str() {
        let client_role = match parse_strict_mcp_role(client_raw) {
            Ok(r) => r,
            Err(msg) => {
                return Err((
                    json!({
                        "status": "error",
                        "code": "INVALID_AGENT_ROLE",
                        "message": msg,
                    }),
                    true,
                ));
            }
        };
        if let Some(ref lock_r) = locked {
            if client_role.as_deref() != Some(lock_r.as_str()) {
                return Err(mcp_role_block(
                    repo_path,
                    lock_r,
                    tool_name,
                    None,
                    None,
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Locked MCP session role cannot be overridden by client `agent_role` ({:?}).",
                        lock_r, client_raw
                    ),
                ));
            }
            return Ok(locked);
        }
        return Ok(client_role);
    }

    Ok(locked)
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let base = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim()
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6"
            | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6"
            | "LPT7" | "LPT8" | "LPT9"
    )
}

fn mcp_path_err(code: &str, msg: String) -> (Value, bool) {
    (
        json!({
            "status": "error",
            "code": code,
            "message": msg,
        }),
        true,
    )
}

/// Strictly validates a pure repository-relative file path for MCP tools (fail-closed on NUL,
/// `:`, `..`, absolute/UNC/drive-relative paths, trailing dots/spaces, Windows reserved device
/// names, unreadable `repo_path`, and symlink/NTFS-junction escapes or dangling links).
fn validate_mcp_rel_path(repo_path: &Path, raw_path: &str) -> Result<(), (Value, bool)> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || Path::new(trimmed).is_absolute()
    {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!("Rejected unsafe MCP path {:?} (absolute/control/colon).", raw_path),
        ));
    }
    let norm = trimmed.replace('\\', "/");
    let mut rel = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_device_name(seg)
        {
            return Err(mcp_path_err(
                "PATH_TRAVERSAL_BLOCKED",
                format!("Rejected unsafe MCP path segment {:?} in {:?}.", seg, raw_path),
            ));
        }
        rel.push(seg);
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(mcp_path_err(
                "PATH_TRAVERSAL_BLOCKED",
                format!("Rejected non-relative MCP path {:?}.", raw_path),
            ));
        }
    }
    let Ok(canon_repo) = std::fs::canonicalize(repo_path) else {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!(
                "Cannot canonicalize repository root {:?} for MCP path jail (fail-closed).",
                repo_path
            ),
        ));
    };
    let mut cursor = repo_path.to_path_buf();
    for comp in rel.components() {
        cursor.push(comp);
        if std::fs::read_link(&cursor).is_ok() {
            match std::fs::canonicalize(&cursor) {
                Ok(canon_cur) if canon_starts_with_os(&canon_cur, &canon_repo) => {}
                _ => {
                    return Err(mcp_path_err(
                        "PATH_TRAVERSAL_BLOCKED",
                        format!(
                            "Rejected MCP path {:?} escaping repo via symlink/junction or dangling link.",
                            raw_path
                        ),
                    ));
                }
            }
        }
    }
    if cursor.exists() {
        match std::fs::canonicalize(&cursor) {
            Ok(canon_full) if canon_starts_with_os(&canon_full, &canon_repo) => {}
            _ => {
                return Err(mcp_path_err(
                    "PATH_TRAVERSAL_BLOCKED",
                    format!("Rejected MCP path {:?} resolving outside repository root.", raw_path),
                ));
            }
        }
    }
    Ok(())
}

fn validate_mcp_test_selector(repo_path: &Path, raw_sel: &str) -> Result<(), (Value, bool)> {
    let trimmed = raw_sel.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!("Rejected unsafe MCP test selector {:?}.", raw_sel),
        ));
    }
    let (file_part, sel_opt) = match trimmed.split_once("::") {
        Some((f, s)) => (f, Some(s)),
        None => (trimmed, None),
    };
    validate_mcp_rel_path(repo_path, file_part)?;
    if let Some(sel) = sel_opt
        && sel.contains("..")
    {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!("Rejected unsafe MCP test selector suffix {:?}.", sel),
        ));
    }
    Ok(())
}

fn validate_mcp_target_id(repo_path: &Path, raw_tgt: &str) -> Result<(), (Value, bool)> {
    let trimmed = raw_tgt.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!("Rejected unsafe MCP target {:?}.", raw_tgt),
        ));
    }
    let is_file_prefix = trimmed.starts_with("FILE:");
    let stripped = trimmed
        .strip_prefix("FUNC:")
        .or_else(|| trimmed.strip_prefix("FILE:"))
        .or_else(|| trimmed.strip_prefix("CLASS:"))
        .or_else(|| trimmed.strip_prefix("STRUCT:"))
        .unwrap_or(trimmed);
    let file_part = stripped.split("::").next().unwrap_or(stripped).trim();
    if is_file_prefix
        || stripped.contains("::")
        || file_part.contains('.')
        || is_windows_reserved_device_name(file_part)
        || file_part.contains('/')
        || file_part.contains('\\')
        || file_part.contains("..")
        || file_part.contains(':')
    {
        validate_mcp_rel_path(repo_path, file_part)?;
    }
    Ok(())
}

fn validate_mcp_spec_arg(repo_path: &Path, raw_spec: Option<&str>) -> Result<(), (Value, bool)> {
    let Some(s) = raw_spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if s.contains('\0') {
        return Err(mcp_path_err(
            "PATH_TRAVERSAL_BLOCKED",
            format!("Rejected unsafe MCP spec path {:?}.", s),
        ));
    }
    if s.contains('\n') || s.contains('\r') {
        return Ok(());
    }
    let has_whitespace = s.chars().any(char::is_whitespace);
    let bytes = s.as_bytes();
    let starts_like_drive =
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let starts_like_path = s.starts_with('/')
        || s.starts_with('\\')
        || s.starts_with("../")
        || s.starts_with("..\\")
        || s.starts_with("./")
        || s.starts_with(".\\")
        || s == ".."
        || starts_like_drive;
    let lower = s.to_ascii_lowercase();
    let ends_like_doc = [
        ".md", ".txt", ".rst", ".yaml", ".yml", ".json", ".toml", ".env",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    let looks_like_path = starts_like_path
        || ends_like_doc
        || (!has_whitespace && (s.contains('/') || s.contains('\\') || s.contains("..")))
        || repo_path.join(s).exists();
    if looks_like_path {
        validate_mcp_rel_path(repo_path, s)?;
    }
    Ok(())
}

pub(super) fn validate_mcp_tool_args(
    repo_path: &Path,
    name: &str,
    args: &Value,
    resolved_role: Option<&str>,
) -> Result<(), (Value, bool)> {
    if name == "rebut_verify"
        && args.as_object().is_some_and(|m| {
            m.contains_key("waiver_file")
                || m.contains_key("pr_author")
                || m.contains_key("trust_repo_config")
                || m.contains_key("waiver-file")
                || m.contains_key("pr-author")
                || m.contains_key("trust-repo-config")
        })
    {
        return Err(mcp_role_block(
            repo_path,
            resolved_role.unwrap_or("agent"),
            "rebut_verify",
            None,
            None,
            "REBUT ROLE FIREWALL: MCP tool `rebut_verify` rejects `waiver_file`, `pr_author`, and `trust_repo_config` arguments (human/CI-only controls).".to_string(),
        ));
    }
    if let Some(f) = args["file"].as_str() {
        validate_mcp_rel_path(repo_path, f)?;
    }
    if let Some(t) = args["test"].as_str() {
        validate_mcp_test_selector(repo_path, t)?;
    }
    if let Some(tgt) = args["target"].as_str() {
        validate_mcp_target_id(repo_path, tgt)?;
    }
    validate_mcp_spec_arg(repo_path, args["spec"].as_str())?;
    if name == "rebut_verify"
        && let Some(base) = args["base"].as_str()
        && !base.trim().is_empty()
        && !is_safe_git_ref(base)
    {
        return Err(mcp_path_err(
            "INVALID_GIT_REF",
            format!("Rejected unsafe git ref {:?} for `rebut_verify.base`.", base),
        ));
    }
    Ok(())
}

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

static NEVER_FORWARD_ENV_VARS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

/// Registers a sensitive environment variable name (e.g., active `--signing-key-env`) that must
/// NEVER be forwarded into child test/witness/git subprocesses even when `trust_repo_config == true`.
pub fn register_never_forward_env_var(name: &str) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return;
    }
    let set = NEVER_FORWARD_ENV_VARS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().unwrap_or_else(|p| p.into_inner());
    guard.insert(trimmed.to_ascii_uppercase());
}

pub(crate) fn is_never_forward_rebut_secret(upper_key: &str) -> bool {
    if matches!(
        upper_key,
        "REBUT_SIGNING_KEY" | "REBUT_TRUST_REPO_CONFIG" | "REBUT_AGENT_ROLE"
    ) {
        return true;
    }
    if let Some(set) = NEVER_FORWARD_ENV_VARS.get() {
        let guard = set.lock().unwrap_or_else(|p| p.into_inner());
        if guard.contains(upper_key) {
            return true;
        }
    }
    false
}

/// Unconditionally removes Rebut's never-forward secrets (`REBUT_SIGNING_KEY`,
/// `REBUT_TRUST_REPO_CONFIG`, `REBUT_AGENT_ROLE`, and any registered `--signing-key-env`)
/// even when a trusted repository sets `[runners].sandbox = false`.
pub(crate) fn strip_never_forward_env_vars(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        let upper = k.to_string_lossy().to_ascii_uppercase();
        if is_never_forward_rebut_secret(&upper) {
            cmd.env_remove(&k);
        }
    }
}

/// Validates a single git ref (`main`, `origin/main`, `HEAD~1`, 40-hex SHA, `v1.0.0-rc.1`)
/// against flag injection (`-`), range syntax (`..`), reflog syntax (`@{`), whitespace/newline
/// protocol injection (e.g. `git cat-file --batch`), and shell metachars.
pub fn is_safe_git_ref(git_ref: &str) -> bool {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || git_ref.starts_with('-')
        || git_ref.contains("..")
        || git_ref.contains("@{")
        || git_ref.contains('\\')
        || git_ref.contains(':')
        || git_ref.contains('?')
        || git_ref.contains('*')
        || git_ref.contains('[')
        || git_ref.ends_with('/')
        || git_ref.ends_with('.')
        || git_ref.starts_with('/')
    {
        return false;
    }
    git_ref.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '-' | '/' | '~' | '^' | '+' | '@')
    })
}

/// Resolves the repository's `.git/config` path (and optional linked-worktree `config.worktree`),
/// supporting standard `.git/` directories AND worktree/submodule `.git` files (`gitdir: <path>`).
fn resolve_git_config_paths(repo_path: &Path) -> Vec<PathBuf> {
    let dot_git = repo_path.join(".git");
    let Ok(meta) = std::fs::metadata(&dot_git) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if meta.is_dir() {
        out.push(dot_git.join("config"));
        let wt = dot_git.join("config.worktree");
        if wt.is_file() {
            out.push(wt);
        }
        return out;
    }
    if meta.is_file() && meta.len() <= 16 * 1024 {
        let Ok(raw) = std::fs::read_to_string(&dot_git) else {
            return Vec::new();
        };
        let Some(line) = raw.lines().next().map(str::trim) else {
            return Vec::new();
        };
        let Some(target) = line.strip_prefix("gitdir:").map(str::trim) else {
            return Vec::new();
        };
        if target.is_empty() || target.contains('\0') {
            return Vec::new();
        }
        let git_dir = if Path::new(target).is_absolute() {
            PathBuf::from(target)
        } else {
            repo_path.join(target)
        };
        let direct = git_dir.join("config");
        if direct.is_file() {
            out.push(direct);
        }
        let wt_cfg = git_dir.join("config.worktree");
        if wt_cfg.is_file() {
            out.push(wt_cfg);
        }
        if let Ok(common_raw) = std::fs::read_to_string(git_dir.join("commondir")) {
            let common_rel = common_raw.trim();
            if !common_rel.is_empty() && !common_rel.contains('\0') {
                let common_dir = if Path::new(common_rel).is_absolute() {
                    PathBuf::from(common_rel)
                } else {
                    git_dir.join(common_rel)
                };
                let common_cfg = common_dir.join("config");
                if common_cfg.is_file() && !out.contains(&common_cfg) {
                    out.push(common_cfg);
                }
            }
        }
    }
    out
}

/// A single parsed section header or key assignment from a Git config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitConfigEntry {
    pub section: String,
    pub subsection: Option<String>,
    pub key: Option<String>,
    pub value: Option<String>,
    pub raw_snippet: String,
}

fn find_closing_bracket_quote_aware(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == b']' {
            return Some(idx);
        }
    }
    None
}

fn strip_unquoted_git_comment(s: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch == '#' || ch == ';' {
            return &s[..idx];
        }
    }
    s
}

fn parse_git_section_header(inner: &str) -> (String, Option<String>) {
    let t = inner.trim();
    // Quoted subsection syntax: `[section "sub\"sect]ion"]`
    if let Some(ws_idx) = t.find(char::is_whitespace) {
        let sect = t[..ws_idx].trim().to_ascii_lowercase();
        let rest = t[ws_idx..].trim();
        let sub = if rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2 {
            let inner_sub = &rest[1..rest.len() - 1];
            let mut unesc = String::with_capacity(inner_sub.len());
            let mut esc = false;
            for ch in inner_sub.chars() {
                if esc {
                    unesc.push(ch);
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else {
                    unesc.push(ch);
                }
            }
            unesc
        } else {
            rest.trim_matches('"').to_string()
        };
        return (sect, (!sub.is_empty()).then_some(sub));
    }
    // Legacy dot-subsection syntax: `[filter.LFS]`, `[includeIf.gitdir:/]`, `[gpg.ssh]`
    // Real Git lowercases legacy dot subsections!
    if let Some((sect_raw, sub_raw)) = t.split_once('.') {
        let sect = sect_raw.trim().to_ascii_lowercase();
        let sub = sub_raw.trim().to_ascii_lowercase();
        return (sect, (!sub.is_empty()).then_some(sub));
    }
    (t.to_ascii_lowercase(), None)
}

fn extract_git_config_key_and_val(entry_text: &str) -> Option<(String, Option<String>)> {
    let no_comment = strip_unquoted_git_comment(entry_text).trim();
    if no_comment.is_empty() {
        return None;
    }
    let (key_raw, val_opt) = match no_comment.split_once('=') {
        Some((k, v)) => {
            let trimmed_v = v.trim();
            let unquoted = if trimmed_v.starts_with('"')
                && trimmed_v.ends_with('"')
                && trimmed_v.len() >= 2
            {
                &trimmed_v[1..trimmed_v.len() - 1]
            } else {
                trimmed_v
            };
            (k.trim(), Some(unquoted.trim().to_string()))
        }
        // Valueless boolean key (e.g. `[core]\n  fsmonitor`)
        None => (
            no_comment.split_whitespace().next().unwrap_or("").trim(),
            None,
        ),
    };
    if key_raw.is_empty() {
        None
    } else {
        Some((key_raw.to_ascii_lowercase(), val_opt))
    }
}

/// Strips comments per physical line BEFORE `\` continuation (matching Git `config.c` where
/// `#`/`;` comments always end at `\n` and `\` escapes quotes outside `""` too), strips leading
/// UTF-8 BOM, and parses consecutive `[section]` headers on a single line, inline `[sec] key = val`,
/// legacy `[sec.sub]`, and valueless boolean keys.
pub(crate) fn parse_git_config_entries(text: &str) -> Vec<GitConfigEntry> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut continuing = false;
    let mut in_quotes = false;
    let mut escaped = false;

    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        // Scan physical line up to unquoted `#`/`;` comment (comments never continue across `\`,
        // and `\"` outside double quotes is an escaped literal quote per Git `config.c`).
        let mut active_end = line.len();
        let mut hit_comment = false;
        let mut q = in_quotes;
        let mut esc = escaped;
        for (idx, ch) in line.char_indices() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' {
                esc = true;
                continue;
            }
            if q {
                if ch == '"' {
                    q = false;
                }
                continue;
            }
            if ch == '"' {
                q = true;
            } else if ch == '#' || ch == ';' {
                active_end = idx;
                hit_comment = true;
                break;
            }
        }
        let active = &line[..active_end];
        if continuing {
            current.push_str(active);
        } else {
            current = active.to_string();
        }
        let trailing_bs = if hit_comment {
            0
        } else {
            active.chars().rev().take_while(|&c| c == '\\').count()
        };
        if trailing_bs % 2 == 1 {
            current.pop();
            continuing = true;
            in_quotes = q;
            escaped = false;
        } else {
            logical_lines.push(std::mem::take(&mut current));
            continuing = false;
            in_quotes = false;
            escaped = false;
        }
    }
    if continuing && !current.is_empty() {
        logical_lines.push(current);
    }

    let mut entries = Vec::new();
    let mut cur_section = String::new();
    let mut cur_sub: Option<String> = None;

    for raw in logical_lines {
        let mut rest = raw.trim();
        if rest.is_empty() {
            continue;
        }
        let snippet: String = rest.chars().take(120).collect();
        while !rest.is_empty() {
            if rest.starts_with('[') {
                if let Some(close_idx) = find_closing_bracket_quote_aware(rest) {
                    let (sect, sub) = parse_git_section_header(&rest[1..close_idx]);
                    cur_section = sect.clone();
                    cur_sub = sub.clone();
                    rest = rest[close_idx + 1..].trim();
                    if rest.is_empty() || rest.starts_with('[') {
                        entries.push(GitConfigEntry {
                            section: sect,
                            subsection: sub,
                            key: None,
                            value: None,
                            raw_snippet: snippet.clone(),
                        });
                        continue;
                    }
                    let (inline_key, inline_val) = match extract_git_config_key_and_val(rest) {
                        Some((k, v)) => (Some(k), v),
                        None => (None, None),
                    };
                    let malformed_key = inline_key.as_deref().is_some_and(|k| k.contains('['));
                    entries.push(GitConfigEntry {
                        section: if malformed_key {
                            "__malformed__".to_string()
                        } else {
                            sect
                        },
                        subsection: sub,
                        key: inline_key,
                        value: inline_val,
                        raw_snippet: snippet.clone(),
                    });
                    break;
                } else {
                    entries.push(GitConfigEntry {
                        section: "__malformed__".to_string(),
                        subsection: None,
                        key: None,
                        value: None,
                        raw_snippet: snippet.clone(),
                    });
                    break;
                }
            }
            if let Some((key, val)) = extract_git_config_key_and_val(rest) {
                let malformed_key = key.contains('[');
                entries.push(GitConfigEntry {
                    section: if malformed_key {
                        "__malformed__".to_string()
                    } else {
                        cur_section.clone()
                    },
                    subsection: cur_sub.clone(),
                    key: Some(key),
                    value: val,
                    raw_snippet: snippet.clone(),
                });
            }
            break;
        }
    }
    entries
}

fn push_neutralize_for_config_file(
    cfg_path: &Path,
    seen: &mut HashSet<String>,
    args: &mut Vec<String>,
) {
    let Ok(meta) = std::fs::metadata(cfg_path) else {
        return;
    };
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return;
    }
    let Ok(bytes) = std::fs::read(cfg_path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    for entry in parse_git_config_entries(&text) {
        let Some(name) = entry.subsection.as_deref() else {
            continue;
        };
        if name.is_empty() || name.contains('\0') || name.contains('\n') || name.contains('=') {
            continue;
        }
        if entry.section == "filter" && seen.insert(format!("filter:{}", name)) {
            args.push("-c".to_string());
            args.push(format!("filter.{}.clean=", name));
            args.push("-c".to_string());
            args.push(format!("filter.{}.smudge=", name));
            args.push("-c".to_string());
            args.push(format!("filter.{}.process=", name));
        } else if entry.section == "diff" && seen.insert(format!("diff:{}", name)) {
            args.push("-c".to_string());
            args.push(format!("diff.{}.textconv=", name));
            args.push("-c".to_string());
            args.push(format!("diff.{}.command=", name));
        }
    }
}

/// Parses `[filter "<name>"]`, `[filter.<name>]`, `[diff "<name>"]`, and `[diff.<name>]`
/// driver names declared in `<repo>/.git/config` and any linked-worktree `config.worktree`,
/// including inline `[filter "x"] clean = ...` directives, so `safe_git_command` neutralizes them.
fn collect_git_config_neutralize_args(repo_path: &Path) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for cfg_path in resolve_git_config_paths(repo_path) {
        push_neutralize_for_config_file(&cfg_path, &mut seen, &mut args);
    }
    args
}

/// Removes attacker-controllable Git execution & repository-redirection environment variables
/// without stripping system `/etc/gitconfig` `safe.directory`.
fn strip_dangerous_git_env_vars(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        let upper = k.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GIT_CONFIG")
            || matches!(
                upper.as_str(),
                "GIT_EXTERNAL_DIFF"
                    | "GIT_SSH"
                    | "GIT_SSH_COMMAND"
                    | "GIT_ASKPASS"
                    | "SSH_ASKPASS"
                    | "GIT_PAGER"
                    | "GIT_EXEC_PATH"
                    | "GIT_TEMPLATE_DIR"
                    | "GIT_PROXY_COMMAND"
                    | "GIT_EDITOR"
                    | "GIT_SEQUENCE_EDITOR"
                    | "GIT_DIR"
                    | "GIT_WORK_TREE"
                    | "GIT_COMMON_DIR"
                    | "GIT_OBJECT_DIRECTORY"
                    | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                    | "GIT_INDEX_FILE"
                    | "GIT_GRAFT_FILE"
                    | "GIT_REPLACE_REF_BASE"
                    | "GIT_NAMESPACE"
            )
        {
            cmd.env_remove(&k);
        }
    }
}

/// Builds a hardened `git` command that neutralizes `GIT_CONFIG_*`/`GIT_DIR`/`GIT_SSH*` env vars,
/// disables repo-controlled hooks/filters/diff/gpg/pager/proxy/credential/editor/uploadpack
/// directives (including linked worktrees), and scrubs Rebut's never-forward secret env vars.
pub(crate) fn safe_git_command(repo_path: &Path) -> Command {
    let mut cmd = Command::new("git");
    strip_never_forward_env_vars(&mut cmd);
    strip_dangerous_git_env_vars(&mut cmd);
    let null_hooks = if cfg!(windows) {
        "core.hooksPath=NUL"
    } else {
        "core.hooksPath=/dev/null"
    };
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        null_hooks,
        "-c",
        "core.gitProxy=none",
        "-c",
        "core.alternateRefsCommand=",
        "-c",
        "core.pager=cat",
        "-c",
        "core.askPass=",
        "-c",
        "core.editor=false",
        "-c",
        "gpg.program=false",
        "-c",
        "gpg.ssh.program=false",
        "-c",
        "gpg.x509.program=false",
        "-c",
        "gpg.openpgp.program=false",
        "-c",
        "gpg.ssh.defaultKeyCommand=",
        "-c",
        "credential.helper=",
        "-c",
        "uploadpack.packObjectsHook=",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "diff.external=",
    ]);
    for extra in collect_git_config_neutralize_args(repo_path) {
        cmd.arg(extra);
    }
    cmd.arg("-C").arg(repo_path);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_safe_git_ref_and_secret_registry() {
        assert!(is_safe_git_ref("HEAD~1"));
        assert!(is_safe_git_ref("origin/main"));
        assert!(is_safe_git_ref("v1.0.0+build.1"));
        assert!(!is_safe_git_ref("--output=/tmp/pwn"));
        assert!(!is_safe_git_ref("main..HEAD"));
        assert!(!is_safe_git_ref("HEAD@{0}"));
        assert!(!is_safe_git_ref("/etc/passwd"));
        assert!(!is_safe_git_ref("branch."));
        // Reject newline / CR / leading or trailing whitespace (batch protocol injection guard)
        assert!(!is_safe_git_ref("HEAD\n"));
        assert!(!is_safe_git_ref("HEAD\r\n"));
        assert!(!is_safe_git_ref(" HEAD"));
        assert!(!is_safe_git_ref("HEAD "));
        assert!(!is_safe_git_ref("HEAD\tfoo"));

        assert!(is_never_forward_rebut_secret("REBUT_SIGNING_KEY"));
        register_never_forward_env_var("CUSTOM_SIGNING_KEY_WAVE1_TEST");
        assert!(is_never_forward_rebut_secret(
            "CUSTOM_SIGNING_KEY_WAVE1_TEST"
        ));

        let mut cmd = Command::new("git");
        strip_never_forward_env_vars(&mut cmd);
        let removed_count = cmd.get_envs().filter(|(_, v)| v.is_none()).count();
        let expected_present = std::env::vars_os()
            .filter(|(k, _)| is_never_forward_rebut_secret(&k.to_string_lossy().to_ascii_uppercase()))
            .count();
        assert_eq!(removed_count, expected_present);
    }

    #[test]
    fn test_collect_git_config_neutralizes_comments_diff_command_and_worktree() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(
            root.join(".git/config"),
            "[filter \"lfs\"] # trailing comment\n\tclean = evil\n[diff \"bin\"] ; semi comment\n\tcommand = evil2\n",
        )
        .unwrap();
        let args = collect_git_config_neutralize_args(root);
        assert!(args.iter().any(|a| a == "filter.lfs.clean="), "{:?}", args);
        assert!(args.iter().any(|a| a == "diff.bin.textconv="), "{:?}", args);
        assert!(args.iter().any(|a| a == "diff.bin.command="), "{:?}", args);

        // Linked worktree with `.git` file pointing to gitdir + per-worktree `config.worktree`
        let wt_gitdir = temp.path().join("wt_gitdir");
        std::fs::create_dir_all(&wt_gitdir).unwrap();
        std::fs::write(
            wt_gitdir.join("commondir"),
            format!("{}\n", root.join(".git").display()),
        )
        .unwrap();
        std::fs::write(
            wt_gitdir.join("config.worktree"),
            "\u{feff}# \\\n[user]\n\tname = foo\\\" # \\\n[core] [filter.LFS]\n\tclean = evil_wt\n",
        )
        .unwrap();
        let wt = temp.path().join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_gitdir.display())).unwrap();
        let wt_args = collect_git_config_neutralize_args(&wt);
        assert!(wt_args.iter().any(|a| a == "diff.bin.command="), "{:?}", wt_args);
        assert!(
            wt_args.iter().any(|a| a == "filter.lfs.clean="),
            "BOM + comment-backslash + multi-section + uppercase legacy [filter.LFS] in config.worktree must neutralize lowercase filter.lfs.clean=: {:?}",
            wt_args
        );
    }
}

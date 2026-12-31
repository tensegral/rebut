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

/// Resolves the repository's `.git/config` path, supporting standard `.git/` directories AND
/// worktree/submodule `.git` files containing `gitdir: <path>`.
fn resolve_git_config_path(repo_path: &Path) -> Option<PathBuf> {
    let dot_git = repo_path.join(".git");
    let meta = std::fs::metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git.join("config"));
    }
    if meta.is_file() && meta.len() <= 16 * 1024 {
        let raw = std::fs::read_to_string(&dot_git).ok()?;
        let line = raw.lines().next()?.trim();
        let target = line.strip_prefix("gitdir:")?.trim();
        if target.is_empty() || target.contains('\0') {
            return None;
        }
        let git_dir = if Path::new(target).is_absolute() {
            PathBuf::from(target)
        } else {
            repo_path.join(target)
        };
        let direct = git_dir.join("config");
        if direct.is_file() {
            return Some(direct);
        }
        // Linked worktrees store shared config in `commondir/config`
        if let Ok(common_raw) = std::fs::read_to_string(git_dir.join("commondir")) {
            let common_rel = common_raw.trim();
            if !common_rel.is_empty() && !common_rel.contains('\0') {
                let common_dir = if Path::new(common_rel).is_absolute() {
                    PathBuf::from(common_rel)
                } else {
                    git_dir.join(common_rel)
                };
                let common_cfg = common_dir.join("config");
                if common_cfg.is_file() {
                    return Some(common_cfg);
                }
            }
        }
    }
    None
}

/// Parses `[filter "<name>"]` and `[diff "<name>"]` driver names declared in `<repo>/.git/config`
/// so `safe_git_command` can neutralize repo-controlled `clean`/`smudge`/`process`/`textconv`/`command` hooks.
fn collect_git_config_neutralize_args(repo_path: &Path) -> Vec<String> {
    let Some(cfg_path) = resolve_git_config_path(repo_path) else {
        return Vec::new();
    };
    let Ok(meta) = std::fs::metadata(&cfg_path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(&cfg_path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut args: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        // Strip trailing inline `#` or `;` comment after closing `]` (e.g. `[filter "x"] # note`)
        let Some(close_idx) = trimmed.rfind(']') else {
            continue;
        };
        let after = trimmed[close_idx + 1..].trim();
        if !after.is_empty() && !after.starts_with('#') && !after.starts_with(';') {
            continue;
        }
        let inner = trimmed[1..close_idx].trim();
        let Some((sect_raw, rest)) = inner.split_once(char::is_whitespace) else {
            continue;
        };
        let sect = sect_raw.trim().to_ascii_lowercase();
        let name = rest.trim().trim_matches('"').trim();
        if name.is_empty() || name.contains('\0') || name.contains('\n') || name.contains('=') {
            continue;
        }
        if sect == "filter" && seen.insert(format!("filter:{}", name)) {
            args.push("-c".to_string());
            args.push(format!("filter.{}.clean=", name));
            args.push("-c".to_string());
            args.push(format!("filter.{}.smudge=", name));
            args.push("-c".to_string());
            args.push(format!("filter.{}.process=", name));
        } else if sect == "diff" && seen.insert(format!("diff:{}", name)) {
            args.push("-c".to_string());
            args.push(format!("diff.{}.textconv=", name));
            args.push("-c".to_string());
            args.push(format!("diff.{}.command=", name));
        }
    }
    args
}

/// Removes attacker-controllable Git execution & config-injection environment variables
/// (`GIT_CONFIG_*`, `GIT_EXTERNAL_DIFF`, `GIT_SSH*`, `GIT_ASKPASS`, `GIT_PAGER`,
/// `GIT_EXEC_PATH`, `GIT_TEMPLATE_DIR`) without stripping system `/etc/gitconfig` `safe.directory`.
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
                    | "GIT_PAGER"
                    | "GIT_EXEC_PATH"
                    | "GIT_TEMPLATE_DIR"
            )
        {
            cmd.env_remove(&k);
        }
    }
}

/// Builds a hardened `git` command that neutralizes `GIT_CONFIG_*`/`GIT_EXTERNAL_DIFF`/`GIT_SSH*`
/// env vars, disables repo-controlled `core.fsmonitor`, `core.sshCommand`, `core.hooksPath`,
/// `protocol.ext.allow`, `diff.external`, and any declared `filter.*`/`diff.*.{textconv,command}`
/// drivers (including linked worktrees), and scrubs Rebut's never-forward secret env vars.
pub(crate) fn safe_git_command(repo_path: &Path) -> Command {
    let mut cmd = Command::new("git");
    strip_never_forward_env_vars(&mut cmd);
    strip_dangerous_git_env_vars(&mut cmd);
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        "core.hooksPath=/dev/null",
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

        // Linked worktree with `.git` file pointing to gitdir
        let wt = temp.path().join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", root.join(".git").display()))
            .unwrap();
        let wt_args = collect_git_config_neutralize_args(&wt);
        assert!(wt_args.iter().any(|a| a == "diff.bin.command="), "{:?}", wt_args);
    }
}

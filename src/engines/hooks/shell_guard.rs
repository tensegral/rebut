use super::policy::{
    HookOutcome, ResolvedRepoPath, classify_state_path, is_dangling_or_escaping_symlink,
    is_protected_governance_path, is_test_file_path, normalize_rel_path,
    resolve_canonical_repo_path,
};
use super::shell_redirects::{
    detect_rebut_python_wrapper, extract_rebut_cli_output_targets, extract_shell_redirect_targets,
    inline_script_has_write_intent, inline_script_mentions_protected_governance,
    inline_script_mentions_runner_config,
};
use super::shell_tokens::{
    expand_shell_segments, git_subcommand_index, is_perl_e_flag, is_python_executable,
    normalize_cmd_base, rebut_subcommand_index, split_shell_tokens,
};
use crate::analyzers::git_diff::is_governance_or_runner_config_path;
use crate::analyzers::test_graph::{is_registered_test_file, load_test_graph_store};
use crate::foundation::config::RebutConfig;
use std::path::Path;

fn is_protected_rebut_var(role: Option<&str>, name_upper: &str) -> bool {
    (role.is_some() && name_upper == "REBUT_AGENT_ROLE")
        || name_upper == "REBUT_STATE_DIR"
        || name_upper.starts_with("REBUT_DISABLE_")
        || name_upper == "REBUT_JOBS"
        || name_upper == "REBUT_MAX_SANDBOX_FILE_MB"
        || name_upper == "REBUT_CARGO_MUT_TARGET_DIR"
        || name_upper == "REBUT_KEEP_SANDBOX"
        || name_upper == "REBUT_TRUST_REPO_CONFIG"
        || name_upper == "REBUT_SIGNING_KEY"
}

fn has_rebut_env_override(cmd_base: &str, tokens: &[String], seg: &str, role: Option<&str>) -> bool {
    if matches!(
        cmd_base,
        "export" | "declare" | "typeset" | "readonly" | "env" | "set" | "unset"
    ) {
        let mut i = 1usize;
        while i < tokens.len() {
            let tok_clean = tokens[i].trim_matches(['"', '\'']);
            if cmd_base == "env" {
                if tok_clean == "-u" || tok_clean == "--unset" {
                    if let Some(next) = tokens.get(i + 1)
                        && is_protected_rebut_var(
                            role,
                            &next.trim_matches(['"', '\'']).to_ascii_uppercase(),
                        )
                    {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                if let Some(u_var) = tok_clean
                    .strip_prefix("--unset=")
                    .or_else(|| tok_clean.strip_prefix("-u").filter(|s| !s.is_empty()))
                {
                    if is_protected_rebut_var(role, &u_var.to_ascii_uppercase()) {
                        return true;
                    }
                    i += 1;
                    continue;
                }
                if tok_clean == "-i" || tok_clean == "--ignore-environment" || tok_clean == "-" {
                    if role.is_some() {
                        return true;
                    }
                    i += 1;
                    continue;
                }
                if matches!(tok_clean, "-C" | "--chdir" | "-S" | "--split-string") {
                    if matches!(tok_clean, "-S" | "--split-string")
                        && let Some(next) = tokens.get(i + 1)
                    {
                        let next_up = next.to_ascii_uppercase();
                        if next_up.contains("REBUT_TRUST_REPO_CONFIG")
                            || next_up.contains("REBUT_SIGNING_KEY")
                            || next_up.contains("REBUT_STATE_DIR")
                            || next_up.contains("REBUT_DISABLE_")
                            || (role.is_some() && next_up.contains("REBUT_AGENT_ROLE"))
                        {
                            return true;
                        }
                    }
                    i += 2;
                    continue;
                }
                if tok_clean.starts_with("-C")
                    || tok_clean.starts_with("--chdir=")
                    || tok_clean.starts_with("--")
                    || (tok_clean.starts_with('-') && tok_clean != "-")
                {
                    i += 1;
                    continue;
                }
            }
            let var_name = tok_clean
                .split('=')
                .next()
                .unwrap_or(tok_clean)
                .to_ascii_uppercase();
            if (cmd_base == "unset" || tok_clean.contains('='))
                && is_protected_rebut_var(role, &var_name)
            {
                return true;
            }
            if !tok_clean.contains('=') && !tok_clean.starts_with('-') && cmd_base == "env" {
                break;
            }
            i += 1;
        }
        return false;
    }

    if cmd_base == "setx" {
        return tokens.get(1).is_some_and(|first| {
            is_protected_rebut_var(role, &first.trim_matches(['"', '\'']).to_ascii_uppercase())
        });
    }
    if matches!(cmd_base, "set-item" | "new-item" | "remove-item" | "si" | "ri") {
        for tok in tokens.iter().skip(1) {
            let tok_lower = tok.trim_matches(['"', '\'']).to_ascii_lowercase();
            if let Some(rest) = tok_lower.strip_prefix("env:") {
                let var_name = rest.trim_start_matches(['\\', '/']).to_ascii_uppercase();
                if is_protected_rebut_var(role, &var_name) {
                    return true;
                }
            }
        }
        return false;
    }

    let seg_up = seg.to_ascii_uppercase();
    if seg_up.contains("SETENVIRONMENTVARIABLE")
        && (seg_up.contains("REBUT_TRUST_REPO_CONFIG")
            || seg_up.contains("REBUT_SIGNING_KEY")
            || seg_up.contains("REBUT_STATE_DIR")
            || seg_up.contains("REBUT_DISABLE_")
            || (role.is_some() && seg_up.contains("REBUT_AGENT_ROLE")))
    {
        return true;
    }
    for tok in tokens {
        let tok_lower = tok.trim_matches(['"', '\'']).to_ascii_lowercase();
        let stripped = tok_lower.strip_prefix("$env:").unwrap_or(&tok_lower);
        if let Some((lhs, _)) = stripped.split_once('=') {
            if is_protected_rebut_var(role, &lhs.trim().to_ascii_uppercase()) {
                return true;
            }
            continue;
        }
        if tok_lower.starts_with("$env:")
            && is_protected_rebut_var(role, &stripped.to_ascii_uppercase())
        {
            return true;
        }
        break;
    }
    false
}

fn check_destructive_git_or_patch(
    repo_path: &Path,
    role: Option<&str>,
    cmd_base: &str,
    tokens: &[String],
    seg: &str,
) -> Option<HookOutcome> {
    if cmd_base == "git" {
        let sub_idx = git_subcommand_index(tokens);
        let global_flags = &tokens[1..sub_idx.min(tokens.len())];
        if global_flags
            .iter()
            .any(|t| t.to_ascii_lowercase().contains("hookspath"))
        {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_GIT_HOOKS",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: Overriding `core.hooksPath` via `git -c` disables git hooks and is human-only.",
                "Do not override git hook configuration from an agent shell.",
            ));
        }
        let sub = tokens
            .get(sub_idx)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let rest = &tokens[sub_idx.saturating_add(1).min(tokens.len())..];
        if sub == "config"
            && rest
                .iter()
                .any(|t| t.to_ascii_lowercase().contains("hookspath"))
        {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_GIT_HOOKS",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: Changing `git config core.hooksPath` disables git hooks and is human-only.",
                "Do not alter git hook configuration from an agent shell.",
            ));
        }
        if sub == "commit"
            && rest.iter().any(|t| {
                t == "--no-verify"
                    || t == "-n"
                    || (t.starts_with('-') && !t.starts_with("--") && t.contains('n'))
            })
        {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_GIT_NO_VERIFY",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: `git commit --no-verify` / `-n` bypasses pre-commit governance hooks and is blocked.",
                "Remove `--no-verify` / `-n` and fix any hook findings before committing.",
            ));
        }
        if sub == "push" && rest.iter().any(|t| t == "--no-verify") {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_GIT_NO_VERIFY",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: `git push --no-verify` bypasses git hooks and is blocked.",
                "Remove `--no-verify` so git hooks execute normally.",
            ));
        }
        if sub == "reset" && rest.iter().any(|t| t == "--hard") {
            return Some(HookOutcome::block(
                repo_path,
                "DESTRUCTIVE_GIT_RESET_BLOCK",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: `git reset --hard` can wipe certified tests and governance files and is blocked.",
                "Use targeted file edits or ask a human operator to run `git reset --hard`.",
            ));
        }
        if sub == "checkout"
            && rest.iter().any(|t| {
                t == "--force"
                    || t == "-f"
                    || (t.starts_with('-') && !t.starts_with("--") && t.contains('f'))
            })
        {
            return Some(HookOutcome::block(
                repo_path,
                "DESTRUCTIVE_GIT_CHECKOUT_FORCE_BLOCK",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: `git checkout -f` can discard tracked governance/test files and is blocked.",
                "Use targeted file edits instead of `git checkout -f`.",
            ));
        }
        if sub == "clean" && rest.iter().any(|t| t.starts_with('-') && t.contains('f')) {
            return Some(HookOutcome::block(
                repo_path,
                "DESTRUCTIVE_GIT_CLEAN_BLOCK",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: `git clean -f` can delete untracked tests/specs and is blocked.",
                "Delete specific non-governance files explicitly instead of `git clean -f`.",
            ));
        }
        if sub == "apply" {
            let mut saw_readonly = false;
            let mut forces_apply = false;
            for t in rest {
                if t == "--" {
                    break;
                }
                if matches!(t.as_str(), "--stat" | "--numstat" | "--summary" | "--check") {
                    saw_readonly = true;
                } else if matches!(
                    t.as_str(),
                    "--apply" | "--no-stat" | "--no-numstat" | "--no-summary" | "--no-check"
                ) {
                    forces_apply = true;
                }
            }
            if !(saw_readonly && !forces_apply) {
                return Some(HookOutcome::block(
                    repo_path,
                    "PROTECTED_GOVERNANCE_GIT_APPLY",
                    "PROTECTED_GOVERNANCE_PATH",
                    "PreToolUse",
                    role,
                    Some(seg),
                    "REBUT GOVERNANCE GUARD: Opaque `git apply` in shell can mutate governance or certified test files via patch file/stdin and is blocked (fail-closed).",
                    "Edit files via structured Write/Edit tools so AST and governance hooks verify every target.",
                ));
            }
        }
    }

    if cmd_base == "patch" {
        let mut is_dry_run = false;
        for t in tokens.iter().skip(1) {
            if t == "--" {
                break;
            }
            if matches!(t.as_str(), "--dry-run" | "-C" | "--check") {
                is_dry_run = true;
            }
        }
        if !is_dry_run {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_PATCH_CMD",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: Opaque `patch` in shell can mutate governance or certified test files via patch file/stdin and is blocked (fail-closed).",
                "Edit files via structured Write/Edit tools so AST and governance hooks verify every target.",
            ));
        }
    }
    None
}

fn check_shell_write_targets(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: Option<&str>,
    cmd_base: &str,
    tokens: &[String],
    seg: &str,
) -> Option<HookOutcome> {
    let mut write_targets = extract_shell_redirect_targets(seg);
    write_targets.extend(extract_rebut_cli_output_targets(tokens));
    let is_delete_or_move = matches!(
        cmd_base,
        "rm" | "del" | "remove-item" | "ri" | "erase" | "unlink"
            | "mv" | "move" | "move-item" | "mi" | "rename-item" | "rni" | "ren"
    ) || (cmd_base == "git" && {
        let sub_idx = git_subcommand_index(tokens);
        matches!(
            tokens
                .get(sub_idx)
                .map(|s| s.to_ascii_lowercase())
                .as_deref(),
            Some("rm" | "mv")
        )
    });
    for target in &write_targets {
        if matches!(target.as_str(), "/dev/null" | "NUL" | "nul" | "&1" | "&2") {
            continue;
        }
        if is_dangling_or_escaping_symlink(repo_path, target) {
            return Some(HookOutcome::block(
                repo_path,
                "PATH_TRAVERSAL_SHELL_SYMLINK",
                "PATH_TRAVERSAL_BLOCKED",
                "PreToolUse",
                role,
                Some(target),
                format!(
                    "REBUT PATH TRAVERSAL GUARD: Shell mutation target `{}` traverses a dangling or escaping symlink (fail-closed).",
                    target
                ),
                "Do not write through symlinks escaping the repository root or dangling symlinks.",
            ));
        }
        if let Some(sm) = classify_state_path(repo_path, cfg, target)
            && sm.is_protected_state
        {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_SHELL_WRITE",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(&sm.display_path),
                format!(
                    "REBUT GOVERNANCE GUARD: Shell mutation targeting protected governance path `{}` is blocked (human-only).",
                    sm.display_path
                ),
                "Use sanctioned `rebut` CLI commands or ask a human operator to modify governance state.",
            ));
        }

        match resolve_canonical_repo_path(repo_path, target) {
            ResolvedRepoPath::Inside(rel) => {
                if is_protected_governance_path(&rel) {
                    return Some(HookOutcome::block(
                        repo_path,
                        "PROTECTED_GOVERNANCE_SHELL_WRITE",
                        "PROTECTED_GOVERNANCE_PATH",
                        "PreToolUse",
                        role,
                        Some(&rel),
                        format!(
                            "REBUT GOVERNANCE GUARD: Shell mutation targeting protected governance path `{}` (from `{}`) is blocked (human-only).",
                            rel, target
                        ),
                        "Governance files (`rebut.toml`, `rebut.waivers.json`, `.cargo/config*`, `sitecustomize.py`, `usercustomize.py`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, `.github/workflows/**`, `.rebut/**`, `test_graph.json`, `.snapshots/**`) are human-only.",
                    ));
                }
                if is_governance_or_runner_config_path(&rel) {
                    return Some(HookOutcome::block(
                        repo_path,
                        "RUNNER_CONFIG_SHELL_WRITE",
                        "RUNNER_CONFIG_TAMPER",
                        "PreToolUse",
                        role,
                        Some(&rel),
                        format!(
                            "REBUT RUNNER CONFIG GUARD: Opaque shell mutation targeting runner config `{}` (`{}`) is blocked. Use structured Edit/Write tools so directive-aware anti-tamper validation runs.",
                            rel, seg
                        ),
                        "Edit runner configuration files via structured Edit/Write tools rather than shell redirections/sed.",
                    ));
                }
                if is_registered_test_file(repo_path, &rel) {
                    return Some(HookOutcome::block(
                        repo_path,
                        "REGISTERED_TEST_SHELL_MUTATION",
                        "REGRESSION_TEST_DROPPED",
                        "PreToolUse",
                        role,
                        Some(&rel),
                        format!(
                            "REBUT REGISTERED TEST GUARD: Shell mutation targeting certified test file `{}` (`{}`) is blocked. Use file Edit/Write tools so AST anti-tamper validation runs.",
                            rel, seg
                        ),
                        "Edit certified test files via structured Edit/Write tools rather than shell mutations.",
                    ));
                }
                if is_delete_or_move && is_test_file_path(&rel) {
                    return Some(HookOutcome::block(
                        repo_path,
                        "TEST_FILE_DELETE_BLOCK",
                        "REGRESSION_TEST_DROPPED",
                        "PreToolUse",
                        role,
                        Some(&rel),
                        format!(
                            "REBUT TEST INTEGRITY GUARD: Deleting or moving test file `{}` via shell (`{}`) is blocked.",
                            rel, seg
                        ),
                        "Do not delete or rename test files via shell commands; ask a human operator if an obsolete test suite must be removed.",
                    ));
                }
            }
            ResolvedRepoPath::Outside(out_p) => {
                if target.contains("..") {
                    return Some(HookOutcome::block(
                        repo_path,
                        "PATH_TRAVERSAL_SHELL_WRITE",
                        "PATH_TRAVERSAL_BLOCKED",
                        "PreToolUse",
                        role,
                        Some(target),
                        format!(
                            "REBUT PATH TRAVERSAL GUARD: Shell mutation target `{}` resolves outside repository (`{}`).",
                            target,
                            out_p.display()
                        ),
                        "Keep all file mutations inside the repository root without `..` traversal.",
                    ));
                }
            }
            ResolvedRepoPath::Unresolvable(_) => {
                return Some(HookOutcome::block(
                    repo_path,
                    "PATH_TRAVERSAL_SHELL_WRITE",
                    "PATH_TRAVERSAL_BLOCKED",
                    "PreToolUse",
                    role,
                    Some(target),
                    format!(
                        "REBUT PATH TRAVERSAL GUARD: Unresolvable shell mutation target `{}` blocked (fail-closed).",
                        target
                    ),
                    "Provide a clean repo-relative target path.",
                ));
            }
        }
    }
    None
}

fn inline_script_mentions_registered_test(repo_path: &Path, lower_seg: &str) -> Option<String> {
    let norm_seg = lower_seg.replace('\\', "/");
    let store = load_test_graph_store(repo_path);
    for tb in &store.bindings {
        let tf = normalize_rel_path(&tb.test_file).to_ascii_lowercase();
        if !tf.is_empty() && norm_seg.contains(&tf) {
            return Some(tb.test_file.clone());
        }
    }
    None
}

fn check_inline_script_guard(
    repo_path: &Path,
    role: Option<&str>,
    cmd_base: &str,
    tokens: &[String],
    seg: &str,
) -> Option<HookOutcome> {
    let is_inline_interp = (is_python_executable(cmd_base)
        && tokens.iter().skip(1).any(|t| t == "-c" || t.starts_with("-c")))
        || (matches!(cmd_base, "node" | "nodejs" | "deno" | "bun")
            && tokens.iter().skip(1).any(|t| {
                t == "-e"
                    || t.starts_with("-e")
                    || t == "--eval"
                    || t.starts_with("--eval=")
                    || t == "-p"
                    || t == "--print"
            }))
        || (cmd_base == "perl" && tokens.iter().skip(1).any(|t| is_perl_e_flag(t)))
        || (cmd_base == "ruby" && tokens.iter().skip(1).any(|t| t == "-e" || t.starts_with("-e")))
        || (cmd_base == "php" && tokens.iter().skip(1).any(|t| t == "-r" || t.starts_with("-r")))
        || (matches!(cmd_base, "pwsh" | "powershell")
            && tokens.iter().any(|t| {
                matches!(
                    t.to_ascii_lowercase().as_str(),
                    "-c" | "/c" | "-command" | "-encodedcommand" | "-enc"
                )
            }));

    if !is_inline_interp {
        return None;
    }

    let lower_seg = seg.to_ascii_lowercase();
    let seg_no_bs = lower_seg.replace(['\\', '"', '\'', '`'], "");
    if seg_no_bs.contains("--waiver-file") || seg_no_bs.contains("--pr-author") {
        return Some(HookOutcome::block(
            repo_path,
            "REBUT_WAIVER_ESCALATION_INLINE_BLOCK",
            "ROLE_FIREWALL_VIOLATION",
            "PreToolUse",
            role,
            Some(seg),
            format!(
                "REBUT GOVERNANCE GUARD: Inline `{}` script referencing `--waiver-file` or `--pr-author` is blocked (human/CI-only Maker–Checker control).",
                cmd_base
            ),
            "Do not invoke `--waiver-file` or `--pr-author` from agent scripts; waiver application is human/CI-only.",
        ));
    }
    if seg_no_bs.contains("--trust-repo-config")
        || seg_no_bs.contains("rebut_trust_repo_config")
        || seg_no_bs.contains("rebut_signing_key")
    {
        return Some(HookOutcome::block(
            repo_path,
            "REBUT_TRUST_ESCALATION_INLINE_BLOCK",
            "UNTRUSTED_CUSTOM_RUNNER_BLOCKED",
            "PreToolUse",
            role,
            Some(seg),
            format!(
                "REBUT GOVERNANCE GUARD: Inline `{}` script referencing `--trust-repo-config` / `REBUT_TRUST_REPO_CONFIG` / `REBUT_SIGNING_KEY` is blocked.",
                cmd_base
            ),
            "Do not escalate repo trust or reference signing keys from inline agent scripts.",
        ));
    }
    let has_write = inline_script_has_write_intent(&lower_seg);
    if let Some(kw) = inline_script_mentions_protected_governance(&lower_seg)
        && has_write
    {
        return Some(HookOutcome::block(
            repo_path,
            "PROTECTED_GOVERNANCE_INLINE_SCRIPT",
            "PROTECTED_GOVERNANCE_PATH",
            "PreToolUse",
            role,
            Some(kw),
            format!(
                "REBUT GOVERNANCE GUARD: Inline `{}` script mutating protected governance path `{}` is blocked.",
                cmd_base, kw
            ),
            "Do not mutate governance configuration or ledgers via inline interpreter scripts.",
        ));
    }
    if has_write
        && let Some(rc_kw) = inline_script_mentions_runner_config(&lower_seg)
    {
        return Some(HookOutcome::block(
            repo_path,
            "RUNNER_CONFIG_INLINE_SCRIPT",
            "RUNNER_CONFIG_TAMPER",
            "PreToolUse",
            role,
            Some(rc_kw),
            format!(
                "REBUT RUNNER CONFIG GUARD: Inline `{}` script mutating runner config `{}` is blocked.",
                cmd_base, rc_kw
            ),
            "Edit runner configuration files via structured Edit/Write tools so directive-aware anti-tamper validation runs.",
        ));
    }
    if has_write
        && let Some(reg_test) = inline_script_mentions_registered_test(repo_path, &lower_seg)
    {
        return Some(HookOutcome::block(
            repo_path,
            "REGISTERED_TEST_INLINE_SCRIPT_MUTATION",
            "REGRESSION_TEST_DROPPED",
            "PreToolUse",
            role,
            Some(&reg_test),
            format!(
                "REBUT REGISTERED TEST GUARD: Inline `{}` script mutating certified test file `{}` is blocked.",
                cmd_base, reg_test
            ),
            "Edit certified test files via structured Edit/Write tools so AST anti-tamper validation runs.",
        ));
    }
    if matches!(cmd_base, "pwsh" | "powershell")
        && tokens
            .iter()
            .any(|t| matches!(t.to_ascii_lowercase().as_str(), "-encodedcommand" | "-enc"))
    {
        return Some(HookOutcome::block(
            repo_path,
            "OPAQUE_ENCODED_POWERSHELL_BLOCK",
            "PROTECTED_GOVERNANCE_PATH",
            "PreToolUse",
            role,
            Some(seg),
            "REBUT GOVERNANCE GUARD: Opaque PowerShell `-EncodedCommand` is blocked (fail-closed).",
            "Use plain-text shell commands so governance hooks can inspect targets.",
        ));
    }
    None
}

/// Always-on shell guard enforced for EVERY agent session, including single-agent mode (`None`).
pub(super) fn enforce_always_on_shell_guard(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: Option<&str>,
    cmd: &str,
) -> Option<HookOutcome> {
    let (segments, depth_exceeded) = expand_shell_segments(cmd, 0);
    if depth_exceeded {
        return Some(HookOutcome::block(
            repo_path,
            "OPAQUE_NESTED_SHELL_BLOCK",
            "PROTECTED_GOVERNANCE_PATH",
            "PreToolUse",
            role,
            Some(cmd),
            "REBUT GOVERNANCE GUARD: Deeply nested shell wrappers (>3 levels) are blocked (fail-closed).",
            "Run plain commands directly without deeply nested shell/env wrappers.",
        ));
    }

    for seg in &segments {
        let tokens = split_shell_tokens(seg);
        if tokens.is_empty() {
            continue;
        }
        let cmd_base = normalize_cmd_base(&tokens[0]);

        // Command-agnostic operator-only flag lock: agents NEVER legitimately pass `--waiver-file`,
        // `--pr-author`, or `--trust-repo-config` in any hooked shell segment (defeats aliases,
        // wrappers, backtick/backslash obfuscation, and subshells).
        if tokens.iter().any(|t| {
            let clean = t
                .trim_matches(['"', '\''])
                .replace(['\\', '`', '"', '\''], "")
                .to_ascii_lowercase();
            clean == "--waiver-file"
                || clean.starts_with("--waiver-file=")
                || clean == "--pr-author"
                || clean.starts_with("--pr-author=")
        }) {
            return Some(HookOutcome::block(
                repo_path,
                "REBUT_WAIVER_ESCALATION_BLOCK",
                "ROLE_FIREWALL_VIOLATION",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: Agents cannot pass `--waiver-file` or `--pr-author` via shell (human/CI-only Maker–Checker control).",
                "Run `rebut verify` without `--waiver-file` or `--pr-author`; applying Maker–Checker waivers requires an external human/CI operator.",
            ));
        }

        if tokens.iter().any(|t| {
            let clean = t
                .trim_matches(['"', '\''])
                .replace(['\\', '`', '"', '\''], "")
                .to_ascii_lowercase();
            clean == "--trust-repo-config" || clean.starts_with("--trust-repo-config=")
        }) {
            return Some(HookOutcome::block(
                repo_path,
                "REBUT_TRUST_ESCALATION_BLOCK",
                "UNTRUSTED_CUSTOM_RUNNER_BLOCKED",
                "PreToolUse",
                role,
                Some(seg),
                "REBUT GOVERNANCE GUARD: Agents cannot self-grant `--trust-repo-config` via shell.",
                "Run `rebut verify` without `--trust-repo-config`; trusting repository custom runners requires explicit human operator opt-in.",
            ));
        }

        if has_rebut_env_override(&cmd_base, &tokens, seg, role) {
            return Some(HookOutcome::block(
                repo_path,
                "ROLE_ENV_SPOOF_BLOCK",
                "ROLE_FIREWALL_VIOLATION",
                "PreToolUse",
                role,
                Some(seg),
                format!(
                    "REBUT ROLE FIREWALL: Overriding protected `REBUT_*` environment variables via shell (`{}`) is blocked.",
                    seg
                ),
                "Do not override `REBUT_AGENT_ROLE`, `REBUT_STATE_DIR`, or `REBUT_*` runtime controls inside shell commands.",
            ));
        }

        if cmd_base == "rebut" {
            let mut sub_idx = rebut_subcommand_index(&tokens);
            let mut sub1 = tokens
                .get(sub_idx)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let mut sub2 = tokens
                .get(sub_idx + 1)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let mut agent_gov = false;
            if sub1 == "agent" {
                if matches!(sub2.as_str(), "set" | "clear" | "reset" | "") {
                    agent_gov = true;
                } else {
                    sub_idx += 1;
                    sub1 = tokens.get(sub_idx).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                    sub2 = tokens.get(sub_idx + 1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                }
            }
            if agent_gov || matches!(sub1.as_str(), "mcp" | "hook" | "keygen" | "init") {
                return Some(HookOutcome::block(
                    repo_path,
                    "PROTECTED_GOVERNANCE_CLI_BLOCK",
                    "PROTECTED_GOVERNANCE_PATH",
                    "PreToolUse",
                    role,
                    Some(seg),
                    format!(
                        "REBUT GOVERNANCE GUARD: Shell command `rebut {} {}` mutates agent role/hook/MCP/signing governance configuration and is human-only.",
                        sub1, sub2
                    ),
                    "Ask a human operator to run `rebut init`, `rebut hook`, `rebut mcp`, `rebut keygen`, or change agent roles.",
                ));
            }
        }

        if let Some(blocked) = check_destructive_git_or_patch(repo_path, role, &cmd_base, &tokens, seg)
        {
            return Some(blocked);
        }
        if let Some(blocked) =
            check_shell_write_targets(repo_path, cfg, role, &cmd_base, &tokens, seg)
        {
            return Some(blocked);
        }
        if let Some(blocked) = check_inline_script_guard(repo_path, role, &cmd_base, &tokens, seg) {
            return Some(blocked);
        }
        if let Some((script, s_args)) = detect_rebut_python_wrapper(&tokens) {
            if s_args.iter().any(|a| {
                let clean = a
                    .trim_matches(['"', '\''])
                    .replace('\\', "")
                    .to_ascii_lowercase();
                clean == "--waiver-file"
                    || clean.starts_with("--waiver-file=")
                    || clean == "--pr-author"
                    || clean.starts_with("--pr-author=")
            }) {
                return Some(HookOutcome::block(
                    repo_path,
                    "REBUT_WAIVER_ESCALATION_BLOCK",
                    "ROLE_FIREWALL_VIOLATION",
                    "PreToolUse",
                    role,
                    Some(seg),
                    format!(
                        "REBUT GOVERNANCE GUARD: Agents cannot pass `--waiver-file` or `--pr-author` via wrapper `{}.py` (human/CI-only Maker–Checker control).",
                        script
                    ),
                    "Run the wrapper without `--waiver-file` or `--pr-author`; Maker–Checker waivers are human/CI-only.",
                ));
            }
            if s_args.iter().any(|a| {
                a.trim_matches(['"', '\''])
                    .replace('\\', "")
                    .to_ascii_lowercase()
                    .starts_with("--trust")
            }) {
                return Some(HookOutcome::block(
                    repo_path,
                    "REBUT_TRUST_ESCALATION_BLOCK",
                    "UNTRUSTED_CUSTOM_RUNNER_BLOCKED",
                    "PreToolUse",
                    role,
                    Some(seg),
                    format!(
                        "REBUT GOVERNANCE GUARD: Agents cannot self-grant `--trust-repo-config` via wrapper `{}.py`.",
                        script
                    ),
                    "Run the wrapper without `--trust-repo-config`; trusting repository custom runners requires explicit human operator opt-in.",
                ));
            }
            if !matches!(
                script.as_str(),
                "pr_gate" | "verify_runtime_proof" | "check_code" | "audit"
            ) {
                return Some(HookOutcome::block(
                    repo_path,
                    "PROTECTED_GOVERNANCE_WRAPPER_BLOCK",
                    "PROTECTED_GOVERNANCE_PATH",
                    "PreToolUse",
                    role,
                    Some(&script),
                    format!(
                        "REBUT GOVERNANCE GUARD: Running non-sanctioned wrapper `{}.py` from agent shell is blocked (human-only).",
                        script
                    ),
                    "Use only sanctioned verification wrappers (`pr_gate.py`, `verify_runtime_proof.py`, `check_code.py`, `audit.py`) or `rebut` CLI.",
                ));
            }
        }
    }

    None
}

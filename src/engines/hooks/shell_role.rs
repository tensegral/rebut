use super::policy::{
    HookOutcome, ResolvedRepoPath, check_verify_role, classify_state_path,
    is_architect_allowed_path, resolve_canonical_repo_path,
};
use super::shell_redirects::{
    detect_rebut_python_wrapper, extract_inline_script_body, extract_quoted_literals,
    extract_rebut_cli_output_targets, extract_shell_redirect_targets,
    inline_script_has_write_intent,
};
use super::shell_tokens::{
    expand_shell_segments, git_subcommand_index, is_allowed_blind_shell_path, is_perl_e_flag,
    is_python_executable, is_spec_or_test_for_coder, is_test_target_shell_path, normalize_cmd_base,
    rebut_subcommand_index, split_shell_tokens,
};
use crate::foundation::config::RebutConfig;
use std::path::Path;

fn role_block(
    repo_path: &Path,
    role: &str,
    cmd: &str,
    rule_id: &str,
    reason: String,
    remediation: &str,
) -> HookOutcome {
    HookOutcome::block(
        repo_path,
        rule_id,
        "ROLE_FIREWALL_VIOLATION",
        "PreToolUse",
        Some(role),
        Some(cmd),
        reason,
        remediation,
    )
}

/// Strictly parses `rebut verify` / `rebut pr-gate` flags, skipping value-taking options and
/// stopping at `--`, so value-taking flags like `--path --fast` or `--waiver-file --fast` cannot spoof `--fast`.
fn parse_verify_or_pr_gate_flags(args: &[String]) -> (bool, bool, bool, bool) {
    let mut has_fast = false;
    let mut has_receipt_out = false;
    let mut has_mutate_paths = false;
    let mut has_waiver_or_author = false;
    let mut skip_next = false;
    for tok in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        let clean = tok
            .trim_matches(['"', '\''])
            .replace(['\\', '`', '"', '\''], "")
            .to_ascii_lowercase();
        if clean == "--" {
            break;
        }
        if clean == "--waiver-file"
            || clean.starts_with("--waiver-file=")
            || clean == "--pr-author"
            || clean.starts_with("--pr-author=")
        {
            has_waiver_or_author = true;
            if !clean.contains('=') {
                skip_next = true;
            }
            continue;
        }
        if clean == "--fast" {
            has_fast = true;
            continue;
        }
        if clean.starts_with("--receipt") {
            has_receipt_out = true;
            if !clean.contains('=') {
                skip_next = true;
            }
            continue;
        }
        if clean.starts_with("--mutate") {
            has_mutate_paths = true;
            if !clean.contains('=') {
                skip_next = true;
            }
            continue;
        }
        if matches!(
            clean.as_str(),
            "--base"
                | "--head"
                | "--path"
                | "--repo"
                | "--max-targets"
                | "--max-mutants"
                | "--mutation-budget-secs"
                | "--signing-key-env"
                | "--signing-key-file"
                | "--out-json"
                | "--out-markdown"
        ) {
            skip_next = true;
        }
    }
    (
        has_fast,
        has_receipt_out,
        has_mutate_paths,
        has_waiver_or_author,
    )
}

fn check_rebut_cli_role_firewall(
    repo_path: &Path,
    role: &str,
    cmd: &str,
    tokens: &[String],
) -> Option<HookOutcome> {
    let mut sub_idx = rebut_subcommand_index(tokens);
    if tokens
        .get(sub_idx)
        .is_some_and(|s| s.eq_ignore_ascii_case("agent"))
    {
        sub_idx += 1;
    }
    let sub1 = tokens
        .get(sub_idx)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let sub2 = tokens
        .get(sub_idx + 1)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let rest = &tokens[sub_idx.saturating_add(1).min(tokens.len())..];

    if sub1 == "verify" {
        let (has_fast, has_receipt_out, _, has_waiver_or_author) =
            parse_verify_or_pr_gate_flags(rest);
        if has_waiver_or_author {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_WAIVER_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Agents cannot pass `--waiver-file` or `--pr-author` to `rebut verify` (human/CI-only Maker–Checker control).",
                    role
                ),
                "Remove `--waiver-file` and `--pr-author`; only a human operator or CI workflow may supply Maker–Checker waivers.",
            ));
        }
        if let Err(msg) = check_verify_role(Some(role), has_fast) {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_REBUT_CLI_BLOCK",
                msg,
                "Follow Maker–Checker role policy (`rebut verify --fast` for Coder, full `rebut verify` for Verifier, `rebut blind` for Blind Verifier).",
            ));
        }
        if has_receipt_out && matches!(role, "coder" | "worker") {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_RECEIPT_SIGN_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot emit signed DSSE receipts via `--receipt-out`.",
                    role
                ),
                "Omit `--receipt-out` when running Layer-1 `rebut verify --fast`, or hand off to `verifier`.",
            ));
        }
        return None;
    }

    if sub1 == "pr-gate" {
        let (_, has_receipt_out, has_mutate_paths, has_waiver_or_author) =
            parse_verify_or_pr_gate_flags(rest);
        if has_waiver_or_author {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_WAIVER_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Agents cannot pass `--waiver-file` or `--pr-author` to `rebut pr-gate` (human/CI-only Maker–Checker control).",
                    role
                ),
                "Remove `--waiver-file` and `--pr-author`; only a human operator or CI workflow may supply Maker–Checker waivers.",
            ));
        }
        if let Err(msg) = check_verify_role(Some(role), !has_mutate_paths) {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_REBUT_CLI_BLOCK",
                msg,
                "Follow Maker–Checker role policy for `rebut pr-gate`.",
            ));
        }
        if has_receipt_out && matches!(role, "coder" | "worker") {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_RECEIPT_SIGN_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot emit signed DSSE receipts via `pr-gate --receipt-out`.",
                    role
                ),
                "Omit `--receipt-out` or hand off to `verifier`.",
            ));
        }
        return None;
    }

    match role {
        "coder" | "worker" => {
            if (sub1 == "test" && matches!(sub2.as_str(), "unbind" | "bind"))
                || matches!(sub1.as_str(), "verify-proof" | "audit-rlvr")
            {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_ROLE_REBUT_CLI_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot invoke `rebut {} {}` via shell.",
                        role, sub1, sub2
                    ),
                    "Hand off proof certification to `verifier` and test-graph unbind to Architect/Planner.",
                ));
            }
        }
        "architect" | "planner" => {
            if matches!(sub1.as_str(), "verify-proof" | "audit-rlvr")
                || (sub1 == "test" && sub2 == "bind")
            {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_ROLE_REBUT_CLI_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Architect/Planner cannot invoke `rebut {} {}` via shell.",
                        role, sub1, sub2
                    ),
                    "Hand off runtime proof certification (`verify` / `verify-proof` / `audit-rlvr` / `test bind`) to `verifier`.",
                ));
            }
        }
        "verifier" => {
            if sub1 == "test" && sub2 == "unbind" {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_ROLE_REBUT_CLI_BLOCK",
                    "REBUT ROLE FIREWALL (`verifier`): Verifier cannot invoke `rebut test unbind` via shell.".to_string(),
                    "Hand off test-graph unbind to Architect/Planner.",
                ));
            }
        }
        "verifier_blind"
            if (sub1 == "test" && matches!(sub2.as_str(), "unbind" | "bind" | "list" | "show"))
                || matches!(
                    sub1.as_str(),
                    "check-code" | "verify-proof" | "audit-rlvr" | "audit"
                ) =>
        {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_REBUT_CLI_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot invoke `rebut {} {}` via shell.",
                    sub1, sub2
                ),
                "Use `rebut blind` during Phase A; transition to `verifier` for Phase B.",
            ));
        }
        _ => {}
    }
    None
}

fn check_python_wrapper_role_firewall(
    repo_path: &Path,
    role: &str,
    cmd: &str,
    tokens: &[String],
) -> Option<HookOutcome> {
    let (script, s_args) = detect_rebut_python_wrapper(tokens)?;

    if matches!(role, "coder" | "worker" | "architect" | "planner")
        && script == "verify_runtime_proof"
    {
        return Some(role_block(
            repo_path,
            role,
            cmd,
            "BASH_ROLE_PYTHON_WRAPPER_BLOCK",
            format!(
                "REBUT ROLE FIREWALL (`{}`): Cannot invoke proof-certification wrapper `skills/rebut/scripts/{}.py`.",
                role, script
            ),
            "Hand off runtime proof certification to `verifier`.",
        ));
    }
    if script == "pr_gate" {
        let (_, has_receipt_out, has_mutate_paths, has_waiver_or_author) =
            parse_verify_or_pr_gate_flags(&s_args);
        if has_waiver_or_author {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_WAIVER_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Agents cannot pass `--waiver-file` or `--pr-author` via `pr_gate.py` (human/CI-only Maker–Checker control).",
                    role
                ),
                "Remove `--waiver-file` and `--pr-author`; Maker–Checker waivers are human/CI-only.",
            ));
        }
        if let Err(msg) = check_verify_role(Some(role), !has_mutate_paths) {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_PYTHON_WRAPPER_BLOCK",
                msg,
                "Follow Maker–Checker role policy for `pr_gate.py`.",
            ));
        }
        if has_receipt_out && matches!(role, "coder" | "worker") {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_ROLE_PYTHON_WRAPPER_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot sign receipts via `pr_gate.py --receipt-out`.",
                    role
                ),
                "Omit `--receipt-out` or hand off to `verifier`.",
            ));
        }
    }
    if role == "verifier_blind"
        && matches!(
            script.as_str(),
            "check_code" | "verify_runtime_proof" | "pr_gate" | "audit"
        )
    {
        return Some(role_block(
            repo_path,
            role,
            cmd,
            "BASH_ROLE_BLIND_WRAPPER_BLOCK",
            format!(
                "REBUT ROLE FIREWALL (`verifier_blind`): Wrapper `skills/rebut/scripts/{}.py` leaks production code/events and is blocked in blind Phase A.",
                script
            ),
            "Use `rebut blind` during Phase A.",
        ));
    }
    None
}

fn check_rebut_cli_output_role_targets(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: &str,
    cmd: &str,
    tokens: &[String],
) -> Option<HookOutcome> {
    for target in extract_rebut_cli_output_targets(tokens) {
        if matches!(target.as_str(), "/dev/null" | "NUL" | "nul") {
            continue;
        }
        let lower_t = target.to_ascii_lowercase();
        let is_report_ext = lower_t.ends_with(".json")
            || lower_t.ends_with(".md")
            || lower_t.ends_with(".dsse")
            || lower_t.ends_with(".txt");
        match role {
            "verifier" | "verifier_blind" => {
                if !is_test_target_shell_path(repo_path, &target) && !is_report_ext {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_VERIFIER_WRITE_TEST_ONLY",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): CLI output target `{}` blocked; Verifier may only emit report/receipt artifacts (`.json`/`.md`/`.dsse`) or test files.",
                            role, target
                        ),
                        "Direct CLI report/receipt outputs to a `.json`/`.md` path outside source and governance directories.",
                    ));
                }
            }
            "coder" | "worker" => {
                if is_spec_or_test_for_coder(repo_path, cfg, &target) {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_CODER_SPEC_TEST_LOCK",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): CLI output target `{}` blocked; Coder/Worker cannot overwrite specs or tests.",
                            role, target
                        ),
                        "Write CLI outputs to a non-spec/non-test path.",
                    ));
                }
            }
            "architect" | "planner" => {
                let state_m = classify_state_path(repo_path, cfg, &target);
                let is_spec_doc = state_m.as_ref().is_some_and(|m| m.is_spec_doc)
                    || lower_t.ends_with(".spec.md");
                let is_protected_state = state_m.as_ref().is_some_and(|m| m.is_protected_state);
                let rel_disp = match resolve_canonical_repo_path(repo_path, &target) {
                    ResolvedRepoPath::Inside(r) => r,
                    _ => {
                        return Some(role_block(
                            repo_path,
                            role,
                            cmd,
                            "BASH_ARCHITECT_OUTSIDE_REPO_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): CLI output target `{}` escapes repository root.",
                                role, target
                            ),
                            "Keep architect writes inside allowed repo paths.",
                        ));
                    }
                };
                if !is_architect_allowed_path(&rel_disp, is_spec_doc, is_protected_state) {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_ARCHITECT_WRITE_ALLOWLIST",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): CLI output target `{}` blocked outside Architect allowlist.",
                            role, target
                        ),
                        "Restrict architect writes to doc/skill files.",
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn check_role_inline_and_writes(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: &str,
    cmd: &str,
    cmd_base: &str,
    tokens: &[String],
    seg: &str,
) -> Option<HookOutcome> {
    if let Some(blocked) = check_rebut_cli_output_role_targets(repo_path, cfg, role, cmd, tokens) {
        return Some(blocked);
    }
    let write_targets = extract_shell_redirect_targets(seg);
    for target in &write_targets {
        if matches!(target.as_str(), "/dev/null" | "NUL" | "nul" | "&1" | "&2") {
            continue;
        }
        match role {
            "verifier_blind" | "verifier" => {
                if !is_test_target_shell_path(repo_path, target) {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_VERIFIER_WRITE_TEST_ONLY",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Verifier may only write test files (`tests/**`).",
                            role, target
                        ),
                        "Restrict verifier writes strictly to test files.",
                    ));
                }
            }
            "coder" | "worker" => {
                if is_spec_or_test_for_coder(repo_path, cfg, target) {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_CODER_SPEC_TEST_LOCK",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Coder/Worker cannot modify specs or tests.",
                            role, target
                        ),
                        "Edit production code only; hand off test updates to Verifier.",
                    ));
                }
            }
            "architect" | "planner" => {
                let state_m = classify_state_path(repo_path, cfg, target);
                let is_spec_doc = state_m.as_ref().is_some_and(|m| m.is_spec_doc)
                    || target.to_ascii_lowercase().ends_with(".spec.md");
                let is_protected_state = state_m.as_ref().is_some_and(|m| m.is_protected_state);
                let rel_disp = match resolve_canonical_repo_path(repo_path, target) {
                    ResolvedRepoPath::Inside(r) => r,
                    _ => {
                        return Some(role_block(
                            repo_path,
                            role,
                            cmd,
                            "BASH_ARCHITECT_OUTSIDE_REPO_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Shell write target `{}` escapes repository root.",
                                role, target
                            ),
                            "Keep architect writes inside allowed repo paths.",
                        ));
                    }
                };
                if !is_architect_allowed_path(&rel_disp, is_spec_doc, is_protected_state) {
                    return Some(role_block(
                        repo_path,
                        role,
                        cmd,
                        "BASH_ARCHITECT_WRITE_ALLOWLIST",
                        format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked outside Architect allowlist.",
                            role, target
                        ),
                        "Restrict architect writes to doc/skill files.",
                    ));
                }
            }
            _ => {}
        }
    }

    let is_inline = (is_python_executable(cmd_base)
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
            && tokens.iter().skip(1).any(|t| {
                matches!(t.to_ascii_lowercase().as_str(), "-c" | "-command" | "/c")
            }));
    if !is_inline {
        return None;
    }

    let lower_seg = seg.to_ascii_lowercase();
    let has_file_io = lower_seg.contains("open(")
        || lower_seg.contains("read_text")
        || lower_seg.contains("read_bytes")
        || lower_seg.contains("readfilesync")
        || lower_seg.contains("readfile(")
        || lower_seg.contains("readdirsync")
        || lower_seg.contains("os.walk")
        || lower_seg.contains("glob.")
        || lower_seg.contains("readalltext")
        || lower_seg.contains("readalllines")
        || lower_seg.contains("readallbytes")
        || lower_seg.contains("get-content")
        || lower_seg.contains("[io.file]::")
        || lower_seg.contains("[system.io.file]::")
        || inline_script_has_write_intent(&lower_seg);
    let script_body = extract_inline_script_body(cmd_base, tokens);
    let quoted_lits = extract_quoted_literals(&script_body);
    let path_like_lits: Vec<&str> = quoted_lits
        .iter()
        .map(String::as_str)
        .filter(|s| {
            !matches!(
                *s,
                "r" | "w" | "a" | "rb" | "wb" | "r+" | "w+" | "a+" | "r+b" | "w+b" | "a+b"
                    | "rb+" | "wb+" | "ab" | "ab+" | "xb" | "wt" | "at" | "xt" | "x"
                    | "utf-8" | "utf8"
            ) && (s.contains('/') || s.contains('\\') || s.contains('.'))
        })
        .collect();

    if role == "verifier_blind" && has_file_io {
        let all_allowed = !path_like_lits.is_empty()
            && !lower_seg.contains("os.walk")
            && !lower_seg.contains("glob.")
            && path_like_lits
                .iter()
                .all(|p| is_allowed_blind_shell_path(repo_path, cfg, p));
        if !all_allowed {
            return Some(role_block(
                repo_path,
                role,
                cmd,
                "BASH_BLIND_INLINE_SCRIPT_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`verifier_blind`): Inline `{}` file I/O is blocked in blind verification mode.",
                    cmd_base
                ),
                "Do not inspect production source via inline interpreter scripts in blind mode.",
            ));
        }
    }
    if inline_script_has_write_intent(&lower_seg) {
        if matches!(role, "coder" | "worker") {
            let touches_forbidden = path_like_lits.is_empty()
                || path_like_lits
                    .iter()
                    .any(|p| is_spec_or_test_for_coder(repo_path, cfg, p));
            if touches_forbidden {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_CODER_INLINE_SCRIPT_WRITE",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Inline `{}` write targeting specs/tests or unverified paths is blocked.",
                        role, cmd_base
                    ),
                    "Coder/Worker cannot mutate specs or tests via inline scripts.",
                ));
            }
        }
        if matches!(role, "verifier" | "verifier_blind") {
            let all_test = !path_like_lits.is_empty()
                && path_like_lits
                    .iter()
                    .all(|p| is_test_target_shell_path(repo_path, p));
            if !all_test {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_VERIFIER_INLINE_SCRIPT_WRITE",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Inline `{}` write outside `tests/**` is blocked.",
                        role, cmd_base
                    ),
                    "Verifier may only edit test files.",
                ));
            }
        }
        if matches!(role, "architect" | "planner") {
            let all_arch = !path_like_lits.is_empty()
                && path_like_lits.iter().all(|p| {
                    let sm = classify_state_path(repo_path, cfg, p);
                    let is_spec = sm.as_ref().is_some_and(|m| m.is_spec_doc)
                        || p.to_ascii_lowercase().ends_with(".spec.md");
                    let is_prot = sm.as_ref().is_some_and(|m| m.is_protected_state);
                    matches!(resolve_canonical_repo_path(repo_path, p), ResolvedRepoPath::Inside(ref r) if is_architect_allowed_path(r, is_spec, is_prot))
                });
            if !all_arch {
                return Some(role_block(
                    repo_path,
                    role,
                    cmd,
                    "BASH_ARCHITECT_INLINE_SCRIPT_WRITE",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Inline `{}` write outside Architect allowlist is blocked.",
                        role, cmd_base
                    ),
                    "Architect/Planner may only edit doc/skill files.",
                ));
            }
        }
    }
    None
}

fn check_verifier_blind_reads(
    repo_path: &Path,
    cfg: &RebutConfig,
    cmd: &str,
    cmd_base: &str,
    tokens: &[String],
    seg_idx: usize,
) -> Option<HookOutcome> {
    if cmd_base == "git" {
        let sub_idx = git_subcommand_index(tokens);
        let sub = tokens
            .get(sub_idx)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            sub.as_str(),
            "show" | "diff" | "grep" | "log" | "cat-file" | "blame" | "archive" | "stash"
        ) {
            let path_args: Vec<&String> = tokens[sub_idx.saturating_add(1).min(tokens.len())..]
                .iter()
                .filter(|t| !t.starts_with('-') && *t != "--")
                .collect();
            let all_allowed = !path_args.is_empty()
                && sub != "cat-file"
                && path_args
                    .iter()
                    .all(|p| is_allowed_blind_shell_path(repo_path, cfg, p));
            if !all_allowed {
                return Some(role_block(
                    repo_path,
                    "verifier_blind",
                    cmd,
                    "BASH_BLIND_GIT_INSPECT_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): `git {}` may reveal production source code; only `tests/**` or `docs/specs/**` paths are permitted.",
                        sub
                    ),
                    "Limit git inspection to `tests/**` or `docs/specs/**` in blind Phase A.",
                ));
            }
        }
    }

    let is_read_cmd = matches!(
        cmd_base,
        "cat" | "get-content" | "gc" | "type" | "head" | "tail" | "sed" | "awk" | "gawk" | "less"
            | "more" | "rg" | "grep" | "select-string" | "sls" | "find" | "bat" | "nl" | "tac"
            | "cut" | "sort" | "uniq" | "xxd" | "od" | "hexdump" | "strings" | "jq" | "diff"
            | "cmp"
    );
    if !is_read_cmd {
        return None;
    }

    let is_search_tool = matches!(cmd_base, "rg" | "grep" | "select-string" | "sls" | "find");
    let is_head_or_tail = matches!(cmd_base, "head" | "tail");
    let mut positional_args: Vec<&str> = Vec::new();
    let mut explicit_path_args: Vec<&str> = Vec::new();
    let mut has_explicit_pattern = false;

    enum NextArgKind {
        None,
        Skip,
        SkipIfNumeric,
        ExplicitPath,
    }
    let mut next_kind = NextArgKind::None;

    for t in tokens.iter().skip(1) {
        match next_kind {
            NextArgKind::Skip => {
                next_kind = NextArgKind::None;
                continue;
            }
            NextArgKind::SkipIfNumeric => {
                next_kind = NextArgKind::None;
                let trimmed = t.trim_start_matches(['+', '-']);
                if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
            }
            NextArgKind::ExplicitPath => {
                next_kind = NextArgKind::None;
                explicit_path_args.push(t.as_str());
                continue;
            }
            NextArgKind::None => {}
        }

        if matches!(t.as_str(), ">" | ">>" | "1>" | "1>>" | "2>") {
            next_kind = NextArgKind::Skip;
            continue;
        }
        if t.starts_with('>') {
            continue;
        }

        if t.starts_with('-') {
            let t_l = t.to_ascii_lowercase();
            if let Some(val) = t_l
                .strip_prefix("-path:")
                .or_else(|| t_l.strip_prefix("-path="))
                .or_else(|| t_l.strip_prefix("-literalpath:"))
                .or_else(|| t_l.strip_prefix("-literalpath="))
                .or_else(|| t_l.strip_prefix("--file="))
                .or_else(|| t_l.strip_prefix("-file:"))
                .or_else(|| t_l.strip_prefix("-file="))
            {
                let orig_val = &t[t.len() - val.len()..];
                if !orig_val.is_empty() {
                    explicit_path_args.push(orig_val);
                }
                if t_l.starts_with("--file=") || t_l.starts_with("-file") {
                    has_explicit_pattern = true;
                }
                continue;
            }
            if t.starts_with("-f") && t.len() > 2 && !t_l.starts_with("-file") {
                explicit_path_args.push(&t[2..]);
                has_explicit_pattern = true;
                continue;
            }
            if matches!(
                t_l.as_str(),
                "-path" | "-literalpath" | "-file" | "--file" | "-f"
            ) {
                next_kind = NextArgKind::ExplicitPath;
                if matches!(t_l.as_str(), "-file" | "--file" | "-f") {
                    has_explicit_pattern = true;
                }
                continue;
            }
            if t_l.starts_with("-e=")
                || (t.starts_with("-e") && t.len() > 2)
                || t_l.starts_with("--regexp=")
                || t_l.starts_with("-pattern:")
                || t_l.starts_with("-pattern=")
            {
                has_explicit_pattern = true;
                continue;
            }
            if matches!(t_l.as_str(), "-e" | "--regexp" | "-pattern") {
                has_explicit_pattern = true;
                next_kind = NextArgKind::Skip;
                continue;
            }
            if is_head_or_tail && matches!(t_l.as_str(), "-n" | "-c" | "--lines" | "--bytes") {
                next_kind = NextArgKind::SkipIfNumeric;
                continue;
            }
            if matches!(t_l.as_str(), "-a" | "-b" | "-c" | "-totalcount" | "-tail")
                && !is_head_or_tail
            {
                next_kind = NextArgKind::SkipIfNumeric;
                continue;
            }
            if matches!(t_l.as_str(), "-g" | "--glob" | "-t" | "--type" | "-d") {
                next_kind = NextArgKind::Skip;
            }
            continue;
        }
        positional_args.push(t.as_str());
    }

    let mut path_candidates: Vec<&str> = explicit_path_args;
    if is_search_tool && cmd_base != "find" {
        if has_explicit_pattern {
            path_candidates.extend(positional_args);
        } else if positional_args.len() > 1 {
            path_candidates.extend(positional_args[1..].iter().copied());
        } else if seg_idx == 0 && path_candidates.is_empty() {
            path_candidates.push(".");
        }
    } else if matches!(cmd_base, "sed" | "awk" | "gawk" | "jq") {
        if has_explicit_pattern {
            path_candidates.extend(positional_args);
        } else if positional_args.len() > 1 {
            path_candidates.extend(positional_args[1..].iter().copied());
        }
    } else {
        path_candidates.extend(positional_args);
    }

    for cand in path_candidates {
        if !is_allowed_blind_shell_path(repo_path, cfg, cand) {
            return Some(role_block(
                repo_path,
                "verifier_blind",
                cmd,
                "BASH_BLIND_SOURCE_READ_BLOCK",
                format!(
                    "REBUT ROLE FIREWALL (`verifier_blind`): Shell command `{}` targeting `{}` is blocked in blind verification mode.",
                    cmd_base, cand
                ),
                "Read only `docs/**` or `tests/**`, or call `rebut blind` during Phase A.",
            ));
        }
    }
    None
}

pub(super) fn enforce_bash_role_firewall(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: &str,
    cmd: &str,
) -> Option<HookOutcome> {
    if !matches!(
        role,
        "architect" | "planner" | "coder" | "worker" | "verifier" | "verifier_blind"
    ) {
        return Some(role_block(
            repo_path,
            role,
            cmd,
            "UNKNOWN_AGENT_ROLE_BLOCK",
            format!(
                "REBUT ROLE FIREWALL (`{}`): Unrecognized `REBUT_AGENT_ROLE` blocked fail-closed.",
                role
            ),
            "Set `REBUT_AGENT_ROLE` to a valid role (`architect`, `coder`, `verifier`, `verifier_blind`) or unset it.",
        ));
    }
    let (segments, depth_exceeded) = expand_shell_segments(cmd, 0);
    if depth_exceeded {
        return Some(role_block(
            repo_path,
            role,
            cmd,
            "BASH_ROLE_NESTED_SHELL_BLOCK",
            format!(
                "REBUT ROLE FIREWALL (`{}`): Deeply nested shell wrappers (>3 levels) are blocked (fail-closed).",
                role
            ),
            "Run commands directly without deeply nested shell wrappers.",
        ));
    }

    for (seg_idx, seg) in segments.iter().enumerate() {
        let tokens = split_shell_tokens(seg);
        if tokens.is_empty() {
            continue;
        }
        let cmd_base = normalize_cmd_base(&tokens[0]);

        if cmd_base == "rebut"
            && let Some(b) = check_rebut_cli_role_firewall(repo_path, role, cmd, &tokens)
        {
            return Some(b);
        }
        if let Some(b) = check_python_wrapper_role_firewall(repo_path, role, cmd, &tokens) {
            return Some(b);
        }
        if let Some(b) =
            check_role_inline_and_writes(repo_path, cfg, role, cmd, &cmd_base, &tokens, seg)
        {
            return Some(b);
        }
        if role == "verifier_blind"
            && let Some(b) =
                check_verifier_blind_reads(repo_path, cfg, cmd, &cmd_base, &tokens, seg_idx)
        {
            return Some(b);
        }
    }
    None
}

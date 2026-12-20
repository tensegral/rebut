use super::HookOutcome;
use super::policy::{classify_state_path, is_architect_allowed_path, resolve_hook_rel_path};
use crate::ast_graph::is_test_file_path;
use crate::config::{RebutConfig, normalize_rel_path};
use serde_json::json;
use std::path::Path;

pub(super) fn split_shell_tokens(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = seg.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && let Some(&next) = chars.peek() {
                cur.push(next);
                chars.next();
                continue;
            }
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub(super) fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                cur.push(ch);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            cur.push(ch);
            i += 1;
        } else {
            if ch == '\'' || ch == '"' {
                quote = Some(ch);
                cur.push(ch);
                i += 1;
                continue;
            }
            if ch == ';' || ch == '\n' || ch == '|' {
                segments.push(std::mem::take(&mut cur));
                if ch == '|' && chars.get(i + 1) == Some(&'|') {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if ch == '&' && chars.get(i + 1) == Some(&'&') {
                segments.push(std::mem::take(&mut cur));
                i += 2;
                continue;
            }
            cur.push(ch);
            i += 1;
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    segments
}

pub(super) fn is_allowed_blind_shell_path(repo_path: &Path, cfg: &RebutConfig, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return true;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let Some(rel) = resolve_hook_rel_path(repo_path, cleaned) else {
        return false;
    };
    let lower = rel.to_ascii_lowercase();
    let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
    is_test_file_path(&rel)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
        || lower.starts_with(&specs_prefix)
        || lower == specs_prefix.trim_end_matches('/')
        || lower.starts_with(".agents/skills/")
        || lower == ".agents/skills"
        || lower == "readme.md"
        || lower == "factory.md"
}

pub(super) fn is_test_target_shell_path(repo_path: &Path, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    let norm = resolve_hook_rel_path(repo_path, cleaned)
        .unwrap_or_else(|| normalize_rel_path(cleaned));
    let lower = norm.to_ascii_lowercase();
    is_test_file_path(&norm)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
}

pub(super) fn is_spec_or_test_for_coder(repo_path: &Path, cfg: &RebutConfig, raw_tok: &str) -> bool {
    let cleaned = raw_tok.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let norm = resolve_hook_rel_path(repo_path, cleaned)
        .unwrap_or_else(|| normalize_rel_path(cleaned));
    let lower = norm.to_ascii_lowercase();
    let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
    lower.ends_with(".spec.md")
        || lower.starts_with(&specs_prefix)
        || lower.starts_with("docs/specs/")
        || is_test_target_shell_path(repo_path, cleaned)
}

pub(super) fn extract_shell_redirect_targets(seg: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let tokens = split_shell_tokens(seg);
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" {
            if let Some(next) = tokens.get(i + 1) {
                targets.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = t.strip_prefix(">>").or_else(|| t.strip_prefix('>'))
            && !rest.is_empty()
            && !rest.starts_with('&')
        {
            targets.push(rest.to_string());
        } else if t.eq_ignore_ascii_case("tee") {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                }
            }
        } else if matches!(
            t.to_ascii_lowercase().as_str(),
            "set-content" | "out-file" | "add-content" | "sc"
        ) {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                    break;
                }
            }
        } else if matches!(t.to_ascii_lowercase().as_str(), "cp" | "mv" | "copy" | "move") {
            let non_flags: Vec<&String> = tokens
                .iter()
                .skip(i + 1)
                .filter(|x| !x.starts_with('-'))
                .collect();
            if let Some(last) = non_flags.last() {
                targets.push((*last).clone());
            }
        } else if matches!(t.to_ascii_lowercase().as_str(), "rm" | "del" | "remove-item" | "touch") {
            for next in tokens.iter().skip(i + 1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                }
            }
        } else if t.eq_ignore_ascii_case("sed") && tokens.iter().any(|x| x == "-i" || x.starts_with("-i")) {
            let non_flags: Vec<&String> = tokens
                .iter()
                .skip(i + 1)
                .filter(|x| !x.starts_with('-'))
                .collect();
            if non_flags.len() >= 2 {
                for f in non_flags.into_iter().skip(1) {
                    targets.push(f.clone());
                }
            }
        }
        i += 1;
    }
    targets
}

pub(super) fn enforce_bash_role_firewall(
    repo_path: &Path,
    cfg: &RebutConfig,
    role: &str,
    cmd: &str,
) -> Option<HookOutcome> {
    let block = |reason: String| -> HookOutcome {
        crate::audit::record_audit_event_with_role(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            Some(role),
            None,
            None,
            &reason,
            Some(json!({ "tool": "Bash", "command": cmd })),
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

    let segments = split_shell_segments(cmd);
    for (seg_idx, seg) in segments.iter().enumerate() {
        let tokens = split_shell_tokens(seg);
        if tokens.is_empty() {
            continue;
        }
        let cmd_base = tokens[0]
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&tokens[0])
            .trim_end_matches(".exe")
            .trim_end_matches(".cmd")
            .trim_end_matches(".bat")
            .to_ascii_lowercase();

        // 1. Block forbidden `rebut` CLI governance subcommands
        if cmd_base == "rebut" {
            let sub1 = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let has_allow_breaking = tokens.iter().any(|t| t == "--allow-breaking");
            match role {
                "coder" | "worker" => {
                    if (sub1 == "spec" && sub2 == "upsert")
                        || (sub1 == "test" && sub2 == "unbind")
                        || (sub1 == "doctor" && matches!(sub2.as_str(), "migrate" | "archive"))
                    {
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot invoke `rebut {} {}` via shell.",
                            role, sub1, sub2
                        )));
                    }
                }
                "verifier" => {
                    if (sub1 == "spec" && sub2 == "upsert" && has_allow_breaking)
                        || (sub1 == "doctor" && matches!(sub2.as_str(), "migrate" | "archive"))
                    {
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`verifier`): Verifier cannot invoke `rebut {} {}` via shell.",
                            sub1, sub2
                        )));
                    }
                }
                "verifier_blind"
                    if (sub1 == "spec" && sub2 == "upsert")
                        || (sub1 == "test" && sub2 == "unbind")
                        || (sub1 == "doctor"
                            && matches!(sub2.as_str(), "migrate" | "archive")) =>
                {
                    return Some(block(format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot invoke `rebut {} {}` via shell.",
                        sub1, sub2
                    )));
                }
                _ => {}
            }
        }

        // 2. Check shell writes/mutations per role
        let write_targets = extract_shell_redirect_targets(seg);
        for target in &write_targets {
            if matches!(target.as_str(), "/dev/null" | "NUL" | "nul" | "&1" | "&2") {
                continue;
            }
            match role {
                "verifier_blind" | "verifier" => {
                    if !is_test_target_shell_path(repo_path, target) {
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Verifier may only write test files (`tests/**`).",
                            role, target
                        )));
                    }
                }
                "coder" | "worker" => {
                    if is_spec_or_test_for_coder(repo_path, cfg, target) {
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Coder/Worker cannot modify specs or tests.",
                            role, target
                        )));
                    }
                }
                "architect" | "planner" => {
                    let state_m = classify_state_path(repo_path, cfg, target);
                    let is_spec_doc = state_m.as_ref().is_some_and(|m| m.is_spec_doc)
                        || target.to_ascii_lowercase().ends_with(".spec.md");
                    let is_gov = state_m.as_ref().is_some_and(|m| m.is_governed_state);
                    let rel_disp = resolve_hook_rel_path(repo_path, target)
                        .unwrap_or_else(|| normalize_rel_path(target));
                    if !is_architect_allowed_path(&rel_disp, is_spec_doc, is_gov) {
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked outside Architect allowlist.",
                            role, target
                        )));
                    }
                }
                _ => {}
            }
        }

        // 3. Inline python/node/powershell file mutations or reads
        let is_python_inline = matches!(cmd_base.as_str(), "python" | "python3" | "py")
            && tokens.iter().any(|t| t == "-c");
        if is_python_inline {
            let lower_seg = seg.to_ascii_lowercase();
            let has_file_io = lower_seg.contains("open(")
                || lower_seg.contains("read_text")
                || lower_seg.contains("read_bytes")
                || lower_seg.contains("write_text")
                || lower_seg.contains("write_bytes")
                || lower_seg.contains("os.walk")
                || lower_seg.contains("glob.");
            if role == "verifier_blind" && has_file_io {
                // Only allow if it strictly does not reference production paths or only reads allowed paths
                let touches_allowed_only = (lower_seg.contains("tests/")
                    || lower_seg.contains("docs/specs/"))
                    && !lower_seg.contains("src/")
                    && !lower_seg.contains("app/")
                    && !lower_seg.contains("lib/");
                if !touches_allowed_only {
                    return Some(block(
                        "REBUT ROLE FIREWALL (`verifier_blind`): Inline `python -c` file I/O is blocked in blind verification mode."
                            .to_string(),
                    ));
                }
            }
            if matches!(role, "coder" | "worker")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("tests/")
                    || lower_seg.contains("docs/specs/")
                    || lower_seg.contains(".spec.md"))
            {
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`{}`): Inline `python -c` write to specs/tests is blocked.",
                    role
                )));
            }
            if matches!(role, "verifier")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("src/")
                    || lower_seg.contains("app/")
                    || lower_seg.contains("lib/")
                    || lower_seg.contains(".spec.md"))
            {
                return Some(block(
                    "REBUT ROLE FIREWALL (`verifier`): Inline `python -c` write to production/spec files is blocked."
                        .to_string(),
                ));
            }
            if matches!(role, "architect" | "planner")
                && (lower_seg.contains("write_text")
                    || lower_seg.contains("write_bytes")
                    || lower_seg.contains("'w'")
                    || lower_seg.contains("\"w\""))
                && (lower_seg.contains("src/")
                    || lower_seg.contains("app/")
                    || lower_seg.contains("lib/")
                    || lower_seg.contains("tests/"))
            {
                return Some(block(format!(
                    "REBUT ROLE FIREWALL (`{}`): Inline `python -c` write to production/test files is blocked.",
                    role
                )));
            }
        }

        // 4. Verifier Blind read/search/print firewall
        if role == "verifier_blind" {
            let is_git_inspect = cmd_base == "git"
                && tokens
                    .get(1)
                    .is_some_and(|s| matches!(s.as_str(), "show" | "diff"));
            if is_git_inspect {
                let path_args: Vec<&String> = tokens
                    .iter()
                    .skip(2)
                    .filter(|t| !t.starts_with('-') && *t != "--")
                    .collect();
                let all_allowed = !path_args.is_empty()
                    && path_args
                        .iter()
                        .all(|p| is_allowed_blind_shell_path(repo_path, cfg, p));
                if !all_allowed {
                    return Some(block(format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): `git {}` may reveal production source code; only `tests/**` or `docs/specs/**` paths are permitted.",
                        tokens.get(1).map(String::as_str).unwrap_or("diff")
                    )));
                }
            }

            let is_read_cmd = matches!(
                cmd_base.as_str(),
                "cat"
                    | "get-content"
                    | "gc"
                    | "type"
                    | "head"
                    | "tail"
                    | "sed"
                    | "awk"
                    | "less"
                    | "more"
                    | "rg"
                    | "grep"
                    | "select-string"
                    | "sls"
                    | "find"
                    | "bat"
            );
            if is_read_cmd {
                let is_search_tool =
                    matches!(cmd_base.as_str(), "rg" | "grep" | "select-string" | "sls" | "find");
                let is_head_or_tail = matches!(cmd_base.as_str(), "head" | "tail");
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

                        // Handle embedded path flags: -Path:..., -LiteralPath=..., --file=..., -File:..., -f<path>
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

                        // Next token is ALWAYS a file path (never skipped!)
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

                        // Pattern flags
                        if t_l.starts_with("-e=")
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

                        // Count flags: -n / -c / --lines / --bytes ONLY take numeric arg on head/tail
                        if is_head_or_tail
                            && matches!(t_l.as_str(), "-n" | "-c" | "--lines" | "--bytes")
                        {
                            next_kind = NextArgKind::SkipIfNumeric;
                            continue;
                        }

                        if matches!(t_l.as_str(), "-a" | "-b" | "-c" | "-totalcount" | "-tail")
                            && !is_head_or_tail
                        {
                            next_kind = NextArgKind::SkipIfNumeric;
                            continue;
                        }

                        if matches!(t_l.as_str(), "-g" | "--glob" | "-t" | "--type") {
                            next_kind = NextArgKind::Skip;
                        }
                        continue;
                    }

                    positional_args.push(t.as_str());
                }

                let mut path_candidates: Vec<&str> = explicit_path_args;

                // For search tools (`rg`/`grep`/`sls`), first positional arg is pattern unless it's `find` or `-e`/`-f`/`-Pattern` was passed
                if is_search_tool && cmd_base != "find" {
                    if has_explicit_pattern {
                        path_candidates.extend(positional_args);
                    } else if positional_args.len() > 1 {
                        path_candidates.extend(positional_args[1..].iter().copied());
                    } else if seg_idx == 0 && path_candidates.is_empty() {
                        // Standalone `rg pattern` with no path searches `.` (including src/) -> block!
                        path_candidates.push(".");
                    }
                } else if matches!(cmd_base.as_str(), "sed" | "awk") {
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
                        return Some(block(format!(
                            "REBUT ROLE FIREWALL (`verifier_blind`): Shell command `{}` targeting `{}` is blocked in blind verification mode.",
                            cmd_base, cand
                        )));
                    }
                }
            }
        }
    }

    None
}

pub(super) fn is_raw_test_runner_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    if lower.contains("rebut")
        || lower.contains("verify_runtime_proof")
        || lower.contains("run_arena")
        || lower.contains("selftest")
    {
        return false;
    }

    for seg in lower.split([';', '|', '&', '\n']) {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        for (i, tok) in tokens.iter().enumerate() {
            let base = tok
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(tok)
                .trim_end_matches(".exe")
                .trim_end_matches(".cmd")
                .trim_end_matches(".bat");
            if matches!(base, "pytest" | "py.test" | "vitest" | "jest") {
                return true;
            }
            if matches!(base, "cargo" | "go" | "dotnet" | "mvn" | "gradle" | "gradlew")
                && tokens.get(i + 1) == Some(&"test")
            {
                return true;
            }
            if matches!(base, "node" | "tsx")
                && tokens[i + 1..].contains(&"--test")
            {
                return true;
            }
            if matches!(base, "python" | "python3" | "py")
                && tokens.get(i + 1) == Some(&"-m")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "unittest"))
            {
                return true;
            }
            if base == "uv"
                && tokens.get(i + 1) == Some(&"run")
                && tokens
                    .get(i + 2)
                    .is_some_and(|m| matches!(*m, "pytest" | "py.test"))
            {
                return true;
            }
        }
    }
    false
}


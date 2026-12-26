use super::HookOutcome;
use super::policy::{
    ResolvedRepoPath, classify_state_path, is_architect_allowed_path,
    is_protected_governance_path, resolve_canonical_repo_path,
};
use crate::ast_graph::is_test_file_path;
use crate::config::{RebutConfig, normalize_rel_path};
use std::path::Path;

pub(super) fn split_shell_tokens_with_offsets(seg: &str) -> Vec<(String, usize)> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_start: Option<usize> = None;
    let mut quote: Option<char> = None;
    let mut chars = seg.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\'
                && q == '"'
                && let Some(&(_, next)) = chars.peek()
            {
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
            if cur_start.is_none() {
                cur_start = Some(idx);
            }
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if let Some(st) = cur_start.take() {
                tokens.push((std::mem::take(&mut cur), st));
            }
        } else {
            if cur_start.is_none() {
                cur_start = Some(idx);
            }
            cur.push(ch);
        }
    }
    if let Some(st) = cur_start.take() {
        tokens.push((cur, st));
    }
    tokens
}

pub(super) fn split_shell_tokens(seg: &str) -> Vec<String> {
    split_shell_tokens_with_offsets(seg)
        .into_iter()
        .map(|(t, _)| t)
        .collect()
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
            if ch == '&' {
                if chars.get(i + 1) == Some(&'&') {
                    segments.push(std::mem::take(&mut cur));
                    i += 2;
                    continue;
                }
                let prev_is_redir = i > 0 && matches!(chars[i - 1], '>' | '<');
                let next_is_redir = chars.get(i + 1).is_some_and(|c| matches!(*c, '>' | '<'));
                if !prev_is_redir && !next_is_redir {
                    segments.push(std::mem::take(&mut cur));
                    i += 1;
                    continue;
                }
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

/// Extracts `$(...)` and backtick command substitutions while properly tracking single vs double
/// quotes (so apostrophes inside `"it's $(rm rebut.toml)"` do NOT hide substitutions!).
fn extract_command_substitutions(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
                i += 1;
                continue;
            }
            Some('"') => {
                if ch == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    quote = None;
                    i += 1;
                    continue;
                }
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                i += 1;
                continue;
            }
            _ => {}
        }

        // Inside double quotes OR unquoted: `$()` and `` `...` `` ARE expanded by shells!
        if ch == '$' && chars.get(i + 1) == Some(&'(') {
            let start = i + 2;
            let mut depth = 1i32;
            let mut j = start;
            let mut q: Option<char> = None;
            while j < chars.len() && depth > 0 {
                let c = chars[j];
                if let Some(qc) = q {
                    if c == '\\' && qc == '"' && j + 1 < chars.len() {
                        j += 2;
                        continue;
                    }
                    if c == qc {
                        q = None;
                    }
                } else if c == '\'' || c == '"' {
                    q = Some(c);
                } else if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth -= 1;
                    if depth == 0 {
                        let inner: String = chars[start..j].iter().collect();
                        if !inner.trim().is_empty() {
                            out.push(inner);
                        }
                        break;
                    }
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        if ch == '`' {
            let start = i + 1;
            let mut j = start;
            while j < chars.len() && chars[j] != '`' {
                if chars[j] == '\\' && j + 1 < chars.len() {
                    j += 2;
                    continue;
                }
                j += 1;
            }
            if j < chars.len() {
                let inner: String = chars[start..j].iter().collect();
                if !inner.trim().is_empty() {
                    out.push(inner);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn normalize_cmd_base(tok: &str) -> String {
    tok.rsplit(['/', '\\'])
        .next()
        .unwrap_or(tok)
        .trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .trim_end_matches(".bat")
        .to_ascii_lowercase()
}

fn is_python_executable(base: &str) -> bool {
    base == "py" || base == "python" || base.starts_with("python3") || base.starts_with("python2")
}

/// Expands shell command into flat segments, unwrapping `;`/`|`/`&&`/`||`/`&`, `$(...)`,
/// backticks, `env`, `command`/`exec`/`nohup`/`time`/`timeout`/`xargs`, and `bash -c`/`sh -c`/`cmd /c`/`pwsh -Command`.
/// Returns `(segments, depth_exceeded)` so callers FAIL-CLOSED when nesting exceeds limit!
pub(super) fn expand_shell_segments(cmd: &str, depth: usize) -> (Vec<String>, bool) {
    if depth >= 4 {
        return (Vec::new(), true);
    }
    let mut expanded = Vec::new();
    let mut exceeded = false;
    for seg in split_shell_segments(cmd) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        expanded.push(trimmed.to_string());

        for sub in extract_command_substitutions(trimmed) {
            let (s_segs, s_exc) = expand_shell_segments(&sub, depth + 1);
            expanded.extend(s_segs);
            exceeded |= s_exc;
        }

        let tok_pairs = split_shell_tokens_with_offsets(trimmed);
        if tok_pairs.is_empty() {
            continue;
        }
        let tokens: Vec<String> = tok_pairs.iter().map(|(t, _)| t.clone()).collect();
        let raw_slice_from = |idx: usize| -> &str {
            tok_pairs
                .get(idx)
                .map(|(_, off)| &trimmed[*off..])
                .unwrap_or("")
        };

        let base = normalize_cmd_base(&tokens[0]);

        // Unwrap `env [flags] [VAR=VAL ...] <inner>` (preserving original quoting via raw byte slice!)
        if base == "env" {
            let mut idx = 1usize;
            while idx < tokens.len() {
                let t = &tokens[idx];
                if matches!(t.as_str(), "-S" | "--split-string") {
                    if let Some(split_arg) = tokens.get(idx + 1) {
                        let (s_segs, s_exc) = expand_shell_segments(split_arg, depth + 1);
                        expanded.extend(s_segs);
                        exceeded |= s_exc;
                    }
                    idx += 2;
                    continue;
                }
                if let Some(split_arg) = t
                    .strip_prefix("--split-string=")
                    .or_else(|| t.strip_prefix("-S"))
                    && !split_arg.is_empty()
                {
                    let (s_segs, s_exc) = expand_shell_segments(split_arg, depth + 1);
                    expanded.extend(s_segs);
                    exceeded |= s_exc;
                    idx += 1;
                    continue;
                }
                if matches!(t.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                    idx += 2;
                    continue;
                }
                if t.starts_with('-') || t.contains('=') {
                    idx += 1;
                    continue;
                }
                break;
            }
            if idx < tokens.len() {
                let inner = raw_slice_from(idx);
                let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                expanded.extend(s_segs);
                exceeded |= s_exc;
                continue;
            }
        } else if tokens[0].contains('=') && !tokens[0].starts_with('-') && tokens.len() > 1 {
            let mut idx = 0usize;
            while idx < tokens.len() && tokens[idx].contains('=') && !tokens[idx].starts_with('-') {
                idx += 1;
            }
            if idx < tokens.len() {
                let inner = raw_slice_from(idx);
                let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                expanded.extend(s_segs);
                exceeded |= s_exc;
            }
        }

        // Unwrap prefix wrappers: `command`, `exec`, `nohup`, `time`, `timeout <dur>`, `xargs [flags]`
        if matches!(base.as_str(), "command" | "exec" | "nohup" | "time") {
            let mut idx = 1usize;
            while idx < tokens.len() && tokens[idx].starts_with('-') {
                idx += 1;
            }
            if idx < tokens.len() {
                let inner = raw_slice_from(idx);
                let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                expanded.extend(s_segs);
                exceeded |= s_exc;
                continue;
            }
        } else if base == "timeout" {
            let mut idx = 1usize;
            while idx < tokens.len() {
                let t = &tokens[idx];
                if matches!(t.as_str(), "-k" | "-s" | "--kill-after" | "--signal") {
                    idx += 2;
                    continue;
                }
                if t.starts_with('-') {
                    idx += 1;
                    continue;
                }
                // Skip duration positional arg
                idx += 1;
                break;
            }
            if idx < tokens.len() {
                let inner = raw_slice_from(idx);
                let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                expanded.extend(s_segs);
                exceeded |= s_exc;
                continue;
            }
        } else if base == "xargs" {
            let mut idx = 1usize;
            while idx < tokens.len() {
                let t = &tokens[idx];
                if matches!(t.as_str(), "-I" | "-n" | "-P" | "-L" | "-d" | "-a" | "-s") {
                    idx += 2;
                    continue;
                }
                if t.starts_with('-') {
                    idx += 1;
                    continue;
                }
                break;
            }
            if idx < tokens.len() {
                let inner = raw_slice_from(idx);
                let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                expanded.extend(s_segs);
                exceeded |= s_exc;
                continue;
            }
        }

        // Unwrap `bash -c`, `sh -c`, `zsh -c`, `dash -c`, `ksh -c`
        if matches!(base.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
            for (i, t) in tokens.iter().enumerate().skip(1) {
                if (t == "-c" || (t.starts_with('-') && !t.starts_with("--") && t.contains('c')))
                    && let Some(inner) = tokens.get(i + 1)
                {
                    let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                    expanded.extend(s_segs);
                    exceeded |= s_exc;
                    break;
                }
            }
        }
        // Unwrap `cmd /c ...` or `cmd /k ...`
        if base == "cmd" {
            for (i, t) in tokens.iter().enumerate().skip(1) {
                if t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k") {
                    if i + 2 == tokens.len() {
                        // Single command-string argument (e.g. `cmd /c "del rebut.toml"`): unwrap outer quotes
                        let (s_segs, s_exc) = expand_shell_segments(&tokens[i + 1], depth + 1);
                        expanded.extend(s_segs);
                        exceeded |= s_exc;
                    } else if i + 1 < tokens.len() {
                        // Multi-token command (e.g. `cmd /c bash -c "rm rebut.toml"`): preserve inner quotes
                        let inner = raw_slice_from(i + 1);
                        let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                        expanded.extend(s_segs);
                        exceeded |= s_exc;
                    }
                    break;
                }
            }
        }
        // Unwrap `pwsh -c ...` / `powershell -Command ...`
        if matches!(base.as_str(), "pwsh" | "powershell") {
            for (i, t) in tokens.iter().enumerate().skip(1) {
                let tl = t.to_ascii_lowercase();
                if matches!(tl.as_str(), "-c" | "-command" | "/c") {
                    if i + 2 == tokens.len() {
                        let (s_segs, s_exc) = expand_shell_segments(&tokens[i + 1], depth + 1);
                        expanded.extend(s_segs);
                        exceeded |= s_exc;
                    } else if i + 1 < tokens.len() {
                        let inner = raw_slice_from(i + 1);
                        let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                        expanded.extend(s_segs);
                        exceeded |= s_exc;
                    }
                    break;
                }
            }
        }
    }
    (expanded, exceeded)
}

/// Skips global `rebut` flags (`-v`, `--verbose`, `--keep-sandbox`) and returns index of subcommand.
fn rebut_subcommand_index(tokens: &[String]) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-v" | "--verbose" | "--keep-sandbox") {
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    i
}

/// Skips global `git` flags (`-C <dir>`, `-c <k=v>`, `--git-dir <d>`, `--work-tree <d>`, `--no-pager`, etc.)
/// and returns index of git subcommand.
fn git_subcommand_index(tokens: &[String]) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    i
}

pub(super) fn is_allowed_blind_shell_path(
    repo_path: &Path,
    cfg: &RebutConfig,
    raw_tok: &str,
) -> bool {
    let cleaned = raw_tok
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return true;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let rel = match resolve_canonical_repo_path(repo_path, cleaned) {
        ResolvedRepoPath::Inside(r) if r != "." => r,
        _ => return false,
    };
    let lower = rel.to_ascii_lowercase();
    let specs_prefix = format!(
        "{}/",
        normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/')
    );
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
    let cleaned = raw_tok
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    let norm = match resolve_canonical_repo_path(repo_path, cleaned) {
        ResolvedRepoPath::Inside(r) if r != "." => r,
        _ => return false,
    };
    let lower = norm.to_ascii_lowercase();
    is_test_file_path(&norm)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
}

pub(super) fn is_spec_or_test_for_coder(
    repo_path: &Path,
    cfg: &RebutConfig,
    raw_tok: &str,
) -> bool {
    let cleaned = raw_tok
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if cleaned.is_empty() {
        return false;
    }
    if classify_state_path(repo_path, cfg, cleaned).is_some() {
        return true;
    }
    let norm = match resolve_canonical_repo_path(repo_path, cleaned) {
        ResolvedRepoPath::Inside(r) => r,
        ResolvedRepoPath::Outside(_) | ResolvedRepoPath::Unresolvable(_) => return true,
    };
    let lower = norm.to_ascii_lowercase();
    let specs_prefix = format!(
        "{}/",
        normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/')
    );
    lower.ends_with(".spec.md")
        || lower.starts_with(&specs_prefix)
        || lower.starts_with("docs/specs/")
        || is_protected_governance_path(cfg, &norm)
        || is_test_target_shell_path(repo_path, cleaned)
}

fn collect_ps_paths(tokens: &[String], start_idx: usize, all_positional: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = start_idx;
    let mut expect_path = false;
    let mut expect_skip = false;
    while i < tokens.len() {
        let t = &tokens[i];
        let tl = t.to_ascii_lowercase();
        if expect_path {
            out.push(t.clone());
            expect_path = false;
            i += 1;
            continue;
        }
        if expect_skip {
            expect_skip = false;
            i += 1;
            continue;
        }
        if let Some(val) = tl
            .strip_prefix("-path:")
            .or_else(|| tl.strip_prefix("-path="))
            .or_else(|| tl.strip_prefix("-literalpath:"))
            .or_else(|| tl.strip_prefix("-literalpath="))
            .or_else(|| tl.strip_prefix("-destination:"))
            .or_else(|| tl.strip_prefix("-destination="))
        {
            let orig = &t[t.len() - val.len()..];
            if !orig.is_empty() {
                out.push(orig.to_string());
            }
            i += 1;
            continue;
        }
        if matches!(tl.as_str(), "-path" | "-literalpath" | "-destination") {
            expect_path = true;
            i += 1;
            continue;
        }
        if matches!(tl.as_str(), "-value" | "-encoding" | "-newname") {
            expect_skip = true;
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(t.clone());
        if !all_positional {
            break;
        }
        i += 1;
    }
    out
}

fn collect_copy_like_destinations(tokens: &[String], start_idx: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut explicit_dests = Vec::new();
    let mut positional = Vec::new();
    let mut i = start_idx;
    while i < tokens.len() {
        let t = &tokens[i];
        let tl = t.to_ascii_lowercase();
        if matches!(tl.as_str(), "-t" | "--target-directory" | "-destination") {
            if let Some(next) = tokens.get(i + 1) {
                explicit_dests.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = tl
            .strip_prefix("--target-directory=")
            .or_else(|| tl.strip_prefix("-destination:"))
            .or_else(|| tl.strip_prefix("-destination="))
        {
            let orig = &t[t.len() - val.len()..];
            if !orig.is_empty() {
                explicit_dests.push(orig.to_string());
            }
            i += 1;
            continue;
        } else if matches!(tl.as_str(), "-path" | "-literalpath") {
            if let Some(next) = tokens.get(i + 1) {
                positional.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = tl
            .strip_prefix("-path:")
            .or_else(|| tl.strip_prefix("-path="))
            .or_else(|| tl.strip_prefix("-literalpath:"))
            .or_else(|| tl.strip_prefix("-literalpath="))
        {
            let orig = &t[t.len() - val.len()..];
            if !orig.is_empty() {
                positional.push(orig.to_string());
            }
            i += 1;
            continue;
        } else if t.starts_with('-') {
            i += 1;
            continue;
        } else {
            positional.push(t.clone());
        }
        i += 1;
    }

    if !explicit_dests.is_empty() {
        for d in &explicit_dests {
            out.push(d.clone());
            // If copying `src/rebut.toml` into directory `.` or `docs/specs`, synthesize `dest/basename(src)`!
            for src in &positional {
                if let Some(name) = Path::new(src).file_name().and_then(|s| s.to_str()) {
                    let joined = if d == "." || d == "./" {
                        name.to_string()
                    } else {
                        format!("{}/{}", d.trim_end_matches(['/', '\\']), name)
                    };
                    out.push(joined);
                }
            }
        }
    } else if positional.len() >= 2 {
        let dest = positional.last().cloned().unwrap_or_default();
        out.push(dest.clone());
        // Synthesize `dest/basename(src)` in case dest is a directory like `.` or `.claude`
        for src in &positional[..positional.len() - 1] {
            if let Some(name) = Path::new(src).file_name().and_then(|s| s.to_str()) {
                let joined = if dest == "." || dest == "./" {
                    name.to_string()
                } else {
                    format!("{}/{}", dest.trim_end_matches(['/', '\\']), name)
                };
                out.push(joined);
            }
        }
    } else if let Some(only) = positional.first() {
        out.push(only.clone());
    }
    out
}

/// Returns `(is_e_flag, takes_next_arg)` for Perl `-e` / `-E` (both separate and attached `-e'...'` / `-pe'...'`).
fn classify_perl_e_flag(tok: &str) -> (bool, bool) {
    if matches!(tok, "-e" | "-E") {
        return (true, true);
    }
    if (tok.starts_with("-e") || tok.starts_with("-E")) && tok.len() > 2 {
        return (true, false);
    }
    if tok.starts_with('-')
        && !tok.starts_with("--")
        && !tok.starts_with("-i")
        && !tok.starts_with("-I")
        && !tok.starts_with("-M")
        && !tok.starts_with("-m")
        && !tok.starts_with("-F")
        && !tok.starts_with("-C")
        && !tok.starts_with("-x")
    {
        if tok.ends_with('e') || tok.ends_with('E') {
            return (true, true);
        }
        if let Some(pos) = tok[1..].find(['e', 'E']) {
            let prefix = &tok[1..1 + pos];
            if !prefix.is_empty()
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, 'p' | 'n' | 'a' | 'l' | 'w' | 's' | 'i'))
            {
                return (true, false);
            }
        }
    }
    (false, false)
}

fn is_perl_e_flag(tok: &str) -> bool {
    classify_perl_e_flag(tok).0
}

/// Extracts output target for short flag `flag_ch` (e.g. `curl -o`/`-sLo`/`-orebut.toml`, `wget -O`/`-qO`/`-Orebut.toml`),
/// allowing only known boolean short flags before `flag_ch` so `-dfoo`/`-Hfoo`/`-Xpost` never false-positive.
fn extract_short_flag_arg(
    tokens: &[String],
    idx: usize,
    flag_ch: char,
    allowed_prefix_flags: &str,
) -> Option<(String, usize)> {
    let tok = tokens.get(idx)?;
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return None;
    }
    let body = &tok[1..];
    let pos = body.find(flag_ch)?;
    let prefix = &body[..pos];
    if !prefix.chars().all(|c| allowed_prefix_flags.contains(c)) {
        return None;
    }
    let rest = &body[pos + flag_ch.len_utf8()..];
    if !rest.is_empty() {
        Some((rest.to_string(), 1))
    } else {
        tokens.get(idx + 1).map(|next| (next.clone(), 2))
    }
}

pub(super) fn extract_shell_redirect_targets(seg: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let tokens = split_shell_tokens(seg);
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        let base = normalize_cmd_base(t);

        if matches!(t.as_str(), ">" | ">>" | "1>" | "1>>" | "2>" | "&>" | "&>>") {
            if let Some(next) = tokens.get(i + 1) {
                targets.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = t
            .strip_prefix(">>")
            .or_else(|| t.strip_prefix("1>>"))
            .or_else(|| t.strip_prefix("1>"))
            .or_else(|| t.strip_prefix("2>"))
            .or_else(|| t.strip_prefix("&>>"))
            .or_else(|| t.strip_prefix("&>"))
            .or_else(|| t.strip_prefix('>'))
            && !rest.is_empty()
            && !rest.starts_with('&')
        {
            targets.push(rest.to_string());
        } else if i == 0 {
            match base.as_str() {
                "tee" => {
                    for next in tokens.iter().skip(1) {
                        if !next.starts_with('-') {
                            targets.push(next.clone());
                        }
                    }
                }
                "set-content" | "out-file" | "add-content" | "clear-content" | "sc" | "clc"
                | "new-item" | "ni" => {
                    targets.extend(collect_ps_paths(&tokens, 1, false));
                }
                "remove-item" | "ri" | "rm" | "del" | "erase" | "unlink" | "touch" | "chmod"
                | "attrib" => {
                    targets.extend(collect_ps_paths(&tokens, 1, true));
                }
                "mv" | "move" | "move-item" | "mi" | "rename-item" | "rni" | "ren" => {
                    targets.extend(collect_ps_paths(&tokens, 1, true));
                    targets.extend(collect_copy_like_destinations(&tokens, 1));
                }
                "cp" | "copy" | "copy-item" | "cpi" | "ln" | "install" | "rsync" => {
                    targets.extend(collect_copy_like_destinations(&tokens, 1));
                }
                "curl" => {
                    let mut j = 1usize;
                    while j < tokens.len() {
                        if tokens[j] == "--output"
                            && let Some(next) = tokens.get(j + 1)
                        {
                            targets.push(next.clone());
                            j += 2;
                            continue;
                        }
                        if let Some(v) = tokens[j].strip_prefix("--output=") {
                            targets.push(v.to_string());
                            j += 1;
                            continue;
                        }
                        if let Some((out_path, adv)) =
                            extract_short_flag_arg(&tokens, j, 'o', "sSLfkiIvq46gGlNRZ")
                        {
                            targets.push(out_path);
                            j += adv;
                            continue;
                        }
                        j += 1;
                    }
                }
                "wget" => {
                    let mut j = 1usize;
                    while j < tokens.len() {
                        if tokens[j] == "--output-document"
                            && let Some(next) = tokens.get(j + 1)
                        {
                            targets.push(next.clone());
                            j += 2;
                            continue;
                        }
                        if let Some(v) = tokens[j].strip_prefix("--output-document=") {
                            targets.push(v.to_string());
                            j += 1;
                            continue;
                        }
                        if let Some((out_path, adv)) =
                            extract_short_flag_arg(&tokens, j, 'O', "qvncNrpkSd46")
                        {
                            targets.push(out_path);
                            j += adv;
                            continue;
                        }
                        j += 1;
                    }
                }
                "awk" | "gawk"
                    if tokens.iter().skip(1).any(|x| x == "-i" || x == "inplace") =>
                {
                    let mut skip_next = false;
                    let mut pos = Vec::new();
                    for tok in tokens.iter().skip(1) {
                        if skip_next {
                            skip_next = false;
                            continue;
                        }
                        if matches!(tok.as_str(), "-i" | "-F" | "-v" | "-f") {
                            skip_next = true;
                            continue;
                        }
                        if tok.starts_with('-') {
                            continue;
                        }
                        pos.push(tok.clone());
                    }
                    for f in pos.into_iter().skip(1) {
                        targets.push(f);
                    }
                }
                "sed" if tokens
                    .iter()
                    .skip(1)
                    .any(|x| x == "-i" || x.starts_with("-i") || x.starts_with("--in-place")) =>
                {
                    let mut has_explicit_expr = false;
                    let mut pos = Vec::new();
                    let mut skip_next = false;
                    for tok in tokens.iter().skip(1) {
                        if skip_next {
                            skip_next = false;
                            continue;
                        }
                        if matches!(tok.as_str(), "-e" | "-f" | "--expression" | "--file") {
                            has_explicit_expr = true;
                            skip_next = true;
                            continue;
                        }
                        if tok.starts_with("-e")
                            || tok.starts_with("-f")
                            || tok.starts_with("--expression=")
                            || tok.starts_with("--file=")
                        {
                            has_explicit_expr = true;
                            continue;
                        }
                        if tok.starts_with('-') {
                            continue;
                        }
                        pos.push(tok.clone());
                    }
                    let skip_first = usize::from(!has_explicit_expr);
                    for f in pos.into_iter().skip(skip_first) {
                        targets.push(f);
                    }
                }
                "perl"
                    if tokens.iter().skip(1).any(|x| {
                        x == "-i"
                            || x.starts_with("-i")
                            || (x.starts_with('-')
                                && !x.starts_with("--")
                                && !x.starts_with("-I")
                                && !x.starts_with("-M")
                                && x.contains('i'))
                    }) =>
                {
                    let mut has_e = false;
                    let mut skip_next = false;
                    let mut pos = Vec::new();
                    for tok in tokens.iter().skip(1) {
                        if skip_next {
                            skip_next = false;
                            continue;
                        }
                        let (is_e, takes_next) = classify_perl_e_flag(tok);
                        if is_e {
                            has_e = true;
                            skip_next = takes_next;
                            continue;
                        }
                        if tok.starts_with('-') {
                            continue;
                        }
                        pos.push(tok.clone());
                    }
                    let skip_first = usize::from(!has_e);
                    for f in pos.into_iter().skip(skip_first) {
                        targets.push(f);
                    }
                }
                "truncate" => {
                    let mut skip_next = false;
                    for tok in tokens.iter().skip(1) {
                        if skip_next {
                            skip_next = false;
                            continue;
                        }
                        if matches!(tok.as_str(), "-s" | "--size" | "-r" | "--reference") {
                            skip_next = true;
                            continue;
                        }
                        if tok.starts_with('-') {
                            continue;
                        }
                        targets.push(tok.clone());
                    }
                }
                "dd" => {
                    for tok in tokens.iter().skip(1) {
                        if let Some(of) = tok.strip_prefix("of=")
                            && !of.is_empty()
                        {
                            targets.push(of.to_string());
                        }
                    }
                }
                "git" => {
                    let sub_idx = git_subcommand_index(&tokens);
                    let sub = tokens
                        .get(sub_idx)
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    let rest = &tokens[sub_idx.saturating_add(1).min(tokens.len())..];
                    match sub.as_str() {
                        "rm" | "mv" => {
                            for tok in rest {
                                if !tok.starts_with('-') && tok != "--" {
                                    targets.push(tok.clone());
                                }
                            }
                        }
                        "checkout" => {
                            if let Some(dd_pos) = rest.iter().position(|t| t == "--") {
                                for tok in &rest[dd_pos + 1..] {
                                    if !tok.is_empty() {
                                        targets.push(tok.clone());
                                    }
                                }
                            } else {
                                // `git checkout HEAD tests/test_calc.py` (without `--`) also overwrites path args!
                                let pos: Vec<&String> =
                                    rest.iter().filter(|t| !t.starts_with('-')).collect();
                                if pos.len() >= 2 {
                                    for tok in pos.into_iter().skip(1) {
                                        targets.push(tok.clone());
                                    }
                                }
                            }
                        }
                        "restore" => {
                            let mut skip_next = false;
                            for tok in rest {
                                if skip_next {
                                    skip_next = false;
                                    continue;
                                }
                                if matches!(tok.as_str(), "-s" | "--source") {
                                    skip_next = true;
                                    continue;
                                }
                                if tok.starts_with('-') || tok == "--" {
                                    continue;
                                }
                                targets.push(tok.clone());
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    targets
}

const PROTECTED_GOV_KEYWORDS: &[&str] = &[
    "rebut.toml",
    ".claude/settings",
    ".cursor/hooks.json",
    ".cursor/rules",
    ".git/hooks",
    "rebut-gate.yml",
    "rebut-gate.yaml",
    "test_graph.json",
    ".snapshots",
    ".rebut/",
    ".rebut\\",
];

fn inline_script_mentions_protected_governance(lower_seg: &str) -> Option<&'static str> {
    let norm = lower_seg.replace('\\', "/");
    PROTECTED_GOV_KEYWORDS
        .iter()
        .copied()
        .find(|kw| norm.contains(&kw.replace('\\', "/")))
}

fn inline_script_has_write_intent(lower_seg: &str) -> bool {
    [
        "write_text",
        "write_bytes",
        "writefilesync",
        "writefile(",
        "writesync",
        "createwritestream",
        "copyfilesync",
        "copyfile(",
        "appendfilesync",
        "unlinksync",
        "rmsync",
        "renamesync",
        "fs.promises",
        "fs.rm",
        "fs.unlink",
        "writetextfile",
        "bun.write",
        "truncate",
        "os.remove",
        "os.unlink",
        "os.replace",
        "os.rename",
        "shutil.rmtree",
        "shutil.move",
        "shutil.copy",
        "path.unlink",
        ".unlink(",
        "'w'",
        "\"w\"",
        "'w+'",
        "\"w+\"",
        "'r+'",
        "\"r+\"",
        "'a'",
        "\"a\"",
        "'a+'",
        "\"a+\"",
        "'x'",
        "\"x\"",
        "'wb'",
        "\"wb\"",
        "'wb+'",
        "\"wb+\"",
        "'rb+'",
        "\"rb+\"",
        "'r+b'",
        "\"r+b\"",
        "'w+b'",
        "\"w+b\"",
        "'a+b'",
        "\"a+b\"",
        "'ab'",
        "\"ab\"",
        "'ab+'",
        "\"ab+\"",
        "'xb'",
        "\"xb\"",
        "'wt'",
        "\"wt\"",
        "'wt+'",
        "\"wt+\"",
        "'w+t'",
        "\"w+t\"",
        "'at'",
        "\"at\"",
        "'at+'",
        "\"at+\"",
        "'a+t'",
        "\"a+t\"",
        "'r+t'",
        "\"r+t\"",
        "'rt+'",
        "\"rt+\"",
        "'xt'",
        "\"xt\"",
        "mode=",
        "writealltext",
        "writeallbytes",
        "writealllines",
        "[io.file]::",
        "file]::delete",
        "set-content",
        "clear-content",
        "remove-item",
        "move-item",
        "out-file",
        "add-content",
    ]
    .iter()
    .any(|kw| lower_seg.contains(kw))
}

fn inline_script_mentions_registered_test(repo_path: &Path, lower_seg: &str) -> Option<String> {
    let norm_seg = lower_seg.replace('\\', "/");
    let store = crate::test_graph::load_test_graph_store(repo_path);
    for tb in &store.bindings {
        let tf = normalize_rel_path(&tb.test_file).to_ascii_lowercase();
        if !tf.is_empty() && norm_seg.contains(&tf) {
            return Some(tb.test_file.clone());
        }
    }
    None
}

fn extract_inline_script_body(cmd_base: &str, tokens: &[String]) -> String {
    let mut parts = Vec::new();
    let mut i = 1usize;
    while i < tokens.len() {
        let t = &tokens[i];
        let tl = t.to_ascii_lowercase();
        if cmd_base.starts_with("python") || cmd_base == "py" {
            if t == "-c" {
                if let Some(arg) = tokens.get(i + 1) {
                    parts.push(arg.clone());
                }
                i += 2;
                continue;
            }
            if let Some(rest) = t.strip_prefix("-c")
                && !rest.is_empty()
            {
                parts.push(rest.to_string());
                i += 1;
                continue;
            }
        } else if matches!(cmd_base, "node" | "deno" | "bun" | "ruby" | "perl" | "php") {
            let (is_perl_e, takes_next) = if cmd_base == "perl" {
                classify_perl_e_flag(t)
            } else {
                (false, false)
            };
            if is_perl_e {
                if takes_next {
                    if let Some(arg) = tokens.get(i + 1) {
                        parts.push(arg.clone());
                    }
                    i += 2;
                } else {
                    parts.push(t.clone());
                    i += 1;
                }
                continue;
            }
            if matches!(tl.as_str(), "-e" | "--eval" | "-p" | "-r") {
                if let Some(arg) = tokens.get(i + 1) {
                    parts.push(arg.clone());
                }
                i += 2;
                continue;
            }
            if let Some(rest) = t.strip_prefix("--eval=")
                && !rest.is_empty()
            {
                parts.push(rest.to_string());
                i += 1;
                continue;
            }
            if !t.starts_with("--")
                && let Some(rest) = t.strip_prefix("-e").or_else(|| t.strip_prefix("-p"))
                && !rest.is_empty()
            {
                parts.push(rest.to_string());
                i += 1;
                continue;
            }
        } else if matches!(cmd_base, "pwsh" | "powershell")
            && matches!(tl.as_str(), "-c" | "-command" | "/c")
            && i + 1 < tokens.len()
        {
            parts.push(tokens[i + 1..].join(" "));
            break;
        }
        i += 1;
    }
    if parts.is_empty() && tokens.len() > 1 {
        tokens[1..].join(" ")
    } else {
        parts.join("\n")
    }
}

fn extract_quoted_literals(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' || c == '"' || c == '`' {
            let q = c;
            i += 1;
            let mut cur = String::new();
            while i < chars.len() && chars[i] != q {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    cur.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                cur.push(chars[i]);
                i += 1;
            }
            if !cur.is_empty() {
                out.push(cur);
            }
        }
        i += 1;
    }
    out
}

fn detect_rebut_python_wrapper(tokens: &[String]) -> Option<(String, Vec<String>)> {
    if tokens.is_empty() {
        return None;
    }
    // Direct invocation `./skills/rebut/scripts/install_skill.py ...`
    let first_norm = tokens[0].replace('\\', "/").to_ascii_lowercase();
    if first_norm.contains("skills/rebut/scripts/") && first_norm.ends_with(".py") {
        let script = first_norm
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_end_matches(".py")
            .to_string();
        return Some((script, tokens[1..].to_vec()));
    }
    if tokens.len() < 2 {
        return None;
    }
    let base = normalize_cmd_base(&tokens[0]);
    if !(is_python_executable(&base) || base == "uv") {
        return None;
    }
    for (idx, tok) in tokens.iter().enumerate().skip(1) {
        let norm = tok.replace('\\', "/").to_ascii_lowercase();
        if norm.contains("skills/rebut/scripts/") && norm.ends_with(".py") {
            let script = norm
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim_end_matches(".py")
                .to_string();
            return Some((script, tokens[idx + 1..].to_vec()));
        }
    }
    None
}

/// Always-on shell guard enforced for EVERY agent session, INCLUDING single-agent mode (`agent_role == None`).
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
            "REBUT GOVERNANCE GUARD: Deeply nested shell wrappers (>3 levels) are blocked (fail-closed).".to_string(),
            "Run plain commands directly without deeply nested shell/env wrappers.",
        ));
    }

    for seg in &segments {
        let tokens = split_shell_tokens(seg);
        if tokens.is_empty() {
            continue;
        }
        let cmd_base = normalize_cmd_base(&tokens[0]);

        // 0. Block role spoofing via `REBUT_AGENT_ROLE=...` when a role is already set
        if role.is_some()
            && tokens
                .iter()
                .any(|t| t.to_ascii_uppercase().starts_with("REBUT_AGENT_ROLE="))
        {
            return Some(HookOutcome::block(
                repo_path,
                "ROLE_ENV_SPOOF_BLOCK",
                "ROLE_FIREWALL_VIOLATION",
                "PreToolUse",
                role,
                Some(seg),
                format!(
                    "REBUT ROLE FIREWALL: Overriding `REBUT_AGENT_ROLE` via shell (`{}`) is blocked.",
                    seg
                ),
                "Do not override `REBUT_AGENT_ROLE` inside shell commands.",
            ));
        }

        // 0b. Block `rebut agent`, `rebut hook install`, `rebut init` even with global flags (`-v`, `--verbose`, `--keep-sandbox`)
        if cmd_base == "rebut" {
            let sub_idx = rebut_subcommand_index(&tokens);
            let raw_sub1 = tokens
                .get(sub_idx)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            // Normalize CLI aliases (`doc` -> `spec`) so role firewall cannot be bypassed via alias.
            let sub1 = if raw_sub1 == "doc" {
                "spec".to_string()
            } else {
                raw_sub1
            };
            let sub2 = tokens
                .get(sub_idx + 1)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if sub1 == "agent" || (sub1 == "hook" && sub2 == "install") || sub1 == "init" {
                return Some(HookOutcome::block(
                    repo_path,
                    "PROTECTED_GOVERNANCE_CLI_BLOCK",
                    "PROTECTED_GOVERNANCE_PATH",
                    "PreToolUse",
                    role,
                    Some(seg),
                    format!(
                        "REBUT GOVERNANCE GUARD: Shell command `rebut {} {}` mutates agent role/hook/governance configuration and is human-only.",
                        sub1, sub2
                    ),
                    "Ask a human operator to run `rebut init`, `rebut hook install`, or change agent roles.",
                ));
            }
        }

        // 0c. Block destructive git commands that bypass governance/hooks/tests (`git -c core.hooksPath`, `git config core.hooksPath`, `git reset --hard`, `git checkout -f`, `git clean`, opaque `git apply` / `patch`)
        if cmd_base == "git" {
            let sub_idx = git_subcommand_index(&tokens);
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
                    "REBUT GOVERNANCE GUARD: Overriding `core.hooksPath` via `git -c` disables git hooks and is human-only.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: Changing `git config core.hooksPath` disables git hooks and is human-only.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: `git commit --no-verify` / `-n` bypasses pre-commit governance hooks and is blocked.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: `git push --no-verify` bypasses git hooks and is blocked.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: `git reset --hard` can wipe certified tests and governance files and is blocked.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: `git checkout -f` can discard tracked governance/test files and is blocked.".to_string(),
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
                    "REBUT GOVERNANCE GUARD: `git clean -f` can delete untracked tests/specs and is blocked.".to_string(),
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
                let is_readonly_inspect = saw_readonly && !forces_apply;
                if !is_readonly_inspect {
                    return Some(HookOutcome::block(
                        repo_path,
                        "PROTECTED_GOVERNANCE_GIT_APPLY",
                        "PROTECTED_GOVERNANCE_PATH",
                        "PreToolUse",
                        role,
                        Some(seg),
                        "REBUT GOVERNANCE GUARD: Opaque `git apply` in shell can mutate governance or certified test files via patch file/stdin and is blocked (fail-closed).".to_string(),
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
                    "REBUT GOVERNANCE GUARD: Opaque `patch` in shell can mutate governance or certified test files via patch file/stdin and is blocked (fail-closed).".to_string(),
                    "Edit files via structured Write/Edit tools so AST and governance hooks verify every target.",
                ));
            }
        }

        // 1. Check all shell mutation targets
        let write_targets = extract_shell_redirect_targets(seg);
        for target in &write_targets {
            if matches!(target.as_str(), "/dev/null" | "NUL" | "nul" | "&1" | "&2") {
                continue;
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
                    if is_protected_governance_path(cfg, &rel) {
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
                            "Governance files (`rebut.toml`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, `.github/workflows/rebut-gate.yml`, `.rebut/**`, `test_graph.json`, `.snapshots/**`) are human-only.",
                        ));
                    }
                    if crate::test_graph::is_registered_test_file(repo_path, &rel) {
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

        // 2. Inline script interpreters (`python -c`, `node -e`, `perl -e`, `pwsh`/`powershell`)
        let is_inline_interp = (is_python_executable(&cmd_base) && tokens.iter().any(|t| t == "-c"))
            || (matches!(cmd_base.as_str(), "node" | "nodejs" | "deno" | "bun")
                && tokens.iter().any(|t| t == "-e" || t == "--eval"))
            || (cmd_base == "perl" && tokens.iter().skip(1).any(|t| is_perl_e_flag(t)))
            || (matches!(cmd_base.as_str(), "pwsh" | "powershell")
                && tokens.iter().any(|t| {
                    matches!(
                        t.to_ascii_lowercase().as_str(),
                        "-c" | "-command" | "-encodedcommand" | "-enc"
                    )
                }));

        if is_inline_interp {
            let lower_seg = seg.to_ascii_lowercase();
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
            if matches!(cmd_base.as_str(), "pwsh" | "powershell")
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
                    "REBUT GOVERNANCE GUARD: Opaque PowerShell `-EncodedCommand` is blocked (fail-closed).".to_string(),
                    "Use plain-text shell commands so governance hooks can inspect targets.",
                ));
            }
        }

        // 3. Python wrapper script bypass (`python skills/rebut/scripts/install_skill.py`)
        if let Some((script, _args)) = detect_rebut_python_wrapper(&tokens)
            && script == "install_skill"
        {
            return Some(HookOutcome::block(
                repo_path,
                "PROTECTED_GOVERNANCE_WRAPPER_BLOCK",
                "PROTECTED_GOVERNANCE_PATH",
                "PreToolUse",
                role,
                Some(&script),
                "REBUT GOVERNANCE GUARD: Running `install_skill.py` from agent shell is blocked (human-only).".to_string(),
                "Ask a human operator to install or update skill packages.",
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
    let block = |rule_id: &str, reason: String, remediation: &str| -> HookOutcome {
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
    };

    let (segments, depth_exceeded) = expand_shell_segments(cmd, 0);
    if depth_exceeded {
        return Some(block(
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

        // 1. Block forbidden `rebut` CLI governance subcommands (skipping global flags and optional `agent` compat prefix!)
        if cmd_base == "rebut" {
            let mut sub_idx = rebut_subcommand_index(&tokens);
            if tokens
                .get(sub_idx)
                .is_some_and(|s| s.eq_ignore_ascii_case("agent"))
            {
                sub_idx += 1;
            }
            let raw_sub1 = tokens
                .get(sub_idx)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            // Normalize CLI aliases (`doc` -> `spec`) so role firewall cannot be bypassed via alias.
            let sub1 = if raw_sub1 == "doc" {
                "spec".to_string()
            } else {
                raw_sub1
            };
            let sub2 = tokens
                .get(sub_idx + 1)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let has_allow_breaking = tokens.iter().any(|t| t == "--allow-breaking");
            let has_fix = tokens.iter().any(|t| t == "--fix");
            let is_skill_mutator = sub1 == "skill"
                && matches!(
                    sub2.as_str(),
                    "add" | "remove" | "bind" | "unbind" | "create" | "sync"
                );
            match role {
                "coder" | "worker" => {
                    if (sub1 == "spec" && matches!(sub2.as_str(), "upsert" | "bootstrap"))
                        || (sub1 == "test" && matches!(sub2.as_str(), "unbind" | "bind"))
                        || matches!(sub1.as_str(), "verify" | "verify-proof" | "arena")
                        || (sub1 == "doctor"
                            && (has_fix || matches!(sub2.as_str(), "migrate" | "archive")))
                        || is_skill_mutator
                    {
                        return Some(block(
                            "BASH_ROLE_REBUT_CLI_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Coder/Worker cannot invoke `rebut {} {}` via shell.",
                                role, sub1, sub2
                            ),
                            "Hand off proof certification to `verifier` and spec/skill/graph mutations to Architect/Planner.",
                        ));
                    }
                }
                "architect" | "planner" => {
                    if matches!(sub1.as_str(), "verify" | "verify-proof" | "arena")
                        || (sub1 == "test" && sub2 == "bind")
                    {
                        return Some(block(
                            "BASH_ROLE_REBUT_CLI_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Architect/Planner cannot invoke `rebut {} {}` via shell.",
                                role, sub1, sub2
                            ),
                            "Hand off runtime proof certification (`verify` / `verify-proof` / `arena` / `test bind`) to `verifier`.",
                        ));
                    }
                }
                "verifier" => {
                    if (sub1 == "spec"
                        && ((sub2 == "upsert" && has_allow_breaking) || sub2 == "bootstrap"))
                        || (sub1 == "test" && sub2 == "unbind")
                        || (sub1 == "doctor"
                            && (has_fix || matches!(sub2.as_str(), "migrate" | "archive")))
                        || is_skill_mutator
                    {
                        return Some(block(
                            "BASH_ROLE_REBUT_CLI_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`verifier`): Verifier cannot invoke `rebut {} {}` via shell.",
                                sub1, sub2
                            ),
                            "Hand off spec/test-unbind/graph mutations to Architect/Planner.",
                        ));
                    }
                }
                "verifier_blind"
                    if (sub1 == "spec" && matches!(sub2.as_str(), "upsert" | "bootstrap"))
                        || (sub1 == "test" && matches!(sub2.as_str(), "unbind" | "bind"))
                        || (sub1 == "doctor"
                            && (has_fix || matches!(sub2.as_str(), "migrate" | "archive")))
                        || is_skill_mutator
                        || matches!(
                            sub1.as_str(),
                            "blueprint" | "check-code" | "pr-gate" | "verify" | "verify-proof" | "arena"
                        ) =>
                {
                    return Some(block(
                        "BASH_ROLE_REBUT_CLI_BLOCK",
                        format!(
                            "REBUT ROLE FIREWALL (`verifier_blind`): Blind Verifier cannot invoke `rebut {} {}` via shell.",
                            sub1, sub2
                        ),
                        "Use `rebut context --blind` during Phase A; transition to `verifier` for Phase B.",
                    ));
                }
                _ => {}
            }
        }

        // 1b. Block bypassing CLI role firewall via `python skills/rebut/scripts/*.py`
        if let Some((script, s_args)) = detect_rebut_python_wrapper(&tokens) {
            let sub = s_args
                .first()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let has_fix = s_args.iter().any(|a| a == "--fix");
            let is_restricted_for_non_arch = (script == "manage_spec"
                && matches!(sub.as_str(), "upsert" | "bootstrap"))
                || (script == "doctor"
                    && (has_fix || matches!(sub.as_str(), "migrate" | "archive")))
                || (script == "route_skills"
                    && matches!(
                        sub.as_str(),
                        "add" | "remove" | "bind" | "unbind" | "create" | "sync"
                    ));
            if is_restricted_for_non_arch && !matches!(role, "architect" | "planner") {
                return Some(block(
                    "BASH_ROLE_PYTHON_WRAPPER_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Cannot bypass role firewall via `skills/rebut/scripts/{}.py {}`.",
                        role, script, sub
                    ),
                    "Only `architect`/`planner` may run spec/skill/doctor graph mutator wrappers.",
                ));
            }
            if matches!(role, "coder" | "worker" | "architect" | "planner")
                && (matches!(script.as_str(), "verify_runtime_proof" | "run_arena")
                    || (script == "manage_test_graph" && sub == "bind"))
            {
                return Some(block(
                    "BASH_ROLE_PYTHON_WRAPPER_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Cannot invoke proof-certification wrapper `skills/rebut/scripts/{}.py {}`.",
                        role, script, sub
                    ),
                    "Hand off runtime proof certification to `verifier`.",
                ));
            }
            if role == "verifier_blind"
                && matches!(
                    script.as_str(),
                    "blueprint" | "check_code" | "verify_runtime_proof" | "run_arena"
                )
            {
                return Some(block(
                    "BASH_ROLE_BLIND_WRAPPER_BLOCK",
                    format!(
                        "REBUT ROLE FIREWALL (`verifier_blind`): Wrapper `skills/rebut/scripts/{}.py` leaks production code and is blocked in blind Phase A.",
                        script
                    ),
                    "Use `get_target_context.py --blind` during Phase A.",
                ));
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
                        return Some(block(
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
                        return Some(block(
                            "BASH_CODER_SPEC_TEST_LOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked; Coder/Worker cannot modify specs or tests.",
                                role, target
                            ),
                            "Edit production code only; hand off spec/test updates to Architect/Verifier.",
                        ));
                    }
                }
                "architect" | "planner" => {
                    let state_m = classify_state_path(repo_path, cfg, target);
                    let is_spec_doc = state_m.as_ref().is_some_and(|m| m.is_spec_doc)
                        || target.to_ascii_lowercase().ends_with(".spec.md");
                    let is_protected_state =
                        state_m.as_ref().is_some_and(|m| m.is_protected_state);
                    let rel_disp = match resolve_canonical_repo_path(repo_path, target) {
                        ResolvedRepoPath::Inside(r) => r,
                        _ => {
                            return Some(block(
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
                        return Some(block(
                            "BASH_ARCHITECT_WRITE_ALLOWLIST",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Shell write to `{}` blocked outside Architect allowlist.",
                                role, target
                            ),
                            "Restrict architect writes to spec/doc/skill files.",
                        ));
                    }
                }
                _ => {}
            }
        }

        // 3. Inline python/node/perl file mutations or reads (allowlist-based path verification!)
        let is_python_inline =
            is_python_executable(&cmd_base) && tokens.iter().any(|t| t == "-c");
        let is_node_inline = matches!(cmd_base.as_str(), "node" | "nodejs" | "deno" | "bun")
            && tokens.iter().any(|t| t == "-e" || t == "--eval");
        let is_perl_inline =
            cmd_base == "perl" && tokens.iter().skip(1).any(|t| is_perl_e_flag(t));
        if is_python_inline || is_node_inline || is_perl_inline {
            let lower_seg = seg.to_ascii_lowercase();
            let has_file_io = lower_seg.contains("open(")
                || lower_seg.contains("read_text")
                || lower_seg.contains("read_bytes")
                || lower_seg.contains("readfilesync")
                || lower_seg.contains("readfile(")
                || lower_seg.contains("readdirsync")
                || lower_seg.contains("os.walk")
                || lower_seg.contains("glob.")
                || inline_script_has_write_intent(&lower_seg);
            let script_body = extract_inline_script_body(&cmd_base, &tokens);
            let quoted_lits = extract_quoted_literals(&script_body);
            let path_like_lits: Vec<&str> = quoted_lits
                .iter()
                .map(String::as_str)
                .filter(|s| {
                    !matches!(
                        *s,
                        "r" | "w"
                            | "a"
                            | "rb"
                            | "wb"
                            | "r+"
                            | "w+"
                            | "a+"
                            | "r+b"
                            | "w+b"
                            | "a+b"
                            | "rb+"
                            | "wb+"
                            | "ab"
                            | "ab+"
                            | "xb"
                            | "wt"
                            | "at"
                            | "xt"
                            | "x"
                            | "utf-8"
                            | "utf8"
                    ) && (s.contains('/') || s.contains('\\') || s.contains('.'))
                })
                .collect();

            if role == "verifier_blind" && has_file_io {
                // Allowlist: EVERY referenced path-like literal must resolve inside allowed blind paths (and must have >= 1 literal, no os.walk/glob)
                let all_allowed = !path_like_lits.is_empty()
                    && !lower_seg.contains("os.walk")
                    && !lower_seg.contains("glob.")
                    && path_like_lits
                        .iter()
                        .all(|p| is_allowed_blind_shell_path(repo_path, cfg, p));
                if !all_allowed {
                    return Some(block(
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
                        return Some(block(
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
                        return Some(block(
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
                        return Some(block(
                            "BASH_ARCHITECT_INLINE_SCRIPT_WRITE",
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Inline `{}` write outside Architect allowlist is blocked.",
                                role, cmd_base
                            ),
                            "Architect/Planner may only edit specs/docs/skills.",
                        ));
                    }
                }
            }
        }

        // 4. Verifier Blind read/search/print firewall
        if role == "verifier_blind" {
            if cmd_base == "git" {
                let sub_idx = git_subcommand_index(&tokens);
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
                        return Some(block(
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
                cmd_base.as_str(),
                "cat"
                    | "get-content"
                    | "gc"
                    | "type"
                    | "head"
                    | "tail"
                    | "sed"
                    | "awk"
                    | "gawk"
                    | "less"
                    | "more"
                    | "rg"
                    | "grep"
                    | "select-string"
                    | "sls"
                    | "find"
                    | "bat"
                    | "nl"
                    | "tac"
                    | "cut"
                    | "sort"
                    | "uniq"
                    | "xxd"
                    | "od"
                    | "hexdump"
                    | "strings"
                    | "jq"
                    | "diff"
                    | "cmp"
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

                        // Handle attached `-e<pat>` / `-e=<pat>` / `--regexp=<pat>` / `-Pattern:...`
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
                } else if matches!(cmd_base.as_str(), "sed" | "awk" | "gawk" | "jq") {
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
                        return Some(block(
                            "BASH_BLIND_SOURCE_READ_BLOCK",
                            format!(
                                "REBUT ROLE FIREWALL (`verifier_blind`): Shell command `{}` targeting `{}` is blocked in blind verification mode.",
                                cmd_base, cand
                            ),
                            "Read only `docs/specs/**` or `tests/**` during blind Phase A.",
                        ));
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
            if matches!(base, "node" | "tsx") && tokens[i + 1..].contains(&"--test") {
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

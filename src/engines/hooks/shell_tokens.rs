use super::policy::{
    ResolvedRepoPath, classify_state_path, is_protected_governance_path, is_test_file_path,
    resolve_canonical_repo_path,
};
use crate::foundation::config::RebutConfig;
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
            if ch == ';'
                || ch == '\n'
                || ch == '('
                || ch == ')'
                || (ch == '|' && !(i > 0 && chars[i - 1] == '>'))
            {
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

pub(super) fn normalize_cmd_base(tok: &str) -> String {
    let stripped_obf = tok
        .trim_matches(['"', '\''])
        .replace(['\\', '"', '\'', '`'], "")
        .to_ascii_lowercase();
    if !tok.contains(':') && matches!(stripped_obf.as_str(), "rebut" | "rebut.exe") {
        return "rebut".to_string();
    }
    let base = tok
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(tok)
        .trim_matches(['"', '\''])
        .replace('`', "")
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = base.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    base
}

pub(super) fn is_python_executable(base: &str) -> bool {
    base == "py" || base == "python" || base.starts_with("python3") || base.starts_with("python2")
}

fn unwrap_shell_wrapper<'a>(
    base: &str,
    tokens: &'a [String],
    tok_pairs: &[(String, usize)],
    trimmed: &'a str,
    depth: usize,
    expanded: &mut Vec<String>,
    exceeded: &mut bool,
) -> bool {
    let raw_slice_from = |idx: usize| -> &'a str {
        tok_pairs
            .get(idx)
            .map(|(_, off)| &trimmed[*off..])
            .unwrap_or("")
    };

    if base == "env" {
        let mut idx = 1usize;
        while idx < tokens.len() {
            let t = &tokens[idx];
            if matches!(t.as_str(), "-S" | "--split-string") {
                if let Some(split_arg) = tokens.get(idx + 1) {
                    let (s_segs, s_exc) = expand_shell_segments(split_arg, depth + 1);
                    expanded.extend(s_segs);
                    *exceeded |= s_exc;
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
                *exceeded |= s_exc;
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
            let (s_segs, s_exc) = expand_shell_segments(raw_slice_from(idx), depth + 1);
            expanded.extend(s_segs);
            *exceeded |= s_exc;
            return true;
        }
        return false;
    }

    if tokens[0].contains('=') && !tokens[0].starts_with('-') && tokens.len() > 1 {
        let mut idx = 0usize;
        while idx < tokens.len() && tokens[idx].contains('=') && !tokens[idx].starts_with('-') {
            idx += 1;
        }
        if idx < tokens.len() {
            let (s_segs, s_exc) = expand_shell_segments(raw_slice_from(idx), depth + 1);
            expanded.extend(s_segs);
            *exceeded |= s_exc;
        }
    }

    if base == "eval" && tokens.len() > 1 {
        let joined = tokens[1..].join(" ");
        let (s_segs, s_exc) = expand_shell_segments(&joined, depth + 1);
        expanded.extend(s_segs);
        *exceeded |= s_exc;
        return true;
    }

    if matches!(base, "command" | "exec" | "nohup" | "time") {
        let mut idx = 1usize;
        while idx < tokens.len() && tokens[idx].starts_with('-') {
            idx += 1;
        }
        if idx < tokens.len() {
            let (s_segs, s_exc) = expand_shell_segments(raw_slice_from(idx), depth + 1);
            expanded.extend(s_segs);
            *exceeded |= s_exc;
            return true;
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
            idx += 1;
            break;
        }
        if idx < tokens.len() {
            let (s_segs, s_exc) = expand_shell_segments(raw_slice_from(idx), depth + 1);
            expanded.extend(s_segs);
            *exceeded |= s_exc;
            return true;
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
            let (s_segs, s_exc) = expand_shell_segments(raw_slice_from(idx), depth + 1);
            expanded.extend(s_segs);
            *exceeded |= s_exc;
            return true;
        }
    }
    false
}

/// Expands shell command into flat segments, unwrapping `;`/`|`/`&&`/`||`/`&`, `$(...)`,
/// backticks, `env`, `command`/`exec`/`nohup`/`time`/`timeout`/`xargs`, and `bash -c`/`cmd /c`/`pwsh -Command`.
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

        if unwrap_shell_wrapper(
            &base,
            &tokens,
            &tok_pairs,
            trimmed,
            depth,
            &mut expanded,
            &mut exceeded,
        ) {
            continue;
        }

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
        if base == "cmd" {
            for (i, t) in tokens.iter().enumerate().skip(1) {
                if t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k") {
                    let inner = if i + 2 == tokens.len() {
                        tokens[i + 1].as_str()
                    } else if i + 1 < tokens.len() {
                        raw_slice_from(i + 1)
                    } else {
                        break;
                    };
                    let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                    expanded.extend(s_segs);
                    exceeded |= s_exc;
                    break;
                }
            }
        }
        if matches!(base.as_str(), "pwsh" | "powershell") {
            for (i, t) in tokens.iter().enumerate().skip(1) {
                let tl = t.to_ascii_lowercase();
                if matches!(tl.as_str(), "-c" | "-command" | "/c") {
                    let inner = if i + 2 == tokens.len() {
                        tokens[i + 1].as_str()
                    } else if i + 1 < tokens.len() {
                        raw_slice_from(i + 1)
                    } else {
                        break;
                    };
                    let (s_segs, s_exc) = expand_shell_segments(inner, depth + 1);
                    expanded.extend(s_segs);
                    exceeded |= s_exc;
                    break;
                }
            }
        }
    }
    (expanded, exceeded)
}

pub(super) fn rebut_subcommand_index(tokens: &[String]) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-v" | "--verbose" | "--keep-sandbox") || t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    i
}

pub(super) fn git_subcommand_index(tokens: &[String]) -> usize {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(
            t,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
        ) {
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
    if let Some(sm) = classify_state_path(repo_path, cfg, cleaned) {
        return !sm.is_protected_state;
    }
    let rel = match resolve_canonical_repo_path(repo_path, cleaned) {
        ResolvedRepoPath::Inside(r) if r != "." => r,
        _ => return false,
    };
    let lower = rel.to_ascii_lowercase();
    let is_safe_docs = (lower == "docs" || lower.starts_with("docs/"))
        && lower != "docs/specs/test_graph.json"
        && lower != "docs/specs/.snapshots"
        && !lower.starts_with("docs/specs/.snapshots/");
    is_test_file_path(&rel)
        || lower == "tests"
        || lower.starts_with("tests/")
        || lower == "test"
        || lower.starts_with("test/")
        || is_safe_docs
        || lower.starts_with(".agents/skills/")
        || lower == ".agents/skills"
        || lower == "readme.md"
        || lower == "task.md"
        || lower == "spec.md"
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
    lower.ends_with(".spec.md")
        || lower.starts_with("docs/specs/")
        || is_protected_governance_path(&norm)
        || is_test_target_shell_path(repo_path, cleaned)
}

pub(super) fn collect_ps_paths(
    tokens: &[String],
    start_idx: usize,
    all_positional: bool,
) -> Vec<String> {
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

pub(super) fn collect_copy_like_destinations(tokens: &[String], start_idx: usize) -> Vec<String> {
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

pub(super) fn classify_perl_e_flag(tok: &str) -> (bool, bool) {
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
                && prefix.chars().all(|c| {
                    c.is_ascii_digit() || matches!(c, 'p' | 'n' | 'a' | 'l' | 'w' | 's' | 'i')
                })
            {
                return (true, false);
            }
        }
    }
    (false, false)
}

pub(super) fn is_perl_e_flag(tok: &str) -> bool {
    classify_perl_e_flag(tok).0
}

pub(super) fn extract_short_flag_arg(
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

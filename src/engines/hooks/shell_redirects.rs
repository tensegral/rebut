use super::shell_tokens::{
    classify_perl_e_flag, collect_copy_like_destinations, collect_ps_paths, extract_short_flag_arg,
    git_subcommand_index, is_python_executable, normalize_cmd_base, split_shell_tokens,
};

fn extract_git_write_targets(tokens: &[String], targets: &mut Vec<String>) {
    let sub_idx = git_subcommand_index(tokens);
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
                let pos: Vec<&String> = rest.iter().filter(|t| !t.starts_with('-')).collect();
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

fn extract_inplace_editor_targets(base: &str, tokens: &[String], targets: &mut Vec<String>) {
    match base {
        "awk" | "gawk" if tokens.iter().skip(1).any(|x| x == "-i" || x == "inplace") => {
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
        "sed"
            if tokens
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
        _ => {}
    }
}

fn extract_cmd_write_targets(base: &str, tokens: &[String], targets: &mut Vec<String>) {
    match base {
        "tee" => {
            for next in tokens.iter().skip(1) {
                if !next.starts_with('-') {
                    targets.push(next.clone());
                }
            }
        }
        "set-content" | "out-file" | "add-content" | "clear-content" | "sc" | "clc"
        | "new-item" | "ni" => {
            targets.extend(collect_ps_paths(tokens, 1, false));
        }
        "remove-item" | "ri" | "rm" | "del" | "erase" | "unlink" | "touch" | "chmod"
        | "attrib" => {
            targets.extend(collect_ps_paths(tokens, 1, true));
        }
        "mv" | "move" | "move-item" | "mi" | "rename-item" | "rni" | "ren" => {
            targets.extend(collect_ps_paths(tokens, 1, true));
            targets.extend(collect_copy_like_destinations(tokens, 1));
        }
        "cp" | "copy" | "copy-item" | "cpi" | "ln" | "install" | "rsync" => {
            targets.extend(collect_copy_like_destinations(tokens, 1));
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
                    extract_short_flag_arg(tokens, j, 'o', "sSLfkiIvq46gGlNRZ")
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
                    extract_short_flag_arg(tokens, j, 'O', "qvncNrpkSd46")
                {
                    targets.push(out_path);
                    j += adv;
                    continue;
                }
                j += 1;
            }
        }
        "awk" | "gawk" | "sed" | "perl" => extract_inplace_editor_targets(base, tokens, targets),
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
        "git" => extract_git_write_targets(tokens, targets),
        _ => {}
    }
}

fn extract_rebut_output_flag_targets(args: &[String], targets: &mut Vec<String>) {
    const OUT_FLAGS: &[&str] = &[
        "--out",
        "--out-json",
        "--out-markdown",
        "--receipt-out",
        "--out-private",
        "--out-public",
    ];
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if OUT_FLAGS.contains(&tok) {
            if let Some(next) = args.get(i + 1) {
                targets.push(next.clone());
                i += 2;
                continue;
            }
        } else if let Some((flag, val)) = tok.split_once('=')
            && OUT_FLAGS.contains(&flag)
            && !val.is_empty()
        {
            targets.push(val.to_string());
        }
        i += 1;
    }
}

pub(super) fn extract_rebut_cli_output_targets(tokens: &[String]) -> Vec<String> {
    let mut targets = Vec::new();
    if tokens.is_empty() {
        return targets;
    }
    let base = normalize_cmd_base(&tokens[0]);
    if base == "rebut" {
        extract_rebut_output_flag_targets(&tokens[1..], &mut targets);
    } else if let Some((_, s_args)) = detect_rebut_python_wrapper(tokens) {
        extract_rebut_output_flag_targets(&s_args, &mut targets);
    }
    targets
}

fn extract_unquoted_redirect_targets(seg: &str, targets: &mut Vec<String>) {
    let chars: Vec<char> = seg.chars().collect();
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if ch == '\\' && q == '"' && i + 1 < chars.len() {
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        let is_redir = ch == '>' || (ch == '<' && chars.get(i + 1) == Some(&'>'));
        if !is_redir {
            i += 1;
            continue;
        }
        if (ch == '<' && chars.get(i + 1) == Some(&'>'))
            || matches!(chars.get(i + 1), Some('>' | '|'))
        {
            i += 2;
        } else {
            i += 1;
        }
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        // Skip fd duplication (`>&1`, `2>&1`, `>&-`) rather than treating as a file target
        if chars[i] == '&' {
            i += 1;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        let mut tok = String::new();
        let mut tq: Option<char> = None;
        while i < chars.len() {
            let c = chars[i];
            if let Some(q) = tq {
                if c == '\\' && q == '"' && i + 1 < chars.len() {
                    tok.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == q {
                    tq = None;
                } else {
                    tok.push(c);
                }
                i += 1;
            } else if c == '\'' || c == '"' {
                tq = Some(c);
                i += 1;
            } else if c.is_whitespace() || matches!(c, '>' | '<' | ';' | '|' | '&') {
                break;
            } else {
                tok.push(c);
                i += 1;
            }
        }
        if !tok.is_empty() && !tok.starts_with('&') {
            targets.push(tok);
        }
    }
}

pub(super) fn extract_shell_redirect_targets(seg: &str) -> Vec<String> {
    let mut targets = Vec::new();
    extract_unquoted_redirect_targets(seg, &mut targets);
    let tokens = split_shell_tokens(seg);
    if let Some(first) = tokens.first() {
        let base = normalize_cmd_base(first);
        extract_cmd_write_targets(&base, &tokens, &mut targets);
    }
    targets
}

const PROTECTED_GOV_KEYWORDS: &[&str] = &[
    "rebut.toml",
    "rebut.waivers.json",
    "sitecustomize.py",
    "usercustomize.py",
    ".cargo/config",
    ".cargo/config.toml",
    ".claude/settings",
    ".cursor/hooks.json",
    ".cursor/rules",
    ".git/hooks",
    ".git/config",
    ".github/workflows",
    "rebut-gate.yml",
    "rebut-gate.yaml",
    "test_graph.json",
    ".snapshots",
    ".rebut/",
    ".rebut\\",
];

pub(super) fn inline_script_mentions_protected_governance(lower_seg: &str) -> Option<&'static str> {
    let norm = lower_seg.replace('\\', "/");
    PROTECTED_GOV_KEYWORDS
        .iter()
        .copied()
        .find(|kw| norm.contains(&kw.replace('\\', "/")))
}

const RUNNER_CONFIG_KEYWORDS: &[&str] = &[
    "conftest.py",
    "pyproject.toml",
    "pytest.ini",
    "vitest.config",
    "jest.config",
    "package.json",
    "setup.cfg",
    "tox.ini",
    "cargo.toml",
];

pub(super) fn inline_script_mentions_runner_config(lower_seg: &str) -> Option<&'static str> {
    let norm = lower_seg.replace('\\', "/");
    RUNNER_CONFIG_KEYWORDS
        .iter()
        .copied()
        .find(|kw| norm.contains(kw))
}

pub(super) fn inline_script_has_write_intent(lower_seg: &str) -> bool {
    [
        "write_text", "write_bytes", "writefilesync", "writefile(", "writesync",
        "createwritestream", "copyfilesync", "copyfile(", "appendfilesync", "unlinksync",
        "rmsync", "renamesync", "fs.promises", "fs.rm", "fs.unlink", "writetextfile",
        "bun.write", "truncate", "os.remove", "os.unlink", "os.replace", "os.rename",
        "os.system", "os.popen", "subprocess", "child_process", "execsync", "spawnsync",
        "o_wronly", "o_rdwr", "o_creat", "o_trunc", "symlink",
        "shutil.rmtree", "shutil.move", "shutil.copy", "path.unlink", ".unlink(",
        "'w'", "\"w\"", "'w+'", "\"w+\"", "'r+'", "\"r+\"", "'a'", "\"a\"", "'a+'", "\"a+\"",
        "'x'", "\"x\"", "'wb'", "\"wb\"", "'wb+'", "\"wb+\"", "'rb+'", "\"rb+\"", "'r+b'",
        "\"r+b\"", "'w+b'", "\"w+b\"", "'a+b'", "\"a+b\"", "'ab'", "\"ab\"", "'ab+'", "\"ab+\"",
        "'xb'", "\"xb\"", "'wt'", "\"wt\"", "'wt+'", "\"wt+\"", "'w+t'", "\"w+t\"", "'at'",
        "\"at\"", "'at+'", "\"at+\"", "'a+t'", "\"a+t\"", "'r+t'", "\"r+t\"", "'rt+'", "\"rt+\"",
        "'xt'", "\"xt\"", "mode=", "writealltext", "writeallbytes", "writealllines",
        "[io.file]::", "[system.io.file]::", "file]::delete", "set-content", "clear-content",
        "remove-item", "move-item", "out-file", "add-content",
    ]
    .iter()
    .any(|kw| lower_seg.contains(kw))
}

pub(super) fn extract_inline_script_body(cmd_base: &str, tokens: &[String]) -> String {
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

pub(super) fn extract_quoted_literals(s: &str) -> Vec<String> {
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

fn match_rebut_wrapper_basename(raw: &str) -> Option<String> {
    let norm = raw
        .trim_matches(['"', '\''])
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm.contains("skills/rebut/scripts/") && norm.ends_with(".py") {
        return Some(
            norm.rsplit('/')
                .next()
                .unwrap_or("")
                .trim_end_matches(".py")
                .to_string(),
        );
    }
    let fname = norm.rsplit('/').next().unwrap_or("");
    match fname {
        "pr_gate.py" => Some("pr_gate".to_string()),
        "verify_runtime_proof.py" => Some("verify_runtime_proof".to_string()),
        "check_code.py" => Some("check_code".to_string()),
        "audit.py" => Some("audit".to_string()),
        _ => None,
    }
}

pub(super) fn detect_rebut_python_wrapper(tokens: &[String]) -> Option<(String, Vec<String>)> {
    if tokens.is_empty() {
        return None;
    }
    if let Some(script) = match_rebut_wrapper_basename(&tokens[0]) {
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
        if let Some(script) = match_rebut_wrapper_basename(tok) {
            return Some((script, tokens[idx + 1..].to_vec()));
        }
        if tok == "-m"
            && let Some(mod_name) = tokens.get(idx + 1)
        {
            let m = mod_name
                .trim_matches(['"', '\''])
                .rsplit('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                m.as_str(),
                "pr_gate" | "verify_runtime_proof" | "check_code" | "audit"
            ) {
                return Some((m, tokens[idx + 2..].to_vec()));
            }
        }
    }
    None
}

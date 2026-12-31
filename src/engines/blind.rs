use crate::analyzers::ast_index::{
    collect_callers_for_symbol, detect_language_for_ext, find_matching_function,
    module_path_from_rel, parse_source_content, resolve_source_file, suggest_test_file,
};
use crate::analyzers::test_graph::get_registered_test_files;
use crate::analyzers::test_integrity::extract_rust_inline_test_cases;
use crate::foundation::fs_util::{
    canonical_rel_in_repo, is_dangling_or_escaping_symlink, read_bounded_source_file,
    sanitize_repo_relative_path, walk_repo_files,
};
use crate::foundation::text::{is_test_file_path, normalize_rel_path};
use crate::foundation::types::{BlindContext, FunctionSpan, SpecSnippet};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const MAX_SPEC_SNIPPETS: usize = 6;
const MAX_EXCERPT_CHARS: usize = 240;
const MAX_REPO_DOC_FILES: usize = 12;
const ALLOWED_SPEC_EXTS: &[&str] = &["md", "txt", "rst", "yaml", "yml", "json"];
const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

fn truncate_excerpt(input: &str, max_chars: usize) -> String {
    let collapsed = input.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    if max_chars <= 3 {
        return collapsed.chars().take(max_chars).collect();
    }
    let mut out: String = collapsed.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn error_blind_context(target_id: String, language: &str, source_file: String) -> BlindContext {
    BlindContext {
        status: "error".to_string(),
        blind_mode: true,
        target_id,
        language: language.to_string(),
        source_file,
        module_path: String::new(),
        signature: String::new(),
        docstring: String::new(),
        source_code: String::new(),
        imports: Vec::new(),
        functions: Vec::new(),
        function_names: Vec::new(),
        callers: Vec::new(),
        callees: Vec::new(),
        suggested_test_file: String::new(),
        existing_test_file_exists: false,
        existing_test_preview: None,
        spec_source: None,
        discovered_specs: Vec::new(),
        inferred_invariants: Vec::new(),
        registered_test_files: Vec::new(),
    }
}

/// Strips inline `//`, `#`, `/* ... */` comments and default parameter values (`= <expr>`)
/// inside the top-level parameter list `(...)` of a function signature so `rebut blind`
/// never leaks coder-authored comments or magic default constants (Channel 3).
pub(crate) fn sanitize_blind_signature(raw_sig: &str) -> String {
    let mut no_comments = String::with_capacity(raw_sig.len());
    let chars: Vec<char> = raw_sig.chars().collect();
    let mut i = 0usize;
    let mut in_str: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = in_str {
            no_comments.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                no_comments.push(chars[i]);
            } else if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            in_str = Some(ch);
            no_comments.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        no_comments.push(ch);
        i += 1;
    }

    let mut out = String::with_capacity(no_comments.len());
    let c2: Vec<char> = no_comments.chars().collect();
    let mut idx = 0usize;
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut angle_depth = 0i32;
    let mut skipping_default = false;
    let mut skip_target_brace = 0i32;
    let mut str_q: Option<char> = None;
    let mut saw_param_list = false;

    while idx < c2.len() {
        let ch = c2[idx];
        if let Some(q) = str_q {
            if !skipping_default {
                out.push(ch);
            }
            if ch == '\\' && idx + 1 < c2.len() {
                idx += 1;
                if !skipping_default {
                    out.push(c2[idx]);
                }
            } else if ch == q {
                str_q = None;
            }
            idx += 1;
            continue;
        }
        if matches!(ch, '"' | '\'' | '`') {
            str_q = Some(ch);
            if !skipping_default {
                out.push(ch);
            }
            idx += 1;
            continue;
        }
        if skipping_default {
            if paren_depth == 1
                && bracket_depth == 0
                && brace_depth == skip_target_brace
                && angle_depth == 0
            {
                if ch == ',' {
                    skipping_default = false;
                    out.truncate(out.trim_end().len());
                    out.push(',');
                    idx += 1;
                    continue;
                }
                if ch == ')' && skip_target_brace == 0 {
                    skipping_default = false;
                    paren_depth -= 1;
                    out.truncate(out.trim_end().len());
                    out.push(')');
                    idx += 1;
                    continue;
                }
                if ch == '}' && skip_target_brace > 0 {
                    skipping_default = false;
                    brace_depth -= 1;
                    out.truncate(out.trim_end().len());
                    out.push('}');
                    idx += 1;
                    continue;
                }
            }
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth -= 1,
                '[' => bracket_depth += 1,
                ']' => bracket_depth -= 1,
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                '<' => angle_depth += 1,
                '>' => angle_depth = (angle_depth - 1).max(0),
                _ => {}
            }
            idx += 1;
            continue;
        }
        if ch == '(' {
            paren_depth += 1;
            if paren_depth == 1 && !saw_param_list {
                saw_param_list = true;
            }
            out.push(ch);
            idx += 1;
            continue;
        }
        if ch == ')' {
            paren_depth = (paren_depth - 1).max(0);
            out.push(ch);
            idx += 1;
            continue;
        }
        if paren_depth == 1 && saw_param_list {
            match ch {
                '[' => bracket_depth += 1,
                ']' => bracket_depth = (bracket_depth - 1).max(0),
                '{' => brace_depth += 1,
                '}' => brace_depth = (brace_depth - 1).max(0),
                '<' => angle_depth += 1,
                '>' => angle_depth = (angle_depth - 1).max(0),
                '=' if bracket_depth == 0 && angle_depth == 0 => {
                    let prev = idx.checked_sub(1).map(|p| c2[p]);
                    let next = c2.get(idx + 1).copied();
                    let is_op = matches!(prev, Some('!' | '=' | '<' | '>'))
                        || matches!(next, Some('=' | '>'));
                    if !is_op {
                        out.truncate(out.trim_end().len());
                        skipping_default = true;
                        skip_target_brace = brace_depth;
                        idx += 1;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(ch);
        idx += 1;
    }

    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_public_blind_symbol(fn_span: &FunctionSpan, all_fns: &[FunctionSpan], lang: &str) -> bool {
    let is_nested = all_fns.iter().any(|other| {
        other.name != fn_span.name && other.start < fn_span.start && fn_span.end <= other.end
    });
    if is_nested {
        return false;
    }
    let short = fn_span
        .name
        .split('.')
        .next_back()
        .unwrap_or(&fn_span.name)
        .trim();
    let sig_t = fn_span.signature.trim();
    match lang {
        "python" => !short.starts_with('_') || (short.starts_with("__") && short.ends_with("__")),
        "rust" => {
            sig_t.starts_with("pub ")
                || sig_t.starts_with("pub(")
                || sig_t.starts_with("pub async ")
                || sig_t.starts_with("pub unsafe ")
                || sig_t.starts_with("pub const ")
        }
        "go" => short.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
        "typescript" | "javascript" | "tsx" => {
            !short.starts_with('_')
                && !short.starts_with('#')
                && !sig_t.starts_with("private ")
                && !sig_t.starts_with("protected ")
        }
        _ => !short.starts_with('_'),
    }
}

fn is_disallowed_spec_rel(rel_norm: &str) -> bool {
    let lower = rel_norm.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);
    if ALLOWED_ENV_TEMPLATES.contains(&fname) {
        return false;
    }
    if fname == ".env" || fname.starts_with(".env.") {
        return true;
    }
    if lower == ".git"
        || lower.starts_with(".git/")
        || lower == ".rebut"
        || lower.starts_with(".rebut/")
        || lower == "docs/specs/.snapshots"
        || lower.starts_with("docs/specs/.snapshots/")
        || lower.ends_with("/test_graph.json")
        || lower == "test_graph.json"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
    {
        return true;
    }
    let ext = Path::new(&lower)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if detect_language_for_ext(ext).is_some() {
        return true;
    }
    !ALLOWED_SPEC_EXTS.contains(&ext)
}

fn looks_like_spec_path(raw_spec: &str, repo_path: &Path) -> bool {
    let s = raw_spec.trim();
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        return false;
    }
    let bytes = s.as_bytes();
    let starts_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if s.starts_with('/')
        || s.starts_with('\\')
        || s.starts_with("../")
        || s.starts_with("..\\")
        || s.starts_with("./")
        || s.starts_with(".\\")
        || s == ".."
        || starts_drive
        || s.contains('\0')
    {
        return true;
    }
    let has_ws = s.chars().any(char::is_whitespace);
    if !has_ws && (s.contains('/') || s.contains('\\') || s.contains("..")) {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if lower == ".env"
        || lower.starts_with(".env.")
        || (!has_ws && repo_path.join(s).exists())
    {
        return true;
    }
    if !has_ws
        && let Some(ext) = Path::new(&lower).extension().and_then(|e| e.to_str())
        && (ALLOWED_SPEC_EXTS.contains(&ext)
            || detect_language_for_ext(ext).is_some()
            || matches!(ext, "pem" | "key" | "toml" | "env"))
    {
        return true;
    }
    false
}

enum SafeSpecPathResult {
    Allowed(String, String),
    DisallowedInRepo,
    EscapeError,
}

fn load_safe_explicit_spec_file(repo_path: &Path, raw_spec: &str) -> SafeSpecPathResult {
    let trimmed = raw_spec.trim();
    if trimmed.contains('\0') || is_dangling_or_escaping_symlink(repo_path, trimmed) {
        return SafeSpecPathResult::EscapeError;
    }
    let Some(safe_rel) = sanitize_repo_relative_path(repo_path, trimmed) else {
        return SafeSpecPathResult::EscapeError;
    };
    let abs = repo_path.join(&safe_rel);
    let Ok(canon_repo) = fs::canonicalize(repo_path) else {
        return SafeSpecPathResult::EscapeError;
    };
    let Ok(canon_file) = fs::canonicalize(&abs) else {
        return SafeSpecPathResult::DisallowedInRepo;
    };
    let Some(canon_rel) = canonical_rel_in_repo(&canon_repo, &canon_file) else {
        return SafeSpecPathResult::EscapeError;
    };
    if is_disallowed_spec_rel(&canon_rel) {
        return SafeSpecPathResult::DisallowedInRepo;
    }
    match read_bounded_source_file(&canon_file) {
        Some(content) => SafeSpecPathResult::Allowed(canon_rel, content),
        None => SafeSpecPathResult::DisallowedInRepo,
    }
}

fn extract_symbol_doc_excerpt(content: &str, short_sym: &str) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let sym_lower = short_sym.to_ascii_lowercase();
    if !sym_lower.is_empty() {
        for (idx, line) in lines.iter().enumerate() {
            if line.to_ascii_lowercase().contains(&sym_lower) {
                let end = (idx + 4).min(lines.len());
                let block = lines[idx..end].join(" ");
                let excerpt = truncate_excerpt(&block, MAX_EXCERPT_CHARS);
                if !excerpt.is_empty() {
                    return Some(excerpt);
                }
            }
        }
        return None;
    }
    let head = lines.iter().take(6).copied().collect::<Vec<_>>().join(" ");
    let excerpt = truncate_excerpt(&head, MAX_EXCERPT_CHARS);
    if excerpt.is_empty() {
        None
    } else {
        Some(excerpt)
    }
}

fn discover_lean_blind_specs(
    repo_path: &Path,
    short_sym: &str,
    explicit_spec: Option<&str>,
) -> Result<(Vec<SpecSnippet>, Option<String>), ()> {
    let mut snippets = Vec::new();
    let mut seen_locs = HashSet::new();
    let mut spec_source: Option<String> = None;

    if let Some(raw_spec) = explicit_spec.map(str::trim).filter(|s| !s.is_empty()) {
        if looks_like_spec_path(raw_spec, repo_path) {
            match load_safe_explicit_spec_file(repo_path, raw_spec) {
                SafeSpecPathResult::EscapeError => return Err(()),
                SafeSpecPathResult::DisallowedInRepo => {
                    // Reject source/secret files strictly without falling back to `inline_unlocked`.
                }
                SafeSpecPathResult::Allowed(loc, content) => {
                    let excerpt = extract_symbol_doc_excerpt(&content, short_sym)
                        .unwrap_or_else(|| truncate_excerpt(&content, MAX_EXCERPT_CHARS));
                    if !excerpt.is_empty() {
                        seen_locs.insert(loc.clone());
                        snippets.push(SpecSnippet {
                            source: "explicit_spec".to_string(),
                            location: loc,
                            excerpt,
                        });
                        spec_source = Some("locked_file".to_string());
                    }
                }
            }
        } else {
            let excerpt = truncate_excerpt(raw_spec, MAX_EXCERPT_CHARS);
            if !excerpt.is_empty() {
                snippets.push(SpecSnippet {
                    source: "explicit_spec".to_string(),
                    location: "--spec".to_string(),
                    excerpt,
                });
                spec_source = Some("inline_unlocked".to_string());
            }
        }
    }

    let Ok(canon_repo) = fs::canonicalize(repo_path) else {
        return Ok((snippets, spec_source));
    };

    // Scan top-level TASK.md / README.md plus bounded `docs/**/*.md` (max_depth 3, max 12 files)
    let mut candidates = Vec::new();
    for top_name in ["TASK.md", "README.md", "SPEC.md"] {
        let p = repo_path.join(top_name);
        if p.is_file() {
            candidates.push(top_name.to_string());
        }
    }
    let docs_dir = repo_path.join("docs");
    if docs_dir.is_dir() {
        for entry in walk_repo_files(&docs_dir, Some(3), true) {
            if candidates.len() >= MAX_REPO_DOC_FILES {
                break;
            }
            if let Ok(rel) = entry.path().strip_prefix(repo_path) {
                let rel_s = normalize_rel_path(&rel.to_string_lossy());
                if rel_s.to_ascii_lowercase().ends_with(".md")
                    && !is_disallowed_spec_rel(&rel_s)
                    && !candidates.contains(&rel_s)
                {
                    candidates.push(rel_s);
                }
            }
        }
    }

    for rel_doc in candidates {
        if snippets.len() >= MAX_SPEC_SNIPPETS {
            break;
        }
        if seen_locs.contains(&rel_doc) || is_dangling_or_escaping_symlink(repo_path, &rel_doc) {
            continue;
        }
        let abs = repo_path.join(&rel_doc);
        let Ok(canon_doc) = fs::canonicalize(&abs) else {
            continue;
        };
        let Some(canon_rel) = canonical_rel_in_repo(&canon_repo, &canon_doc) else {
            continue;
        };
        if is_disallowed_spec_rel(&canon_rel) {
            continue;
        }
        let Some(content) = read_bounded_source_file(&canon_doc) else {
            continue;
        };
        if let Some(excerpt) = extract_symbol_doc_excerpt(&content, short_sym) {
            seen_locs.insert(rel_doc.clone());
            snippets.push(SpecSnippet {
                source: "repo_doc".to_string(),
                location: rel_doc,
                excerpt,
            });
            if spec_source.is_none() {
                spec_source = Some("locked_file".to_string());
            }
        }
    }

    Ok((snippets, spec_source))
}

fn split_param_list(params_raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in params_raw.chars() {
        match ch {
            '(' | '[' | '{' | '<' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' | '>' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

/// Generates concise Core-4 black-box boundary probes purely from the sanitized function signature.
fn infer_core4_boundary_hints(signature: &str, lang: &str) -> Vec<String> {
    let Some(open) = signature.find('(') else {
        return Vec::new();
    };
    let rest = &signature[open + 1..];
    let mut depth = 1i32;
    let mut close_rel = None;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_rel = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close_idx) = close_rel else {
        return Vec::new();
    };
    let raw_params = split_param_list(&rest[..close_idx]);
    let params: Vec<String> = raw_params
        .into_iter()
        .filter(|p| {
            let trimmed = p.trim();
            !matches!(
                trimmed,
                "self" | "&self" | "&mut self" | "mut self" | "cls" | "this" | "*" | "/"
            )
        })
        .collect();
    if params.is_empty() {
        return vec![
            "Probe zero-argument call across initial/empty state and repeated idempotent invocations"
                .to_string(),
        ];
    }

    let mut hints = Vec::new();
    let mut has_numeric = false;
    let mut has_collection_or_str = false;
    let mut has_nullable = false;
    let mut has_bool = false;

    for p in &params {
        let lower = p.to_ascii_lowercase();
        let is_opt = lower.contains("option<")
            || lower.contains("optional[")
            || lower.contains("| none")
            || lower.contains("| null")
            || lower.contains("| undefined")
            || p.contains("?:");
        if is_opt && !has_nullable {
            has_nullable = true;
            hints.push(format!(
                "Probe null/None/absent value vs valid value for parameter `{}`",
                p
            ));
        }
        let is_num = lower.contains("int")
            || lower.contains("float")
            || lower.contains("number")
            || lower.contains("usize")
            || lower.contains("isize")
            || lower.contains("i32")
            || lower.contains("i64")
            || lower.contains("u32")
            || lower.contains("u64")
            || lower.contains("f64")
            || lower.contains("amount")
            || lower.contains("price")
            || lower.contains("rate")
            || lower.contains("limit")
            || lower.contains("count")
            || lower.contains("qty");
        if is_num && !has_numeric {
            has_numeric = true;
            hints.push(format!(
                "Probe numeric boundaries (0, -1, 1, exact threshold, and large values) for `{}`",
                p
            ));
        }
        let is_str_or_col = lower.contains("str")
            || lower.contains("string")
            || lower.contains("vec<")
            || lower.contains("list[")
            || lower.contains("dict[")
            || lower.contains("[]")
            || lower.contains("map[")
            || lower.contains("slice")
            || lower.contains("path")
            || lower.contains("items");
        if is_str_or_col && !has_collection_or_str {
            has_collection_or_str = true;
            hints.push(format!(
                "Probe empty, single-element, duplicate, and whitespace/unicode inputs for `{}`",
                p
            ));
        }
        if (lower.contains("bool") || lower.starts_with("is_") || lower.starts_with("has_"))
            && !has_bool
        {
            has_bool = true;
            hints.push(format!("Probe both true and false branches for `{}`", p));
        }
    }

    if (lang == "rust" && signature.contains("Result<"))
        || (lang == "go" && signature.contains("error"))
    {
        hints.push("Probe both Ok/success and Err/error return paths explicitly".to_string());
    }
    if hints.is_empty() {
        hints.push("Probe boundary, empty/default, and invalid-input cases for each parameter".to_string());
    }
    hints
}

/// Extracts a 5-Channel Zero-Leak [`BlindContext`] for independent black-box test authoring.
pub fn extract_blind_context(
    repo_path: &Path,
    target_id: Option<&str>,
    source_file: Option<&str>,
    explicit_spec: Option<&str>,
) -> BlindContext {
    let tid = target_id.unwrap_or("").trim();
    let is_empty_prefixed = matches!(tid, "FUNC:" | "CLASS:" | "FILE:");
    let resolved_rel = if is_empty_prefixed {
        String::new()
    } else {
        resolve_source_file(repo_path, tid, source_file).unwrap_or_default()
    };
    let effective_tid = if tid.is_empty() {
        format!("FILE:{}", resolved_rel)
    } else {
        tid.to_string()
    };

    let abs_source = repo_path.join(&resolved_rel);
    let Some(content) = (if resolved_rel.is_empty() {
        None
    } else {
        read_bounded_source_file(&abs_source)
    }) else {
        return error_blind_context(effective_tid, "unknown", resolved_rel);
    };

    let ext = abs_source
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let parsed = parse_source_content(&content, &resolved_rel, lang);

    let is_file_target = effective_tid.starts_with("FILE:");
    let after_colons = effective_tid.rsplit("::").next().unwrap_or(&effective_tid);
    let (clean_sym, short_sym) = if is_file_target {
        ("", "")
    } else {
        let clean = after_colons
            .strip_prefix("FUNC:")
            .or_else(|| after_colons.strip_prefix("CLASS:"))
            .unwrap_or(after_colons);
        let short = clean.split('.').next_back().unwrap_or(clean);
        (clean, short)
    };

    let matched_fn = if is_file_target {
        None
    } else {
        find_matching_function(&parsed.functions, &effective_tid)
    };
    let has_class = !is_file_target
        && parsed
            .classes
            .iter()
            .any(|c| c == clean_sym || c == short_sym);
    if (effective_tid.starts_with("FUNC:") && matched_fn.is_none())
        || (effective_tid.starts_with("CLASS:") && matched_fn.is_none() && !has_class)
    {
        return error_blind_context(effective_tid, lang, resolved_rel);
    }
    let (eff_clean_sym, eff_short_sym) = if matched_fn.is_none() && !has_class {
        ("", "")
    } else {
        (clean_sym, short_sym)
    };

    let (signature, fn_sigs, fn_names) = if let Some(fn_span) = matched_fn {
        let eff_sig = sanitize_blind_signature(&fn_span.signature);
        (eff_sig.clone(), vec![eff_sig], vec![fn_span.name.clone()])
    } else {
        let visible_fns: Vec<&FunctionSpan> = parsed
            .functions
            .iter()
            .filter(|f| is_public_blind_symbol(f, &parsed.functions, lang))
            .collect();
        let sigs: Vec<String> = visible_fns
            .iter()
            .map(|f| sanitize_blind_signature(&f.signature))
            .collect();
        let names: Vec<String> = visible_fns.iter().map(|f| f.name.clone()).collect();
        (
            format!("File: {} ({} functions/methods)", resolved_rel, sigs.len()),
            sigs,
            names,
        )
    };

    let callers = collect_callers_for_symbol(
        repo_path,
        &resolved_rel,
        &effective_tid,
        eff_clean_sym,
        eff_short_sym,
        matched_fn,
        &parsed,
    );

    let Ok((discovered_specs, spec_source)) =
        discover_lean_blind_specs(repo_path, eff_short_sym, explicit_spec)
    else {
        return error_blind_context(effective_tid, lang, resolved_rel);
    };

    let inferred_invariants = if matched_fn.is_some() {
        infer_core4_boundary_hints(&signature, lang)
    } else {
        Vec::new()
    };

    let registered_test_files = get_registered_test_files(
        repo_path,
        &resolved_rel,
        matched_fn.map(|m| m.name.as_str()),
    );
    let suggested_test = registered_test_files
        .first()
        .cloned()
        .unwrap_or_else(|| suggest_test_file(&resolved_rel));
    let norm_source = normalize_rel_path(&resolved_rel);

    // Channel 4 fail-closed symlink & path-jail validation BEFORE reading `existing_test_preview`
    let safe_existing_test = (|| -> Option<(String, String)> {
        if is_dangling_or_escaping_symlink(repo_path, &suggested_test) {
            return None;
        }
        let safe_rel = sanitize_repo_relative_path(repo_path, &suggested_test)?;
        let canon_repo = fs::canonicalize(repo_path).ok()?;
        let canon_test = fs::canonicalize(repo_path.join(&safe_rel)).ok()?;
        let canon_rel = canonical_rel_in_repo(&canon_repo, &canon_test)?;
        let content = read_bounded_source_file(&canon_test)?;
        Some((canon_rel, content))
    })();
    let existing_test_exists = safe_existing_test.is_some();

    // Channel 4 leak protection: evaluate against canonical `canon_test_rel` so symlinks
    // `tests/test_app.py -> ../src/app.py` or `test_graph.json` traversals NEVER leak raw source!
    let existing_test_preview = safe_existing_test.and_then(|(canon_test_rel, raw_test)| {
        if canon_test_rel == norm_source || !is_test_file_path(&canon_test_rel) {
            if canon_test_rel.to_ascii_lowercase().ends_with(".rs") {
                let inline_cases = extract_rust_inline_test_cases(&raw_test, &canon_test_rel);
                if inline_cases.is_empty() {
                    None
                } else {
                    let names: Vec<String> = inline_cases.into_iter().map(|c| c.name).collect();
                    Some(format!(
                        "// #[cfg(test)] existing test cases: {}",
                        names.join(", ")
                    ))
                }
            } else {
                None
            }
        } else {
            Some(raw_test.chars().take(2000).collect())
        }
    });

    BlindContext {
        status: "success".to_string(),
        blind_mode: true,
        target_id: effective_tid,
        language: lang.to_string(),
        source_file: resolved_rel.clone(),
        module_path: module_path_from_rel(&resolved_rel),
        signature,
        docstring: String::new(),
        source_code: String::new(),
        imports: Vec::new(),
        functions: fn_sigs,
        function_names: fn_names,
        callers,
        callees: Vec::new(),
        suggested_test_file: suggested_test,
        existing_test_file_exists: existing_test_exists,
        existing_test_preview,
        spec_source,
        discovered_specs,
        inferred_invariants,
        registered_test_files,
    }
}

use crate::ast_graph::{
    detect_language_for_ext, is_declaration_file, is_noisy_dir, is_test_file_path, mask_brace_line,
    mask_python_line, non_quote_apostrophe_len, parse_source_content, read_bounded_source_file,
    update_triple_quote_state,
};
use crate::models::{CodeViolation, FunctionSpan, FunctionSpecContract};
use crate::skill_graph::contains_word_ci;
use std::collections::HashSet;
use std::path::Path;
use walkdir::WalkDir;

use super::rules::is_excluded_non_prod_file;

#[derive(Debug, Clone)]
pub(super) struct ParsedSigParts {
    pub(super) params: Vec<(String, Option<String>, bool)>,
    pub(super) return_type: Option<String>,
    pub(super) min_arity: usize,
    pub(super) max_arity: usize,
}

/// Splits top-level comma-separated arguments/parameters while respecting Rust lifetimes `'a`,
/// generic angle brackets `<T, U>`, arrow operators `->` / `=>`, nested parens/brackets/braces,
/// and string/char literals.
pub(super) fn split_top_level_args(raw: &str) -> Vec<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut angle = 0i32;
    let mut brace = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    let mut i = 0usize;
    while i < bytes.len() {
        let ch = raw[i..].chars().next().unwrap_or('\0');
        let clen = ch.len_utf8();

        if escaped {
            cur.push(ch);
            escaped = false;
            i += clen;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            cur.push(ch);
            escaped = true;
            i += clen;
            continue;
        }
        if !in_single
            && !in_double
            && ch == '\''
            && let Some(tok_len) = non_quote_apostrophe_len(bytes, i)
        {
            cur.push_str(&raw[i..i + tok_len]);
            i += tok_len;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            i += clen;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            i += clen;
            continue;
        }
        if !in_single && !in_double {
            match ch {
                '(' => paren += 1,
                ')' => paren = (paren - 1).max(0),
                '[' => bracket += 1,
                ']' => bracket = (bracket - 1).max(0),
                '<' => {
                    // Treat `<` as generic delimiter only when not `<=`, `<<`, or spaced comparison ` < `
                    let next_b = bytes.get(i + 1).copied();
                    let prev_b = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
                    let is_comparison = next_b == Some(b'=')
                        || next_b == Some(b'<')
                        || (prev_b == Some(b' ') && next_b == Some(b' '));
                    if !is_comparison {
                        angle += 1;
                    }
                }
                '>' => {
                    // Never decrement `angle` on `->` or `=>` arrows!
                    let prev_b = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
                    let is_arrow = matches!(prev_b, Some(b'-') | Some(b'='));
                    if !is_arrow {
                        angle = (angle - 1).max(0);
                    }
                }
                '{' => brace += 1,
                '}' => brace = (brace - 1).max(0),
                ',' if paren == 0 && bracket == 0 && angle == 0 && brace == 0 => {
                    let t = cur.trim().to_string();
                    if !t.is_empty() {
                        out.push(t);
                    }
                    cur.clear();
                    i += clen;
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
        i += clen;
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn find_param_parens(sig: &str, lang: &str) -> Option<(usize, usize)> {
    let bytes = sig.as_bytes();
    let mut start_search = 0usize;

    // Skip Rust visibility modifier `pub(crate)` / `pub(super)` / `pub(in ...)`
    if lang == "rust"
        && let Some(idx) = sig.find("pub(")
        && let Some(close) = sig[idx..].find(')')
    {
        start_search = idx + close + 1;
    }
    // Skip Go method receiver `func (s *Svc) Name(...)`
    if lang == "go"
        && let Some(func_idx) = sig.find("func ")
    {
        let after_func = sig[func_idx + 5..].trim_start();
        let offset = sig.len() - after_func.len();
        if after_func.starts_with('(')
            && let Some(close_recv) = sig[offset..].find(')')
        {
            start_search = offset + close_recv + 1;
        }
    }

    // Scan forward skipping generic parameter lists `<'a, F: Fn(i32) -> i32>` before the main parameter `(`
    let mut angle_depth = 0i32;
    let mut open_pos = None;
    let mut i = start_search;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\''
            && let Some(tok_len) = non_quote_apostrophe_len(bytes, i)
        {
            i += tok_len;
            continue;
        }
        match b {
            b'<' => {
                let next_b = bytes.get(i + 1).copied();
                if next_b != Some(b'=') && next_b != Some(b'<') {
                    angle_depth += 1;
                }
            }
            b'>' => {
                let prev_b = i.checked_sub(1).and_then(|p| bytes.get(p).copied());
                if !matches!(prev_b, Some(b'-') | Some(b'=')) {
                    angle_depth = (angle_depth - 1).max(0);
                }
            }
            b'(' if angle_depth == 0 => {
                open_pos = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }

    let open = open_pos?;
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut j = open;
    while j < bytes.len() {
        let b = bytes[j];
        if !in_single
            && !in_double
            && b == b'\''
            && let Some(tok_len) = non_quote_apostrophe_len(bytes, j)
        {
            j += tok_len;
            continue;
        }
        if b == b'\\' && (in_single || in_double) {
            j += 2;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            j += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            j += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    return Some((open, j));
                }
            }
        }
        j += 1;
    }
    None
}

fn strip_rust_where_clause(after: &str) -> &str {
    // Strip trailing ` where ...` clause cleanly on word boundary
    for (idx, _) in after.match_indices("where") {
        let prev_ok = idx == 0
            || after[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace());
        let next_ok = after[idx + 5..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || c == '{');
        if prev_ok && next_ok {
            return after[..idx].trim();
        }
    }
    after
}

pub(super) fn parse_signature_parts(sig: &str, lang: &str) -> Option<ParsedSigParts> {
    let clean_sig = sig.trim().trim_end_matches('{').trim();
    let (open, close) = find_param_parens(clean_sig, lang)?;
    let inner = &clean_sig[open + 1..close];
    let after_raw = clean_sig[close + 1..].trim();
    let after = if lang == "rust" {
        strip_rust_where_clause(after_raw)
    } else {
        after_raw
    };

    let return_type = if let Some(ret) = after.strip_prefix("->") {
        let rt = ret
            .trim()
            .trim_end_matches(':')
            .trim_end_matches('{')
            .trim();
        if rt.is_empty() {
            None
        } else {
            Some(rt.split_whitespace().collect::<Vec<_>>().join(" "))
        }
    } else if matches!(lang, "typescript" | "javascript")
        && let Some(ret) = after.strip_prefix(':')
    {
        let rt = ret.trim().trim_end_matches('{').trim();
        if rt.is_empty() {
            None
        } else {
            Some(rt.split_whitespace().collect::<Vec<_>>().join(" "))
        }
    } else if lang == "go" && !after.is_empty() {
        Some(after.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        None
    };

    let raw_params = split_top_level_args(inner);
    let mut params: Vec<(String, Option<String>, bool)> = Vec::new();
    let mut min_arity = 0usize;
    let mut is_variadic = false;

    for raw_p in raw_params {
        let trimmed = raw_p.trim();
        if trimmed.is_empty() || trimmed == "void" {
            continue;
        }
        // Python positional-only `/` and keyword-only `*` markers are NOT parameters
        if lang == "python" && matches!(trimmed, "/" | "*") {
            continue;
        }
        if matches!(trimmed, "self" | "&self" | "&mut self" | "mut self" | "cls") {
            continue;
        }
        if trimmed.starts_with("self:") || trimmed.starts_with("self :") {
            continue;
        }
        // Python arbitrary `*items` / `**opts`, JS/TS `...rest`, C `...`, Go `args ...T`
        if (lang == "python" && (trimmed.starts_with('*') || trimmed.starts_with("**")))
            || trimmed.starts_with("...")
            || trimmed.ends_with("...")
            || (lang == "go" && trimmed.contains("..."))
        {
            is_variadic = true;
            continue;
        }

        let has_default = trimmed.contains('=');
        let no_def = trimmed.split('=').next().unwrap_or(trimmed).trim();

        let (p_name, p_type) = if lang == "go" {
            // Go parameters are ALWAYS `name Type` (or `a, b int` where `a` shares the next type)
            let parts: Vec<&str> = no_def.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let ty = parts[1..].join(" ");
                (name, if ty.is_empty() { None } else { Some(ty) })
            } else {
                (no_def.to_string(), None)
            }
        } else if let Some((lhs, rhs)) = no_def.split_once(':') {
            let name = lhs
                .trim()
                .trim_start_matches("mut ")
                .trim_end_matches('?')
                .trim()
                .to_string();
            let ty = rhs.split_whitespace().collect::<Vec<_>>().join(" ");
            (name, if ty.is_empty() { None } else { Some(ty) })
        } else {
            let parts: Vec<&str> = no_def.split_whitespace().collect();
            if parts.len() >= 2 && matches!(lang, "c" | "cpp" | "java" | "csharp") {
                let raw_name = parts.last().copied().unwrap_or("");
                let name = raw_name
                    .trim_start_matches('*')
                    .trim_start_matches('&')
                    .to_string();
                let ty = parts[..parts.len() - 1].join(" ");
                (name, if ty.is_empty() { None } else { Some(ty) })
            } else {
                (
                    no_def
                        .trim_end_matches('?')
                        .trim_start_matches("mut ")
                        .trim()
                        .to_string(),
                    None,
                )
            }
        };

        if p_name.is_empty() {
            continue;
        }
        if !has_default && !trimmed.contains('?') {
            min_arity += 1;
        }
        params.push((p_name, p_type, has_default));
    }

    // Go shared parameter types (`func add(a, b int)`): back-propagate type to preceding untyped params
    if lang == "go" {
        let mut last_ty: Option<String> = None;
        for (_, ty, _) in params.iter_mut().rev() {
            if ty.is_some() {
                last_ty = ty.clone();
            } else if last_ty.is_some() {
                *ty = last_ty.clone();
            }
        }
    }

    let max_arity = if is_variadic { usize::MAX } else { params.len() };
    Some(ParsedSigParts {
        params,
        return_type,
        min_arity,
        max_arity,
    })
}

pub(super) fn check_signature_against_spec(
    file: &str,
    fn_span: &FunctionSpan,
    contract: &FunctionSpecContract,
    lang: &str,
) -> Option<CodeViolation> {
    if contract.is_legacy_unverified || contract.signature.trim().is_empty() {
        return None;
    }
    let spec_parts = parse_signature_parts(&contract.signature, lang)?;
    let code_parts = parse_signature_parts(&fn_span.signature, lang)?;

    if spec_parts.params.len() != code_parts.params.len() {
        return Some(CodeViolation {
            rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
            severity: "error".to_string(),
            file: file.to_string(),
            symbol: Some(fn_span.name.clone()),
            line: Some(fn_span.start),
            message: format!(
                "Function '{}' has {} parameter(s) in code `{}` but {} parameter(s) in Spec `{}`.",
                fn_span.name,
                code_parts.params.len(),
                fn_span.signature.trim(),
                spec_parts.params.len(),
                contract.signature.trim()
            ),
            remediation: "Align the implementation parameters with `Signature` in docs/specs/, or update and re-lock the Spec first.".to_string(),
        });
    }

    for (idx, ((sn, st, _), (cn, ct, _))) in spec_parts
        .params
        .iter()
        .zip(code_parts.params.iter())
        .enumerate()
    {
        if sn != cn {
            return Some(CodeViolation {
                rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Parameter #{} of '{}' is `{}` in code but `{}` in Spec (possible swapped arguments).",
                    idx + 1,
                    fn_span.name,
                    cn,
                    sn
                ),
                remediation: "Keep parameter names and ordering identical to the Spec `Signature`."
                    .to_string(),
            });
        }
        if let (Some(sty), Some(cty)) = (st, ct)
            && sty != cty
        {
            return Some(CodeViolation {
                rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Parameter `{}` type of '{}' is `{}` in code but `{}` in Spec.",
                    cn, fn_span.name, cty, sty
                ),
                remediation: "Align parameter types with the Spec `Signature`.".to_string(),
            });
        }
    }

    if let (Some(s_ret), Some(c_ret)) = (&spec_parts.return_type, &code_parts.return_type)
        && s_ret != c_ret
    {
        return Some(CodeViolation {
            rule_id: "SPEC_SIGNATURE_MISMATCH".to_string(),
            severity: "error".to_string(),
            file: file.to_string(),
            symbol: Some(fn_span.name.clone()),
            line: Some(fn_span.start),
            message: format!(
                "Return type of '{}' is `{}` in code but `{}` in Spec.",
                fn_span.name, c_ret, s_ret
            ),
            remediation: "Align return type annotation with the Spec `Signature`.".to_string(),
        });
    }

    None
}

pub(super) struct CallerRepoFile {
    pub(super) rel: String,
    pub(super) lang: &'static str,
    pub(super) content: String,
    pub(super) imports: Option<Vec<String>>,
    pub(super) defined_short_names: Option<HashSet<String>>,
}

pub(super) fn collect_caller_repo_files(repo_path: &Path) -> Vec<CallerRepoFile> {
    let mut files = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(12)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                let rel = e
                    .path()
                    .strip_prefix(repo_path)
                    .unwrap_or(e.path())
                    .to_string_lossy();
                return !is_noisy_dir(&name, &rel);
            }
            true
        });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let Some(ext) = entry.path().extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(caller_lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let rel = entry
            .path()
            .strip_prefix(repo_path)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if is_declaration_file(&rel) || is_test_file_path(&rel) {
            continue;
        }
        let Some(content) = read_bounded_source_file(entry.path()) else {
            continue;
        };
        if is_excluded_non_prod_file(&rel, &content) {
            continue;
        }
        files.push(CallerRepoFile {
            rel,
            lang: caller_lang,
            content,
            imports: None,
            defined_short_names: None,
        });
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    files
}

fn is_public_free_function(fn_span: &FunctionSpan, lang: &str) -> bool {
    // Strictly FREE functions only: reject methods (`Foo.bar`, `Foo::bar`), self receivers, and trait impl conventions
    if fn_span.name.contains('.') || fn_span.name.contains("::") {
        return false;
    }
    let sig_t = fn_span.signature.trim();
    if sig_t.contains("(self")
        || sig_t.contains("(&self")
        || sig_t.contains("(&mut self")
        || sig_t.contains("(mut self")
        || sig_t.contains("(cls")
    {
        return false;
    }
    let short = fn_span.name.as_str();
    if short.len() < 4
        || short.starts_with("test_")
        || matches!(
            short,
            "main"
                | "drop"
                | "default"
                | "clone"
                | "from"
                | "into"
                | "new"
                | "fmt"
                | "eq"
                | "ne"
                | "cmp"
                | "partial_cmp"
                | "hash"
                | "serialize"
                | "deserialize"
        )
    {
        return false;
    }
    match lang {
        "rust" => {
            // Only public / crate-visible free functions can break cross-file callers
            sig_t.starts_with("pub ")
                || sig_t.starts_with("pub(")
                || sig_t.starts_with("pub async ")
        }
        "python" => !short.starts_with('_'),
        "go" => short.chars().next().is_some_and(|c| c.is_ascii_uppercase()),
        "typescript" | "javascript" => sig_t.starts_with("export "),
        // Java, C#, and C++ natively support method/function overloading across arities
        // (and Java/C# have no module-level free functions), so single-arity name matching
        // would falsely flag legitimate overloaded overloads.
        "java" | "csharp" | "cpp" => false,
        _ => true,
    }
}

fn caller_imports_target(
    caller_imports: &[String],
    checked_rel: &str,
    short_name: &str,
    lang: &str,
) -> bool {
    let target_stem = Path::new(checked_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let parent_mod = Path::new(checked_rel)
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");

    for imp in caller_imports {
        // Explicit symbol import (e.g. `from src.billing.ops import issue_refund`, `use crate::foo::bar`, `import { bar } from './foo'`)
        if contains_word_ci(imp, short_name) {
            return true;
        }
        // Module-level import (e.g. `import src.billing.ops`, `use crate::foo`, `import * as foo from './foo'`)
        if !target_stem.is_empty()
            && target_stem != "mod"
            && target_stem != "index"
            && target_stem != "lib"
            && target_stem != "__init__"
            && contains_word_ci(imp, target_stem)
        {
            return true;
        }
        if matches!(target_stem, "mod" | "index" | "__init__")
            && !parent_mod.is_empty()
            && contains_word_ci(imp, parent_mod)
        {
            return true;
        }
        // Go same-package files share package scope without explicit import
        if lang == "go" && imp.is_empty() {
            return true;
        }
    }
    false
}

fn call_has_spread_arg(call_args: &[String]) -> bool {
    call_args.iter().any(|a| {
        let t = a.trim();
        t.starts_with('*') || t.starts_with("...") || t.ends_with("...")
    })
}

/// Checks `CALLER_SIGNATURE_BREAKAGE` strictly for FREE functions with direct import verification
/// (skipping methods, traits, `Drop`/`Default`, private fns, `#[cfg(test)]`, and spread args) to guarantee 0% self-FP.
pub(super) fn check_caller_signature_breakages(
    caller_files: &mut [CallerRepoFile],
    checked_rel: &str,
    fn_span: &FunctionSpan,
    lang: &str,
) -> Vec<CodeViolation> {
    if !is_public_free_function(fn_span, lang) {
        return Vec::new();
    }
    let short_name = fn_span.name.as_str();
    let Some(sig_parts) = parse_signature_parts(&fn_span.signature, lang) else {
        return Vec::new();
    };
    let target_stem = Path::new(checked_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let target_dir = Path::new(checked_rel)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    let mut violations = Vec::new();
    let call_needle = format!("{}(", short_name);

    for caller in caller_files.iter_mut() {
        let caller_lang = caller.lang;
        if caller_lang != lang
            && !(matches!(lang, "javascript" | "typescript")
                && matches!(caller_lang, "javascript" | "typescript"))
        {
            continue;
        }
        if !caller.content.contains(&call_needle) {
            continue;
        }

        // Cross-file callers MUST directly import the target module or symbol (except same-dir Go package)
        if caller.rel != checked_rel {
            let same_go_pkg = lang == "go"
                && Path::new(&caller.rel)
                    .parent()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default()
                    == target_dir;

            if caller.imports.is_none() || caller.defined_short_names.is_none() {
                let parsed_other = parse_source_content(&caller.content, &caller.rel, caller_lang);
                caller.imports = Some(parsed_other.imports);
                caller.defined_short_names = Some(
                    parsed_other
                        .functions
                        .into_iter()
                        .map(|f| {
                            f.name
                                .split('.')
                                .next_back()
                                .unwrap_or(&f.name)
                                .to_string()
                        })
                        .collect(),
                );
            }
            if caller
                .defined_short_names
                .as_ref()
                .is_some_and(|d| d.contains(short_name))
            {
                continue;
            }
            let imports_ok = same_go_pkg
                || caller
                    .imports
                    .as_deref()
                    .is_some_and(|imps| caller_imports_target(imps, checked_rel, short_name, lang));
            if !imports_ok {
                continue;
            }
        }

        let rel = &caller.rel;
        let is_brace = caller_lang != "python";
        let mut in_triple: Option<&str> = None;
        let mut in_bc = false;
        let mut in_cfg_test = false;
        let mut saw_cfg_test = false;
        let mut test_brace_depth = 0i32;

        for (idx, line) in caller.content.lines().enumerate() {
            let line_no = idx + 1;
            if rel == checked_rel && line_no >= fn_span.start && line_no <= fn_span.end {
                continue;
            }
            if caller_lang == "rust" {
                let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                if compact == "#![cfg(test)]" {
                    break;
                }
                if compact.starts_with("#[cfg(test)]")
                    || compact.starts_with("#[cfg(all(test,")
                    || (compact.starts_with("#[cfg(all(")
                        && (compact.contains(",test)") || compact.contains(",test,")))
                {
                    saw_cfg_test = true;
                    continue;
                }
            }
            if !is_brace {
                let was = in_triple.is_some();
                in_triple = update_triple_quote_state(line, in_triple);
                if was || in_triple.is_some() {
                    continue;
                }
            }
            let masked = if is_brace {
                mask_brace_line(line, &mut in_bc)
            } else {
                mask_python_line(line)
            };
            if caller_lang == "rust" && (saw_cfg_test || in_cfg_test) {
                for ch in masked.chars() {
                    if ch == '{' {
                        in_cfg_test = true;
                        test_brace_depth += 1;
                    } else if ch == '}' && in_cfg_test {
                        test_brace_depth -= 1;
                        if test_brace_depth <= 0 {
                            in_cfg_test = false;
                            saw_cfg_test = false;
                            test_brace_depth = 0;
                        }
                    }
                }
                if masked.contains(';') && !in_cfg_test {
                    saw_cfg_test = false;
                }
                if in_cfg_test {
                    continue;
                }
            }

            let mt = masked.trim_start();
            // Skip declaration lines
            if mt.starts_with("def ")
                || mt.starts_with("async def ")
                || mt.starts_with("fn ")
                || mt.starts_with("pub fn ")
                || mt.starts_with("pub(crate) fn ")
                || mt.starts_with("pub(super) fn ")
                || mt.starts_with("pub async fn ")
                || mt.starts_with("async fn ")
                || mt.starts_with("func ")
                || mt.starts_with("function ")
                || mt.starts_with("export function ")
                || mt.starts_with("export async function ")
            {
                continue;
            }

            let mut search_from = 0usize;
            while let Some(rel_pos) = masked[search_from..].find(&call_needle) {
                let pos = search_from + rel_pos;
                search_from = pos + call_needle.len();

                let prev_ch = if pos > 0 {
                    masked[..pos].chars().next_back()
                } else {
                    None
                };
                if prev_ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    continue;
                }
                // Skip inline named function expressions / declarations (`parse: function _parse(...)`, `function* _gen(...)`, etc.)
                let before = masked[..pos].trim_end();
                let before_no_star = before.strip_suffix('*').unwrap_or(before).trim_end();
                let prev_word = before_no_star
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("");
                if matches!(prev_word, "function" | "fn" | "def" | "func") {
                    continue;
                }
                // Free functions are never method calls via `.` (except module-qualified calls in Python/Go/JS)
                if prev_ch == Some('.') {
                    if matches!(caller_lang, "rust" | "java" | "csharp" | "c" | "cpp") {
                        continue;
                    }
                    // For Python/Go/JS, only match if receiver matches target module stem
                    let recv = masked[..pos.saturating_sub(1)]
                        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    if !target_stem.is_empty() && !recv.eq_ignore_ascii_case(target_stem) {
                        continue;
                    }
                }
                // Rust path-qualified calls `Foo::bar(...)`: skip unless qualifier matches target module stem or `super`/`self`
                if caller_lang == "rust" && masked[..pos].ends_with("::") {
                    let qual = masked[..pos.saturating_sub(2)]
                        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    if !qual.is_empty()
                        && !qual.eq_ignore_ascii_case(target_stem)
                        && !matches!(qual, "self" | "super" | "crate")
                    {
                        continue;
                    }
                }

                // Extract balanced parentheses arguments on this single-line call expression
                let args_start = pos + call_needle.len();
                let mut depth = 1i32;
                let mut args_end = None;
                for (off, ch) in masked[args_start..].char_indices() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            args_end = Some(args_start + off);
                            break;
                        }
                    }
                }
                let Some(end_idx) = args_end else {
                    continue;
                };
                let args_slice = line.get(args_start..end_idx).unwrap_or("");
                let call_args = split_top_level_args(args_slice);
                if call_has_spread_arg(&call_args) {
                    continue;
                }
                let passed = call_args.len();
                if passed < sig_parts.min_arity || passed > sig_parts.max_arity {
                    violations.push(CodeViolation {
                        rule_id: "CALLER_SIGNATURE_BREAKAGE".to_string(),
                        severity: "warning".to_string(),
                        file: rel.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(line_no),
                        message: format!(
                            "Caller `{}` passes {} argument(s) to `{}`, which now expects {}..={} parameter(s).",
                            rel,
                            passed,
                            fn_span.name,
                            sig_parts.min_arity,
                            sig_parts.max_arity
                        ),
                        remediation: format!(
                            "Update call site at {}:{} or preserve backwards-compatible parameter arity on `{}`.",
                            rel, line_no, fn_span.name
                        ),
                    });
                    break;
                }
            }
        }
    }

    violations
}

use super::extract::extract_file_tests_raw;
use super::spec::{
    ExtractedTestCase, FileTestExtraction, HelperAudit, canonical_lang, finalize_helper_propagation,
};
use crate::foundation::text::{
    import_line_targets_file, is_test_file_path, normalize_line_endings, normalize_rel_path,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

fn lang_family_extensions(lang: &str) -> &'static [&'static str] {
    match lang {
        "python" => &["py"],
        "rust" => &["rs"],
        "go" => &["go"],
        "javascript" | "typescript" | "tsx" => &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"],
        _ => &[],
    }
}

fn strip_inline_comment<'a>(line: &'a str, lang: &str) -> &'a str {
    let marker: &[u8] = match lang {
        "python" => b"#",
        "javascript" | "typescript" | "tsx" | "rust" | "go" => b"//",
        _ => return line.trim(),
    };
    let bytes = line.as_bytes();
    let mut in_str: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'`' {
            in_str = Some(b);
            i += 1;
            continue;
        }
        if b == b'\'' {
            if lang == "rust" {
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                    i += 3;
                    continue;
                }
            } else {
                in_str = Some(b);
            }
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(marker) {
            return line[..i].trim();
        }
        i += 1;
    }
    line.trim()
}

fn clean_ident_token(tok: &str) -> &str {
    tok.trim()
        .trim_matches(['(', ')', '{', '}', ';', ','])
        .trim()
}

fn parse_local_imports_and_aliases(
    content: &str,
    lang: &str,
) -> (Vec<String>, HashMap<String, String>) {
    let mut import_stmts: Vec<String> = Vec::new();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut acc = String::new();
    let mut open_parens = 0i32;
    let mut open_braces = 0i32;

    let flush_stmt =
        |stmt: &str, out_stmts: &mut Vec<String>, out_aliases: &mut HashMap<String, String>| {
            let s = stmt.trim();
            if s.is_empty() {
                return;
            }
            out_stmts.push(s.to_string());
            match lang {
                "python" => {
                    if let Some((_, rhs)) = s.split_once(" import ") {
                        let clean = rhs.trim().trim_matches(['(', ')']);
                        for item in clean.split(',') {
                            if let Some((orig, alias)) = item.split_once(" as ") {
                                let o = clean_ident_token(orig);
                                let a = clean_ident_token(alias);
                                if !o.is_empty() && !a.is_empty() {
                                    out_aliases.insert(a.to_string(), o.to_string());
                                }
                            }
                        }
                    }
                }
                "javascript" | "typescript" | "tsx" => {
                    if let (Some(lbrace), Some(rbrace)) = (s.find('{'), s.rfind('}'))
                        && rbrace > lbrace
                    {
                        let inner = &s[lbrace + 1..rbrace];
                        let is_require = s.contains("require(");
                        for item in inner.split(',') {
                            let sep = if is_require { ":" } else { " as " };
                            if let Some((orig, alias)) = item.split_once(sep) {
                                let o = clean_ident_token(orig);
                                let a = clean_ident_token(alias);
                                if !o.is_empty() && !a.is_empty() {
                                    out_aliases.insert(a.to_string(), o.to_string());
                                }
                            }
                        }
                    }
                }
                "rust" => {
                    if let Some(body) = s.strip_prefix("use ") {
                        let body = body.trim().trim_end_matches(';');
                        for part in body.split([',', '{', '}']) {
                            if let Some((lhs, rhs)) = part.split_once(" as ") {
                                let o = clean_ident_token(lhs.rsplit("::").next().unwrap_or(lhs));
                                let a = clean_ident_token(rhs);
                                if !o.is_empty() && !a.is_empty() && a != "_" {
                                    out_aliases.insert(a.to_string(), o.to_string());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        };

    for raw_line in content.lines().take(1_500) {
        let stripped = strip_inline_comment(raw_line, lang);
        if stripped.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push(' ');
            acc.push_str(stripped);
            for ch in stripped.chars() {
                match ch {
                    '(' => open_parens += 1,
                    ')' => open_parens = (open_parens - 1).max(0),
                    '{' => open_braces += 1,
                    '}' => open_braces = (open_braces - 1).max(0),
                    _ => {}
                }
            }
            let done = open_parens == 0
                && open_braces == 0
                && (lang != "rust" || stripped.ends_with(';'))
                && (!matches!(lang, "javascript" | "typescript" | "tsx")
                    || stripped.contains("from ")
                    || stripped.contains("require(")
                    || stripped.ends_with(';'));
            if done || acc.len() > 2048 {
                let s = std::mem::take(&mut acc);
                open_parens = 0;
                open_braces = 0;
                flush_stmt(&s, &mut import_stmts, &mut aliases);
            }
            continue;
        }

        let starts_import = match lang {
            "python" => stripped.starts_with("from ") || stripped.starts_with("import "),
            "javascript" | "typescript" | "tsx" => {
                stripped.starts_with("import ")
                    || stripped.contains("require(")
                    || stripped.starts_with("const {")
                    || stripped.starts_with("let {")
            }
            "rust" => stripped.starts_with("use ") || stripped.starts_with("mod "),
            _ => false,
        };
        if !starts_import || (lang == "rust" && stripped.starts_with("mod ") && stripped.contains('{'))
        {
            continue;
        }
        let mut p = 0i32;
        let mut b = 0i32;
        for ch in stripped.chars() {
            match ch {
                '(' => p += 1,
                ')' => p = (p - 1).max(0),
                '{' => b += 1,
                '}' => b = (b - 1).max(0),
                _ => {}
            }
        }
        let needs_more = p > 0
            || b > 0
            || (lang == "rust" && !stripped.ends_with(';'))
            || (matches!(lang, "javascript" | "typescript" | "tsx")
                && stripped.starts_with("import ")
                && !stripped.contains("from ")
                && !stripped.contains('\'')
                && !stripped.contains('"'));
        if needs_more {
            acc.push_str(stripped);
            open_parens = p;
            open_braces = b;
        } else {
            flush_stmt(stripped, &mut import_stmts, &mut aliases);
        }
    }
    if !acc.is_empty() {
        flush_stmt(&acc, &mut import_stmts, &mut aliases);
    }
    (import_stmts, aliases)
}

fn is_unsafe_raw_include_spec(spec: &str) -> bool {
    spec.is_empty()
        || spec.contains('\0')
        || spec.starts_with('/')
        || spec.starts_with('\\')
        || spec.contains(':')
        || Path::new(spec).is_absolute()
}

fn collect_explicit_import_candidates<F: FnMut(PathBuf, u8)>(
    import_lines: &[String],
    lang: &str,
    exts: &[&str],
    canon_repo: &Path,
    parent_dir: &Path,
    push_if_valid: &mut F,
) {
    for imp in import_lines {
        if lang == "python"
            && let Some(after_from) = imp.strip_prefix("from ")
            && let Some((mod_part, _)) = after_from.split_once(" import ")
        {
            let mod_trim = mod_part.trim();
            let leading_dots = mod_trim.chars().take_while(|&c| c == '.').count();
            let stripped = &mod_trim[leading_dots..];
            if !is_unsafe_raw_include_spec(stripped) && !stripped.contains("..") {
                let mut base_dir = parent_dir.to_path_buf();
                if leading_dots > 1 {
                    for _ in 0..(leading_dots - 1) {
                        if let Some(p) = base_dir.parent()
                            && p.starts_with(canon_repo)
                        {
                            base_dir = p.to_path_buf();
                        } else {
                            break;
                        }
                    }
                }
                if !stripped.is_empty() {
                    let rel_mod = stripped.replace('.', "/");
                    push_if_valid(base_dir.join(format!("{}.py", rel_mod)), 0);
                    push_if_valid(base_dir.join(&rel_mod).join("__init__.py"), 0);
                    if leading_dots == 0 {
                        push_if_valid(canon_repo.join(format!("{}.py", rel_mod)), 0);
                    }
                } else if leading_dots >= 1
                    && let Some((_, rhs)) = after_from.split_once(" import ")
                {
                    for item in rhs.trim().trim_matches(['(', ')']).split(',') {
                        let mod_name = clean_ident_token(item.split(" as ").next().unwrap_or(item));
                        if !mod_name.is_empty()
                            && mod_name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            push_if_valid(base_dir.join(format!("{}.py", mod_name)), 0);
                            push_if_valid(base_dir.join(mod_name).join("__init__.py"), 0);
                        }
                    }
                }
            }
        } else if lang == "rust"
            && let Some(rest) = imp.strip_prefix("mod ")
        {
            let ident = clean_ident_token(rest);
            if !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                push_if_valid(parent_dir.join(format!("{}.rs", ident)), 0);
                push_if_valid(parent_dir.join(ident).join("mod.rs"), 0);
            }
        } else if matches!(lang, "javascript" | "typescript" | "tsx")
            && let Some(q_start) = imp.find(['\'', '"'])
        {
            let q = imp.as_bytes()[q_start] as char;
            if let Some(q_end) = imp[q_start + 1..].find(q) {
                let spec = &imp[q_start + 1..q_start + 1 + q_end];
                let allowed_rel = if let Some(rest) = spec.strip_prefix("./") {
                    !is_unsafe_raw_include_spec(rest) && !rest.contains("..")
                } else if let Some(rest) = spec.strip_prefix("../") {
                    !is_unsafe_raw_include_spec(rest) && !rest.contains("..")
                } else {
                    false
                };
                if allowed_rel {
                    let base = parent_dir.join(spec);
                    push_if_valid(base.clone(), 0);
                    for ext in exts {
                        let mut with_ext = base.as_os_str().to_os_string();
                        with_ext.push(".");
                        with_ext.push(ext);
                        push_if_valid(PathBuf::from(with_ext), 0);
                        push_if_valid(base.join(format!("index.{}", ext)), 0);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_dir_sibling_candidates<F: FnMut(PathBuf, u8)>(
    canon_repo: &Path,
    parent_dir: &Path,
    norm_rel: &str,
    self_name: &str,
    exts: &[&str],
    import_lines: &[String],
    push_if_valid: &mut F,
) {
    let mut scan_dirs: Vec<PathBuf> = vec![parent_dir.to_path_buf()];
    let common_dir = parent_dir.join("common");
    if let Ok(canon_common) = common_dir.canonicalize()
        && canon_common.starts_with(canon_repo)
        && canon_common.is_dir()
    {
        scan_dirs.push(canon_common);
    }
    if let Some(gp) = parent_dir.parent()
        && gp.starts_with(canon_repo)
        && gp != parent_dir
    {
        for special in [
            "conftest.py",
            "mod.rs",
            "lib.rs",
            "tests.rs",
            "test.rs",
            "common.rs",
            "helpers.py",
            "helper.py",
        ] {
            push_if_valid(gp.join(special), 1);
        }
    }

    let mut dir_siblings: Vec<PathBuf> = Vec::new();
    for d in scan_dirs {
        if let Ok(entries) = std::fs::read_dir(&d) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n != self_name || d != parent_dir)
                {
                    dir_siblings.push(p);
                }
            }
        }
    }
    dir_siblings.sort();

    let mut imported_siblings: Vec<PathBuf> = Vec::new();
    let mut harness_siblings: Vec<PathBuf> = Vec::new();
    let mut regular_siblings: Vec<PathBuf> = Vec::new();
    for p in dir_siblings {
        let ok_ext = p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| exts.iter().any(|x| x.eq_ignore_ascii_case(e)));
        if !ok_ext {
            continue;
        }
        let p_rel = normalize_rel_path(&p.strip_prefix(canon_repo).unwrap_or(&p).to_string_lossy());
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let cand_stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let cand_module = p_rel
            .rsplit_once('.')
            .map(|(lhs, _)| lhs)
            .unwrap_or(&p_rel)
            .trim_end_matches("/__init__")
            .replace('/', ".");
        let targeted_by_import = !import_lines.is_empty()
            && import_lines.iter().any(|line| {
                import_line_targets_file(line, norm_rel, &p_rel, &cand_module, cand_stem)
            });
        let is_harness = matches!(
            fname.as_str(),
            "conftest.py" | "mod.rs" | "common.rs" | "test.rs" | "tests.rs" | "lib.rs"
        ) || fname.starts_with("helper")
            || fname.starts_with("util")
            || fname.starts_with("common")
            || fname.starts_with("fixture");
        if targeted_by_import {
            imported_siblings.push(p);
        } else if is_harness {
            harness_siblings.push(p);
        } else {
            regular_siblings.push(p);
        }
    }
    for p in imported_siblings {
        push_if_valid(p, 0);
    }
    for p in harness_siblings {
        push_if_valid(p, 1);
    }
    for p in regular_siblings {
        push_if_valid(p, 2);
    }
}

/// Bounded Core-4 1-hop sibling & locally-imported AST helper collector with canonical
/// repository jail enforcement (`<= 24` files, `<= 256 KB` each, `<= 150 ms` deadline).
pub(super) fn resolve_repo_ast_helpers(
    repo_root: &Path,
    norm_rel: &str,
    content: &str,
    lang: &str,
) -> (HashMap<String, HelperAudit>, HashMap<String, String>) {
    let exts = lang_family_extensions(lang);
    if exts.is_empty() {
        return (HashMap::new(), HashMap::new());
    }
    let Ok(canon_repo) = repo_root.canonicalize() else {
        return (HashMap::new(), HashMap::new());
    };
    let t0 = std::time::Instant::now();
    let deadline_ms = 150u128;

    let (import_lines, mut aliases) = parse_local_imports_and_aliases(content, lang);
    let rel_path = Path::new(norm_rel);
    let canon_self = repo_root.join(rel_path).canonicalize().ok();
    let self_name = rel_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let parent_dir = if parent_rel.as_os_str().is_empty() {
        canon_repo.clone()
    } else {
        canon_repo.join(parent_rel)
    };

    let canon_parent_dir = parent_dir.canonicalize().ok();
    let mut all_candidates: Vec<(PathBuf, u8)> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut push_if_valid = |p: PathBuf, tier: u8| {
        let Ok(canon_p) = p.canonicalize() else {
            return;
        };
        if !canon_p.starts_with(&canon_repo) || !canon_p.is_file() {
            return;
        }
        if canon_self.as_ref().is_some_and(|s| s == &canon_p) {
            return;
        }
        // Skip imported production subject-under-test files outside the test directory
        // so production `check*` functions are never confused with hollowed test helpers.
        let rel_cand = normalize_rel_path(&canon_p.strip_prefix(&canon_repo).unwrap_or(&canon_p).to_string_lossy());
        let in_same_dir = canon_parent_dir.as_ref().is_some_and(|d| canon_p.parent() == Some(d.as_path()));
        let lc = rel_cand.to_ascii_lowercase();
        let is_test_or_helper = is_test_file_path(&rel_cand)
            || ["/test", "__tests__/", "helper", "fixture", "support/", "conftest", "assert"].iter().any(|k| lc.contains(k))
            || lc.starts_with("test");
        if !in_same_dir && !is_test_or_helper {
            return;
        }
        let ok_ext = canon_p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| exts.iter().any(|x| x.eq_ignore_ascii_case(e)));
        if !ok_ext {
            return;
        }
        if seen_paths.insert(canon_p.clone()) {
            all_candidates.push((canon_p, tier));
        }
    };

    collect_explicit_import_candidates(
        &import_lines,
        lang,
        exts,
        &canon_repo,
        &parent_dir,
        &mut push_if_valid,
    );
    collect_dir_sibling_candidates(
        &canon_repo,
        &parent_dir,
        norm_rel,
        self_name,
        exts,
        &import_lines,
        &mut push_if_valid,
    );

    let mut tier_helpers: [HashMap<String, HelperAudit>; 3] = Default::default();
    let mut tier_hollow: [HashSet<String>; 3] = Default::default();

    for (sib, tier) in all_candidates.into_iter().take(24) {
        if t0.elapsed().as_millis() >= deadline_ms {
            break;
        }
        let Ok(meta) = std::fs::metadata(&sib) else {
            continue;
        };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let Ok(sib_content) = std::fs::read_to_string(&sib) else {
            continue;
        };
        let sib_rel = normalize_rel_path(
            &sib.strip_prefix(&canon_repo)
                .unwrap_or(&sib)
                .to_string_lossy(),
        );
        let (_, sib_aliases) = parse_local_imports_and_aliases(&sib_content, lang);
        for (a, o) in sib_aliases {
            aliases.entry(a).or_insert(o);
        }

        let ext = extract_file_tests_raw(&sib_content, &sib_rel);
        let t_idx = (tier as usize).min(2);
        for (name, info) in ext.helpers {
            if !info.has_real_assertions
                && info.called_fns.is_empty()
                && info.named_helper_calls.is_empty()
            {
                tier_hollow[t_idx].insert(name.clone());
            }
            let entry = tier_helpers[t_idx].entry(name).or_default();
            entry.has_real_assertions |= info.has_real_assertions;
            entry.called_fns.extend(info.called_fns);
            entry.named_helper_calls.extend(info.named_helper_calls);
        }
    }

    for t_idx in 0..3 {
        for hollow_name in &tier_hollow[t_idx] {
            if let Some(entry) = tier_helpers[t_idx].get_mut(hollow_name) {
                entry.has_real_assertions = false;
                entry.called_fns.clear();
                entry.named_helper_calls.clear();
            }
        }
    }
    let mut helpers = std::mem::take(&mut tier_helpers[2]);
    for (k, v) in std::mem::take(&mut tier_helpers[1]) {
        helpers.insert(k, v);
    }
    for (k, v) in std::mem::take(&mut tier_helpers[0]) {
        helpers.insert(k, v);
    }

    (helpers, aliases)
}

pub(super) fn extract_file_tests_with_repo(
    content: &str,
    rel_file: &str,
    repo_root: Option<&Path>,
) -> FileTestExtraction {
    let mut raw = extract_file_tests_raw(content, rel_file);
    let Some(root) = repo_root else {
        finalize_helper_propagation(&mut raw, &HashMap::new(), &HashMap::new());
        return raw;
    };
    if raw.cases.is_empty() {
        return raw;
    }
    let norm = normalize_line_endings(content);
    let norm_rel = normalize_rel_path(rel_file);
    let lang = canonical_lang(&norm_rel, &norm);
    let (extra_helpers, aliases) = resolve_repo_ast_helpers(root, &norm_rel, &norm, lang);
    finalize_helper_propagation(&mut raw, &extra_helpers, &aliases);
    raw
}

/// Repo-aware variant of `extract_test_cases` enabling Core-4 1-hop sibling/imported helper AST resolution.
pub fn extract_test_cases_with_repo(
    content: &str,
    rel_file: &str,
    repo_root: Option<&Path>,
) -> Vec<ExtractedTestCase> {
    extract_file_tests_with_repo(content, rel_file, repo_root)
        .cases
        .into_iter()
        .map(|(case, _)| case)
        .collect()
}

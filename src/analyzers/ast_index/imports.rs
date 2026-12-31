use super::cache::CachedFileSummary;
use super::resolve::parse_source_content;
use crate::foundation::fs_util::{read_bounded_source_file, walk_repo_files};
use crate::foundation::text::{
    import_line_targets_file, is_declaration_file, is_test_file_path, module_path_from_rel,
};
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{FunctionSpan, ParsedFileSummary};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(super) fn dir_from_rel(rel_path: &str) -> String {
    Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .replace('\\', "/")
}

pub(super) fn stem_from_rel(rel_path: &str) -> String {
    Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

fn split_ident_words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .collect()
}

fn resolve_relative_module_path(src_rel: &str, rel_spec: &str) -> String {
    let src_dir_owned = dir_from_rel(src_rel);
    let rel_spec_norm = rel_spec.replace('\\', "/");
    let mut stack: Vec<&str> = src_dir_owned
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    for seg in rel_spec_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn strip_js_ts_ext(spec: &str) -> &str {
    for ext in [".tsx", ".mts", ".cts", ".ts", ".jsx", ".mjs", ".cjs", ".js"] {
        if let Some(stripped) = spec.strip_suffix(ext) {
            return stripped;
        }
    }
    spec
}

pub(super) fn import_line_targets_symbol(
    imp: &str,
    cand_module: &str,
    cand_rel: &str,
    cand_stem: &str,
    cand_short: &str,
    cand_class: Option<&str>,
) -> bool {
    let norm_imp = imp.trim();
    if norm_imp.is_empty() {
        return false;
    }
    let clean_rel_no_ext = cand_rel
        .rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(cand_rel)
        .replace('\\', "/");
    let full_dotted = clean_rel_no_ext
        .trim_end_matches("/__init__")
        .replace('/', ".");
    let words = split_ident_words(norm_imp);
    let mod_parts: Vec<&str> = cand_module.split('.').filter(|s| !s.is_empty()).collect();

    if let Some(after_from) = norm_imp.strip_prefix("from ") {
        let mod_spec = after_from
            .split(" import ")
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('.');
        let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
        let mod_hit = !mod_spec.is_empty()
            && (cand_module == mod_spec
                || full_dotted == mod_spec
                || format!("src.{}", cand_module) == mod_spec
                || format!("lib.{}", cand_module) == mod_spec
                || cand_module.ends_with(&format!(".{}", mod_spec))
                || cand_stem == mod_spec);
        if !mod_hit {
            false
        } else if sym_spec.is_empty() || sym_spec.contains('*') {
            true
        } else {
            let sym_words = split_ident_words(sym_spec);
            sym_words.contains(&cand_short)
                || cand_class.is_some_and(|c| sym_words.contains(&c))
                || sym_words.contains(&cand_stem)
        }
    } else if let Some(after_use) = norm_imp.strip_prefix("use ") {
        let use_clean = after_use.trim_end_matches(';').trim();
        let mod_hit = use_clean.contains(cand_stem)
            || (!mod_parts.is_empty()
                && mod_parts.iter().any(|p| *p != "src" && use_clean.contains(p)));
        if !mod_hit {
            false
        } else if let Some(brace_start) = use_clean.find('{') {
            let inside = &use_clean[brace_start..];
            let sym_words = split_ident_words(inside);
            sym_words.contains(&cand_short) || cand_class.is_some_and(|c| sym_words.contains(&c))
        } else {
            let tail = use_clean.rsplit("::").next().unwrap_or("");
            tail == "*" || tail == cand_stem || tail == cand_short || cand_class == Some(tail)
        }
    } else if norm_imp.starts_with("import ") {
        let imp_body = norm_imp.trim_start_matches("import ").trim_end_matches(';');
        if let Some((sym_part, from_part)) = imp_body.split_once(" from ") {
            let from_clean = from_part
                .trim()
                .trim_matches(|c| matches!(c, '\'' | '"'));
            let from_no_ext = strip_js_ts_ext(from_clean);
            let from_stem = Path::new(from_no_ext)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let from_norm = from_no_ext
                .trim_start_matches("./")
                .trim_start_matches("../");
            let mod_hit = (!from_norm.is_empty() && clean_rel_no_ext.ends_with(from_norm))
                || (!from_stem.is_empty() && from_stem == cand_stem);
            if !mod_hit {
                false
            } else if sym_part.contains('*') {
                true
            } else {
                let sym_words = split_ident_words(sym_part);
                sym_words.contains(&cand_short)
                    || cand_class.is_some_and(|c| sym_words.contains(&c))
                    || sym_words.contains(&cand_stem)
            }
        } else {
            (!cand_module.is_empty() && imp_body.contains(cand_module))
                || (!cand_stem.is_empty() && words.contains(&cand_stem))
        }
    } else {
        (!cand_module.is_empty() && norm_imp.contains(cand_module))
            || (!cand_stem.is_empty() && words.contains(&cand_stem))
    }
}

struct FileImportMeta {
    file_id: String,
    rel_path: String,
    module_name: String,
    stem: String,
}

struct ImportCandidateIndex {
    by_rel_no_ext: HashMap<String, Vec<usize>>,
    by_dir: HashMap<String, Vec<usize>>,
    by_dir_tail: HashMap<String, Vec<usize>>,
    by_stem: HashMap<String, Vec<usize>>,
    by_mod_suffix: HashMap<String, Vec<usize>>,
}

fn strip_ext_rel(path: &str) -> String {
    path.rsplit_once('.')
        .map(|(lhs, _)| lhs)
        .unwrap_or(path)
        .replace('\\', "/")
}

fn insert_dotted_suffixes(map: &mut HashMap<String, Vec<usize>>, dotted: &str, idx: usize) {
    if dotted.is_empty() {
        return;
    }
    map.entry(dotted.to_string()).or_default().push(idx);
    let mut rest = dotted;
    while let Some((_, tail)) = rest.split_once('.') {
        if tail.is_empty() {
            break;
        }
        map.entry(tail.to_string()).or_default().push(idx);
        rest = tail;
    }
}

impl ImportCandidateIndex {
    fn build(files: &[FileImportMeta]) -> Self {
        let mut by_rel_no_ext: HashMap<String, Vec<usize>> = HashMap::with_capacity(files.len());
        let mut by_dir: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_dir_tail: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_stem: HashMap<String, Vec<usize>> = HashMap::with_capacity(files.len());
        let mut by_mod_suffix: HashMap<String, Vec<usize>> =
            HashMap::with_capacity(files.len() * 2);

        for (idx, meta) in files.iter().enumerate() {
            let clean_rel_no_ext = strip_ext_rel(&meta.rel_path);
            let full_dotted = clean_rel_no_ext
                .trim_end_matches("/__init__")
                .replace('/', ".");
            let cand_dir = dir_from_rel(&meta.rel_path);
            let cand_dir_tail = cand_dir.rsplit('/').next().unwrap_or("");

            by_rel_no_ext
                .entry(clean_rel_no_ext)
                .or_default()
                .push(idx);
            by_dir.entry(cand_dir.clone()).or_default().push(idx);
            if !cand_dir_tail.is_empty() {
                by_dir_tail
                    .entry(cand_dir_tail.to_string())
                    .or_default()
                    .push(idx);
            }
            if !meta.stem.is_empty() {
                by_stem.entry(meta.stem.clone()).or_default().push(idx);
            }
            if !meta.module_name.is_empty() {
                insert_dotted_suffixes(&mut by_mod_suffix, &meta.module_name, idx);
                by_mod_suffix
                    .entry(format!("src.{}", meta.module_name))
                    .or_default()
                    .push(idx);
                by_mod_suffix
                    .entry(format!("lib.{}", meta.module_name))
                    .or_default()
                    .push(idx);
            }
            if !full_dotted.is_empty() {
                insert_dotted_suffixes(&mut by_mod_suffix, &full_dotted, idx);
            }
        }

        Self {
            by_rel_no_ext,
            by_dir,
            by_dir_tail,
            by_stem,
            by_mod_suffix,
        }
    }

    fn push_bucket(
        bucket: Option<&Vec<usize>>,
        stamps: &mut [u32],
        cur_stamp: u32,
        out: &mut Vec<usize>,
    ) {
        if let Some(indices) = bucket {
            for &idx in indices {
                if stamps[idx] != cur_stamp {
                    stamps[idx] = cur_stamp;
                    out.push(idx);
                }
            }
        }
    }

    fn collect_candidates(
        &self,
        imp: &str,
        src_rel: &str,
        stamps: &mut [u32],
        cur_stamp: u32,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        let norm_imp = imp.trim();
        if norm_imp.is_empty() {
            return;
        }

        if let Some(after_from) = norm_imp.strip_prefix("from ") {
            let mod_raw = after_from.split(" import ").next().unwrap_or("").trim();
            let sym_spec = after_from.split(" import ").nth(1).unwrap_or("").trim();
            let leading_dots = mod_raw.chars().take_while(|&c| c == '.').count();
            if leading_dots > 0 {
                let src_dir_owned = dir_from_rel(src_rel);
                let mut base_parts: Vec<&str> = src_dir_owned
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                for _ in 1..leading_dots {
                    base_parts.pop();
                }
                let mod_after_dots = mod_raw.trim_start_matches('.');
                if mod_after_dots.is_empty() {
                    let base_dir = base_parts.join("/");
                    Self::push_bucket(self.by_dir.get(&base_dir), stamps, cur_stamp, out);
                    return;
                }
                let rel_mod_path = mod_after_dots.replace('.', "/");
                if !base_parts.is_empty() {
                    base_parts.push(&rel_mod_path);
                } else {
                    base_parts = rel_mod_path.split('/').collect();
                }
                let target_prefix = base_parts.join("/");
                Self::push_bucket(
                    self.by_rel_no_ext.get(&target_prefix),
                    stamps,
                    cur_stamp,
                    out,
                );
                Self::push_bucket(
                    self.by_rel_no_ext.get(&format!("{}/__init__", target_prefix)),
                    stamps,
                    cur_stamp,
                    out,
                );
                Self::push_bucket(self.by_dir.get(&target_prefix), stamps, cur_stamp, out);
                return;
            }
            if !mod_raw.is_empty() {
                Self::push_bucket(self.by_mod_suffix.get(mod_raw), stamps, cur_stamp, out);
                if !sym_spec.is_empty() {
                    for w in split_ident_words(sym_spec) {
                        Self::push_bucket(self.by_stem.get(w), stamps, cur_stamp, out);
                    }
                }
            }
            return;
        }

        if let Some(after_use) = norm_imp.strip_prefix("use ") {
            let use_clean = after_use.trim_end_matches(';').trim();
            if use_clean.starts_with("std::") || use_clean.starts_with("core::") {
                return;
            }
            let path_part = use_clean.split('{').next().unwrap_or(use_clean);
            for seg in path_part
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Self::push_bucket(self.by_stem.get(seg), stamps, cur_stamp, out);
                Self::push_bucket(self.by_dir_tail.get(seg), stamps, cur_stamp, out);
            }
            if let Some(brace_start) = use_clean.find('{') {
                for w in split_ident_words(&use_clean[brace_start..]) {
                    Self::push_bucket(self.by_stem.get(w), stamps, cur_stamp, out);
                    Self::push_bucket(self.by_dir_tail.get(w), stamps, cur_stamp, out);
                }
            }
            return;
        }

        if let Some(after_import) = norm_imp.strip_prefix("import ") {
            let imp_body = after_import.trim_end_matches(';').trim();
            if let Some((_, from_part)) = imp_body.split_once(" from ") {
                let from_clean = from_part
                    .trim()
                    .trim_matches(|c| matches!(c, '\'' | '"'));
                let from_no_ext = strip_js_ts_ext(from_clean);
                if from_no_ext.starts_with('.') {
                    let resolved = resolve_relative_module_path(src_rel, from_no_ext);
                    Self::push_bucket(self.by_rel_no_ext.get(&resolved), stamps, cur_stamp, out);
                    Self::push_bucket(
                        self.by_rel_no_ext.get(&format!("{}/index", resolved)),
                        stamps,
                        cur_stamp,
                        out,
                    );
                    return;
                }
                let from_norm = from_no_ext.trim_start_matches('/');
                if !from_norm.is_empty() {
                    Self::push_bucket(self.by_rel_no_ext.get(from_norm), stamps, cur_stamp, out);
                    Self::push_bucket(
                        self.by_rel_no_ext.get(&format!("{}/index", from_norm)),
                        stamps,
                        cur_stamp,
                        out,
                    );
                    if let Some((_, tail)) = from_norm.rsplit_once('/') {
                        Self::push_bucket(self.by_stem.get(tail), stamps, cur_stamp, out);
                    }
                }
                return;
            }
            if imp_body.starts_with('"') || imp_body.starts_with('`') {
                let q = imp_body.trim_matches(|c| matches!(c, '"' | '`')).trim();
                if !q.is_empty() {
                    Self::push_bucket(self.by_dir.get(q), stamps, cur_stamp, out);
                    let tail = q.rsplit('/').next().unwrap_or(q);
                    Self::push_bucket(self.by_dir_tail.get(tail), stamps, cur_stamp, out);
                }
                return;
            }
            for part in imp_body.split(',') {
                let mod_tok = part.split(" as ").next().unwrap_or(part).trim();
                if !mod_tok.is_empty() {
                    Self::push_bucket(self.by_mod_suffix.get(mod_tok), stamps, cur_stamp, out);
                }
            }
        }
    }
}

/// Computes `(src_file_id, dst_file_id)` import edges in O(N) using the 5-key candidate index
/// verified by [`import_line_targets_file`].
pub fn match_import_edges_indexed(summaries: &[CachedFileSummary]) -> Vec<(String, String)> {
    let file_meta_list: Vec<FileImportMeta> = summaries
        .iter()
        .map(|s| FileImportMeta {
            file_id: format!("FILE:{}", s.rel_path),
            rel_path: s.rel_path.clone(),
            module_name: module_path_from_rel(&s.rel_path),
            stem: stem_from_rel(&s.rel_path),
        })
        .collect();

    let index = ImportCandidateIndex::build(&file_meta_list);
    let mut stamps: Vec<u32> = vec![0; file_meta_list.len()];
    let mut cur_stamp: u32 = 0;
    let mut candidates: Vec<usize> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut edges: Vec<(String, String)> = Vec::new();

    for summary in summaries {
        let src_file_id = format!("FILE:{}", summary.rel_path);
        for imp in &summary.imports {
            cur_stamp = cur_stamp.wrapping_add(1);
            if cur_stamp == 0 {
                stamps.fill(0);
                cur_stamp = 1;
            }
            index.collect_candidates(
                imp,
                &summary.rel_path,
                &mut stamps,
                cur_stamp,
                &mut candidates,
            );
            for &cand_idx in &candidates {
                let meta = &file_meta_list[cand_idx];
                if meta.rel_path != summary.rel_path
                    && import_line_targets_file(
                        imp,
                        &summary.rel_path,
                        &meta.rel_path,
                        &meta.module_name,
                        &meta.stem,
                    )
                    && seen.insert((src_file_id.clone(), meta.file_id.clone()))
                {
                    edges.push((src_file_id.clone(), meta.file_id.clone()));
                }
            }
        }
    }
    edges
}

pub(crate) fn collect_callers_for_symbol(
    repo_path: &Path,
    resolved_rel: &str,
    effective_tid: &str,
    clean_sym: &str,
    short_sym: &str,
    matched_fn: Option<&FunctionSpan>,
    parsed: &ParsedFileSummary,
) -> Vec<String> {
    let mut callers = Vec::new();
    if short_sym.is_empty() {
        return callers;
    }
    let dot_suffix = format!(".{}", short_sym);
    let matched_fn_id = matched_fn.map(|f| f.function_id.as_str());

    for f in &parsed.functions {
        let is_self = f.function_id == effective_tid
            || matched_fn_id == Some(f.function_id.as_str())
            || f.name == clean_sym;
        if !is_self
            && f.calls
                .iter()
                .any(|c| c == clean_sym || c == short_sym || c.ends_with(&dot_suffix))
        {
            callers.push(f.function_id.clone());
        }
    }

    let mut other_files: Vec<(PathBuf, String, String)> = Vec::new();
    for entry in walk_repo_files(repo_path, Some(12), false) {
        if let Some(ext) = entry.path().extension().and_then(|s| s.to_str())
            && let Some(lang) = detect_language_for_ext(ext)
        {
            let rel = entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if rel != resolved_rel && !is_declaration_file(&rel) && !is_test_file_path(&rel) {
                other_files.push((entry.path().to_path_buf(), rel, lang.to_string()));
                if other_files.len() >= 400 {
                    break;
                }
            }
        }
    }
    other_files.sort_by(|a, b| a.1.cmp(&b.1));

    let matched_summaries: Vec<ParsedFileSummary> = other_files
        .par_iter()
        .filter_map(|(abs_p, rel_p, lang)| {
            let txt = read_bounded_source_file(abs_p)?;
            if !txt.contains(short_sym) {
                return None;
            }
            Some(parse_source_content(&txt, rel_p, lang))
        })
        .collect();

    let target_mod = module_path_from_rel(resolved_rel);
    let target_stem = stem_from_rel(resolved_rel);
    let target_dir = dir_from_rel(resolved_rel);
    let target_cls = clean_sym.rsplit_once('.').map(|(c, _)| c);
    let total_short_defs = parsed
        .functions
        .iter()
        .filter(|f| f.name.split('.').next_back() == Some(short_sym))
        .count()
        + matched_summaries
            .iter()
            .flat_map(|s| s.functions.iter())
            .filter(|f| f.name.split('.').next_back() == Some(short_sym))
            .count();

    for summary in &matched_summaries {
        let summary_has_own_short = summary
            .functions
            .iter()
            .any(|f| f.name.split('.').next_back() == Some(short_sym));
        let imports_target = summary.imports.iter().any(|imp| {
            import_line_targets_symbol(
                imp,
                &target_mod,
                resolved_rel,
                &target_stem,
                short_sym,
                target_cls,
            )
        });
        let same_go_pkg =
            summary.language == "go" && dir_from_rel(&summary.rel_path) == target_dir;
        let stem_prefix = format!("{}.", target_stem);

        for f in &summary.functions {
            let has_stem_qualified_call =
                !target_stem.is_empty() && f.calls.iter().any(|c| c.starts_with(&stem_prefix));
            let scope_allows_cross_file = if summary_has_own_short || total_short_defs > 1 {
                imports_target || same_go_pkg || has_stem_qualified_call
            } else {
                true
            };

            if scope_allows_cross_file
                && f.calls
                    .iter()
                    .any(|c| c == clean_sym || c == short_sym || c.ends_with(&dot_suffix))
                && !callers.contains(&f.function_id)
            {
                callers.push(f.function_id.clone());
            }
        }
    }

    callers
}

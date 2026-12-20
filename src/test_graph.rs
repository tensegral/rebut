use crate::ast_graph::{
    detect_language_for_ext, is_brace_language_source, mask_brace_line, mask_python_line,
    module_path_from_rel, read_bounded_source_file,
};
use crate::config::{
    FileLockGuard, RebutConfig, atomic_write_locked, current_agent_role, normalize_line_endings,
    normalize_rel_path, normalized_ast_sha256, now_utc_iso8601, rebut_specs_dir,
    read_specs_roots, sha256_hex,
};
use crate::memory_cls::GraphMemoryManager;
pub use crate::models::is_proof_qualifying;
use crate::models::{
    AxiomEntry, DoctorIssue, GraphEdge, GraphNode, LessonEntry, RepoGraph, TestProofBinding,
    VerifiedTestFn,
};
use crate::skill_graph::symbols_match;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TestGraphStore {
    pub schema_version: String,
    #[serde(default)]
    pub bindings: Vec<TestProofBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub archived: Vec<TestProofBinding>,
}

impl Default for TestGraphStore {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            bindings: Vec::new(),
            archived: Vec::new(),
        }
    }
}

pub fn test_graph_store_path(repo_path: &Path) -> PathBuf {
    let cfg = RebutConfig::load(repo_path);
    rebut_specs_dir(repo_path, &cfg).join("test_graph.json")
}

pub fn load_test_graph_store(repo_path: &Path) -> TestGraphStore {
    let cfg = RebutConfig::load(repo_path);
    for root in read_specs_roots(repo_path, &cfg) {
        let p = root.join("test_graph.json");
        match fs::read_to_string(&p) {
            Ok(raw) => match serde_json::from_str::<TestGraphStore>(&raw) {
                Ok(parsed) => return parsed,
                Err(e) => crate::diag::warn(
                    "state",
                    format!("Corrupt test graph store {}: {}", p.display(), e),
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => crate::diag::warn(
                "state",
                format!("Failed to read test graph store {}: {}", p.display(), e),
            ),
        }
    }
    TestGraphStore::default()
}

pub fn save_test_graph_store(repo_path: &Path, store: &TestGraphStore) -> Result<(), String> {
    let p = test_graph_store_path(repo_path);
    let body = serde_json::to_string_pretty(store)
        .map_err(|e| format!("Failed to serialize test_graph.json: {}", e))?;
    atomic_write_locked(repo_path, ".test_graph.lock", &p, &body)
}

pub(crate) fn body_contains_assertions(fn_source: &str) -> bool {
    crate::test_integrity::has_real_assertions_in_snippet(fn_source, "")
}

/// Extracts named test functions/cases from a test file (or inline Rust `#[test]` cases)
/// along with raw and normalized-AST SHA-256 hashes and real AST assertion counts.
pub fn extract_verified_test_functions(
    test_content: &str,
    rel_test_file: &str,
) -> Vec<VerifiedTestFn> {
    crate::test_integrity::extract_test_cases(test_content, rel_test_file)
        .into_iter()
        .map(|case| VerifiedTestFn {
            name: case.name,
            test_fn_sha256: case.test_fn_sha256,
            line_start: case.line_start,
            line_end: case.line_end,
            has_assertions: case.has_real_assertions,
            normalized_ast_sha256: Some(case.normalized_ast_sha256),
            assertion_count: Some(case.assertion_count),
        })
        .collect()
}

fn symbol_needles_for_attribution(symbol_id: &str) -> Vec<String> {
    let trimmed = symbol_id.trim();
    if trimmed.is_empty() || trimmed.starts_with("FILE:") {
        return Vec::new();
    }
    let after_file = trimmed.rsplit("::").next().unwrap_or(trimmed);
    let clean = after_file
        .strip_prefix("FUNC:")
        .or_else(|| after_file.strip_prefix("CLASS:"))
        .unwrap_or(after_file)
        .trim();
    if clean.is_empty() {
        return Vec::new();
    }
    let mut needles = Vec::new();
    let short = clean.split('.').next_back().unwrap_or(clean);
    if !short.is_empty() {
        needles.push(short.to_string());
    }
    if clean != short {
        needles.push(clean.to_string());
    }
    if short.starts_with("__")
        && short.ends_with("__")
        && let Some((cls_prefix, _)) = clean.rsplit_once('.')
    {
        let cls_short = cls_prefix.split('.').next_back().unwrap_or(cls_prefix);
        if !cls_short.is_empty() && !needles.iter().any(|n| n == cls_short) {
            needles.push(cls_short.to_string());
        }
    }
    needles
}

fn body_mentions_any_needle(body: &str, is_brace: bool, needles: &[String]) -> bool {
    if needles.is_empty() {
        return false;
    }
    let mut in_bc = false;
    let masked_lines: Vec<String> = body
        .lines()
        .map(|l| {
            if is_brace {
                mask_brace_line(l, &mut in_bc)
            } else {
                mask_python_line(l)
            }
        })
        .collect();
    let masked = masked_lines.join("\n");
    for needle in needles {
        let escaped = regex::escape(needle);
        if let Ok(re) = Regex::new(&format!(r"\b{}\b", escaped))
            && re.is_match(&masked)
        {
            return true;
        }
    }
    false
}

/// Extracts verified test functions scoped to `target_symbol` (for `FUNC:...` targets),
/// falling back to all test functions in `test_content` when zero functions directly call/mention it.
pub fn extract_verified_test_functions_for_symbol(
    test_content: &str,
    rel_test_file: &str,
    target_symbol: Option<&str>,
) -> Vec<VerifiedTestFn> {
    let all_fns = extract_verified_test_functions(test_content, rel_test_file);
    let Some(sym) = target_symbol.map(str::trim).filter(|s| !s.is_empty()) else {
        return all_fns;
    };
    if sym.starts_with("FILE:") {
        return all_fns;
    }
    let needles = symbol_needles_for_attribution(sym);
    if needles.is_empty() {
        return all_fns;
    }

    let norm_content = normalize_line_endings(test_content);
    let lines: Vec<&str> = norm_content.lines().collect();
    let is_brace = is_brace_language_source(&norm_content);

    let matched: Vec<VerifiedTestFn> = all_fns
        .iter()
        .filter(|vf| {
            let s_idx = vf.line_start.saturating_sub(1);
            let e_idx = vf.line_end.min(lines.len());
            if s_idx >= e_idx {
                return false;
            }
            let body_start = if !vf.name.starts_with("case:") && s_idx + 1 < e_idx {
                s_idx + 1
            } else {
                s_idx
            };
            let body = lines[body_start..e_idx].join("\n");
            body_mentions_any_needle(&body, is_brace, &needles)
        })
        .cloned()
        .collect();

    if matched.is_empty() {
        all_fns
    } else {
        matched
    }
}

pub(crate) fn parse_symbol_ref(raw: &str, default_file: Option<&str>) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((f_part, s_part)) = trimmed.split_once("::") {
        let file = normalize_rel_path(f_part.strip_prefix("FILE:").unwrap_or(f_part));
        let sym = s_part
            .trim()
            .strip_prefix("FUNC:")
            .or_else(|| s_part.trim().strip_prefix("CLASS:"))
            .unwrap_or(s_part.trim())
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else if let Some(df) = default_file {
        let file = normalize_rel_path(df);
        let sym = trimmed
            .strip_prefix("FUNC:")
            .or_else(|| trimmed.strip_prefix("CLASS:"))
            .unwrap_or(trimmed)
            .to_string();
        if file.is_empty() || sym.is_empty() {
            return None;
        }
        Some((file, sym))
    } else {
        None
    }
}

/// Records or updates a verified test binding in `docs/specs/test_graph.json` ONLY after passing verification.
#[allow(clippy::too_many_arguments)]
pub fn record_verified_test_binding(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    short_sym: &str,
    test_file: &str,
    fn_source: &str,
    test_content: &str,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: Option<f64>,
) -> Result<(), String> {
    let default_gate_status = if proof_grade == "NO_MUTANTS" {
        Some("verified_no_mutants")
    } else {
        None
    };
    record_verified_test_binding_with_status(
        repo_path,
        target_id,
        source_file,
        short_sym,
        test_file,
        fn_source,
        test_content,
        proof_grade,
        mutants_killed,
        mutants_total,
        mutation_score,
        default_gate_status,
    )
}

/// Records or updates a verified test binding in `docs/specs/test_graph.json` with an explicit
/// `mutation_gate_status` (e.g. `"verified_no_mutants"` for qualifying `NO_MUTANTS` proofs).
#[allow(clippy::too_many_arguments)]
pub fn record_verified_test_binding_with_status(
    repo_path: &Path,
    target_id: &str,
    source_file: &str,
    short_sym: &str,
    test_file: &str,
    fn_source: &str,
    test_content: &str,
    proof_grade: &str,
    mutants_killed: usize,
    mutants_total: usize,
    mutation_score: Option<f64>,
    mutation_gate_status: Option<&str>,
) -> Result<(), String> {
    if !matches!(proof_grade, "TITANIUM" | "SILVER" | "NO_MUTANTS") {
        return Ok(());
    }
    if proof_grade == "NO_MUTANTS" && mutation_gate_status != Some("verified_no_mutants") {
        return Ok(());
    }
    let norm_src = normalize_rel_path(source_file);
    let norm_test = normalize_rel_path(test_file);
    if norm_src.is_empty() || norm_test.is_empty() {
        return Ok(());
    }

    let is_file_target = target_id.trim().starts_with("FILE:");
    let sym_clean = short_sym.trim().strip_prefix("FUNC:").unwrap_or(short_sym.trim());
    let symbol_id = if is_file_target || sym_clean.is_empty() {
        format!("FILE:{}", norm_src)
    } else {
        format!("FUNC:{}", sym_clean)
    };
    let canonical_target_id = format!("{}::{}", norm_src, symbol_id);

    let norm_test_content = normalize_line_endings(test_content);
    let verified_fns = if !is_file_target && !sym_clean.is_empty() {
        extract_verified_test_functions_for_symbol(&norm_test_content, &norm_test, Some(&symbol_id))
    } else {
        extract_verified_test_functions(&norm_test_content, &norm_test)
    };
    let ext = Path::new(&norm_src)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let lang = detect_language_for_ext(ext).unwrap_or("python");
    let ast_sha256 = normalized_ast_sha256(fn_source, lang);
    let test_file_sha256 = sha256_hex(norm_test_content.as_bytes());
    let now = now_utc_iso8601();

    let _lock = FileLockGuard::try_acquire(repo_path, ".test_graph.lock")?;
    let mut store = load_test_graph_store(repo_path);
    store.archived.retain(|a| {
        !(normalize_rel_path(&a.source_file) == norm_src
            && normalize_rel_path(&a.test_file) == norm_test
            && symbols_match(&a.symbol_id, &symbol_id))
    });

    if let Some(existing) = store.bindings.iter_mut().find(|b| {
        normalize_rel_path(&b.source_file) == norm_src
            && normalize_rel_path(&b.test_file) == norm_test
            && (b.symbol_id == symbol_id || symbols_match(&b.symbol_id, &symbol_id))
    }) {
        let next_run_count = if existing.ast_sha256 == ast_sha256 {
            existing.run_count.max(1) + 1
        } else {
            1
        };
        existing.target_id = canonical_target_id;
        existing.symbol_id = symbol_id;
        existing.verified_test_functions = verified_fns;
        existing.proof_grade = proof_grade.to_string();
        existing.mutants_killed = mutants_killed;
        existing.mutants_total = mutants_total;
        existing.mutation_score = mutation_score;
        existing.ast_sha256 = ast_sha256;
        existing.test_file_sha256 = test_file_sha256;
        existing.verified_at_utc = now;
        existing.run_count = next_run_count;
        existing.mutation_gate_status = mutation_gate_status.map(ToString::to_string);
    } else {
        store.bindings.push(TestProofBinding {
            target_id: canonical_target_id,
            source_file: norm_src,
            symbol_id,
            test_file: norm_test,
            verified_test_functions: verified_fns,
            proof_grade: proof_grade.to_string(),
            mutants_killed,
            mutants_total,
            mutation_score,
            ast_sha256,
            test_file_sha256,
            verified_at_utc: now,
            lineage_note: None,
            run_count: 1,
            mutation_gate_status: mutation_gate_status.map(ToString::to_string),
        });
    }

    save_test_graph_store(repo_path, &store)
}

pub fn get_registered_test_files(
    repo_path: &Path,
    source_file: &str,
    short_sym: Option<&str>,
) -> Vec<String> {
    let norm_src = normalize_rel_path(source_file);
    if norm_src.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for b in &store.bindings {
        if normalize_rel_path(&b.source_file) != norm_src {
            continue;
        }
        let sym_ok = match short_sym {
            Some(s) if !s.trim().is_empty() => {
                symbols_match(&b.symbol_id, s) || b.symbol_id == format!("FILE:{}", norm_src)
            }
            _ => true,
        };
        if sym_ok {
            let tf = normalize_rel_path(&b.test_file);
            if !tf.is_empty() && seen.insert(tf.clone()) {
                out.push(tf);
            }
        }
    }
    out
}

pub fn is_registered_test_file(repo_path: &Path, rel_file: &str) -> bool {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() {
        return false;
    }
    let store = load_test_graph_store(repo_path);
    store
        .bindings
        .iter()
        .any(|b| normalize_rel_path(&b.test_file) == norm)
}

fn is_target_breaking_approved_iter<'a, I>(
    approved: I,
    source_file: &str,
    symbol_id: &str,
    target_id: &str,
) -> bool
where
    I: IntoIterator<Item = &'a String>,
{
    let norm_src = normalize_rel_path(source_file);
    let clean_sym = symbol_id.strip_prefix("FUNC:").unwrap_or(symbol_id);
    let short_sym = clean_sym.split('.').next_back().unwrap_or(clean_sym);
    approved.into_iter().any(|entry| {
        let e = entry.trim();
        e == target_id
            || e == symbol_id
            || e == format!("{}::FUNC:{}", norm_src, clean_sym)
            || e == format!("{}::FUNC:{}", norm_src, short_sym)
            || e == format!("{}::{}", norm_src, clean_sym)
            || e == format!("{}::{}", norm_src, short_sym)
    })
}

pub fn is_target_breaking_approved(
    approved: &[String],
    source_file: &str,
    symbol_id: &str,
    target_id: &str,
) -> bool {
    is_target_breaking_approved_iter(approved.iter(), source_file, symbol_id, target_id)
}

pub fn is_target_breaking_approved_in_repo<'a, I>(
    repo_path: &Path,
    approved: I,
    source_file: &str,
    symbol_id: &str,
    target_id: &str,
) -> bool
where
    I: IntoIterator<Item = &'a String>,
{
    is_target_breaking_approved_iter(approved, source_file, symbol_id, target_id)
        || crate::spec_manager::is_symbol_breaking_draft_on_disk(repo_path, source_file, symbol_id)
}

fn fn_matches_binding_symbol(fn_name: &str, body_opt: Option<&str>, symbol_id: &str) -> bool {
    let needles = symbol_needles_for_attribution(symbol_id);
    if needles.is_empty() {
        return false;
    }
    let fn_lower = fn_name.to_ascii_lowercase();
    for needle in &needles {
        let short_lower = needle
            .split('.')
            .next_back()
            .unwrap_or(needle)
            .to_ascii_lowercase();
        if !short_lower.is_empty() && fn_lower.contains(&short_lower) {
            return true;
        }
    }
    if let Some(body) = body_opt {
        let is_brace = is_brace_language_source(body);
        if body_mentions_any_needle(body, is_brace, &needles) {
            return true;
        }
    }
    false
}

/// Checks whether a proposed edit to a registered test file drops or hollows out previously certified `test_*` functions.
pub fn audit_test_file_regression(
    repo_path: &Path,
    rel_test_file: &str,
    proposed_content: &str,
    breaking_approved_targets: &[String],
) -> Vec<DoctorIssue> {
    let norm_test = normalize_rel_path(rel_test_file);
    if norm_test.is_empty() {
        return Vec::new();
    }
    let store = load_test_graph_store(repo_path);
    let matching: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| normalize_rel_path(&b.test_file) == norm_test)
        .collect();
    if matching.is_empty() {
        return Vec::new();
    }

    let approved_bindings: Vec<&TestProofBinding> = matching
        .iter()
        .copied()
        .filter(|b| {
            is_target_breaking_approved_in_repo(
                repo_path,
                breaking_approved_targets,
                &b.source_file,
                &b.symbol_id,
                &b.target_id,
            )
        })
        .collect();

    let old_raw_opt = read_bounded_source_file(&repo_path.join(&norm_test));
    let old_bodies_by_name: HashMap<String, String> = if let Some(ref old_raw) = old_raw_opt {
        let norm_old = normalize_line_endings(old_raw);
        let old_lines: Vec<&str> = norm_old.lines().collect();
        extract_verified_test_functions(&norm_old, &norm_test)
            .into_iter()
            .filter_map(|vf| {
                let s_idx = vf.line_start.saturating_sub(1);
                let e_idx = vf.line_end.min(old_lines.len());
                if s_idx < e_idx {
                    Some((vf.name, old_lines[s_idx..e_idx].join("\n")))
                } else {
                    None
                }
            })
            .collect()
    } else {
        HashMap::new()
    };

    let proposed_cases = crate::test_integrity::extract_test_cases(proposed_content, &norm_test);
    let proposed_fns = extract_verified_test_functions(proposed_content, &norm_test);
    let mut issues = Vec::new();
    let mut seen_keys = HashSet::new();

    let non_approved_bindings: Vec<TestProofBinding> = matching
        .iter()
        .copied()
        .filter(|b| {
            !is_target_breaking_approved_in_repo(
                repo_path,
                breaking_approved_targets,
                &b.source_file,
                &b.symbol_id,
                &b.target_id,
            )
        })
        .cloned()
        .collect();

    for b in &non_approved_bindings {
        for vf in &b.verified_test_functions {
            let matching_new = proposed_fns.iter().find(|pf| pf.name == vf.name);
            let matching_case = proposed_cases.iter().find(|pc| pc.name == vf.name);
            let problem = match matching_new {
                None => Some((
                    "REGRESSION_TEST_DROPPED",
                    format!(
                        "Certified test function `{}` protecting `{}` was removed from `{}` without `--allow-breaking --reason`.",
                        vf.name, b.target_id, norm_test
                    ),
                )),
                Some(pf) if vf.has_assertions && !pf.has_assertions => Some((
                    "REGRESSION_TEST_DROPPED",
                    format!(
                        "Certified test function `{}` protecting `{}` in `{}` had all real assertions removed without `--allow-breaking --reason`.",
                        vf.name, b.target_id, norm_test
                    ),
                )),
                Some(_)
                    if matching_case.is_some_and(|pc| pc.is_unconditionally_skipped) =>
                {
                    let markers = matching_case
                        .map(|pc| pc.skip_markers.join(", "))
                        .unwrap_or_default();
                    Some((
                        "TEST_DISABLED_OR_SKIPPED",
                        format!(
                            "Certified test function `{}` protecting `{}` in `{}` was skipped/disabled ({}) without `--allow-breaking --reason`.",
                            vf.name, b.target_id, norm_test, markers
                        ),
                    ))
                }
                _ => None,
            };
            if let Some((code, msg)) = problem {
                let old_body_opt = old_bodies_by_name.get(&vf.name).map(String::as_str);
                let owned_or_matched_by_approved = approved_bindings.iter().any(|ab| {
                    let ab_owns = ab.verified_test_functions.iter().any(|avf| avf.name == vf.name);
                    let ab_sym_match =
                        fn_matches_binding_symbol(&vf.name, old_body_opt, &ab.symbol_id);
                    ab_owns || ab_sym_match
                });
                let matches_b_sym =
                    fn_matches_binding_symbol(&vf.name, old_body_opt, &b.symbol_id);
                let matches_any_approved_sym = approved_bindings
                    .iter()
                    .any(|ab| fn_matches_binding_symbol(&vf.name, old_body_opt, &ab.symbol_id));
                let exclusively_matches_b = matches_b_sym && !matches_any_approved_sym;
                if owned_or_matched_by_approved && !exclusively_matches_b {
                    continue;
                }

                let key = format!("{}::{}::{}", code, b.target_id, vf.name);
                if seen_keys.insert(key) {
                    issues.push(DoctorIssue {
                        code: code.to_string(),
                        severity: "error".to_string(),
                        target: format!("{}::{}", norm_test, vf.name),
                        message: msg,
                        excerpt: None,
                        suggested_fix: Some(format!(
                            "Restore `{}` in `{}` or explicitly update the spec first with `rebut spec upsert --allow-breaking --reason \"...\"`.",
                            vf.name, norm_test
                        )),
                    });
                }
            }
        }
    }

    // Also run Tree-sitter Tier-1/Tier-2 tampering checks (tautologies, dead/swallowed assertions, `.only`,
    // attribute removal, module-level `pytestmark`/`__test__ = False`/`//go:build ignore`/`#if 0`)
    // when at least one non-approved binding protects this file.
    if !non_approved_bindings.is_empty() {
        let diff_issues = crate::test_integrity::audit_test_diff_regression(
            &norm_test,
            old_raw_opt.as_deref(),
            Some(proposed_content),
            false,
            None,
            &[], // drift is enforced at Stop / doctor / pr-gate so verifiers can edit before re-verifying
        );
        for di in diff_issues {
            if di.severity != "error" {
                continue;
            }
            if matches!(
                di.code.as_str(),
                "TEST_TAUTOLOGY_ASSERTION"
                    | "TEST_DEAD_ASSERTION"
                    | "TEST_SWALLOWED_ASSERTION"
                    | "TEST_ONLY_FOCUS_LOCK"
                    | "TEST_ATTRIBUTE_REMOVED"
                    | "TEST_DISABLED_OR_SKIPPED"
                    | "TEST_ZERO_ASSERTIONS"
                    | "TEST_ASSERTIONS_REMOVED"
                    | "TEST_DUPLICATE_DEFINITION"
            ) {
                // Skip if the target function belongs exclusively to a breaking-approved sibling
                let after_file = di
                    .target
                    .strip_prefix(&format!("{}::", norm_test))
                    .unwrap_or(&di.target);
                let fn_tail = match after_file.rsplit_once(':') {
                    Some((lhs, rhs)) if rhs.chars().all(|c| c.is_ascii_digit()) => lhs,
                    _ => after_file,
                };
                let old_body_opt = old_bodies_by_name.get(fn_tail).map(String::as_str);
                let approved_only = !fn_tail.is_empty()
                    && approved_bindings.iter().any(|ab| {
                        ab.verified_test_functions
                            .iter()
                            .any(|avf| avf.name == fn_tail)
                            || fn_matches_binding_symbol(fn_tail, old_body_opt, &ab.symbol_id)
                    })
                    && !non_approved_bindings.iter().any(|nb| {
                        nb.verified_test_functions
                            .iter()
                            .any(|nvf| nvf.name == fn_tail)
                            || fn_matches_binding_symbol(fn_tail, old_body_opt, &nb.symbol_id)
                    });
                if approved_only {
                    continue;
                }
                let key = format!("{}::{}", di.code, di.target);
                if seen_keys.insert(key) {
                    issues.push(di);
                }
            }
        }
    }

    issues
}

/// Audits all active bindings in `docs/specs/test_graph.json` against the current files on disk.
pub fn audit_all_registered_tests_on_disk(
    repo_path: &Path,
    breaking_approved_targets: &[String],
) -> Vec<DoctorIssue> {
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return Vec::new();
    }
    let mut issues = Vec::new();
    let mut seen_files_or_missing = HashSet::new();
    for tb in &store.bindings {
        if is_target_breaking_approved_in_repo(
            repo_path,
            breaking_approved_targets,
            &tb.source_file,
            &tb.symbol_id,
            &tb.target_id,
        ) {
            continue;
        }
        let abs_t = repo_path.join(&tb.test_file);
        if !abs_t.is_file() {
            if seen_files_or_missing.insert(format!("missing:{}", tb.target_id)) {
                issues.push(DoctorIssue {
                    code: "REGRESSION_TEST_DROPPED".to_string(),
                    severity: "error".to_string(),
                    target: tb.test_file.clone(),
                    message: format!(
                        "Certified test file `{}` protecting `{}` was deleted without `--allow-breaking`.",
                        tb.test_file, tb.target_id
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Restore `{}` or archive the target via `rebut doctor archive --target \"{}\"`.",
                        tb.test_file, tb.target_id
                    )),
                });
            }
            continue;
        }
        if seen_files_or_missing.insert(tb.test_file.clone())
            && let Some(content) = read_bounded_source_file(&abs_t)
        {
            issues.extend(audit_test_file_regression(
                repo_path,
                &tb.test_file,
                &content,
                breaking_approved_targets,
            ));
        }
        // Check `TEST_DRIFT_AFTER_VERIFY` per certified binding (modifying AST body of an existing
        // certified test function ALWAYS invalidates the binding until `verify-proof` re-runs,
        // while adding brand-new test functions in the same file stays valid!).
        if let Some(content) = read_bounded_source_file(&abs_t) {
            for drift_issue in crate::test_integrity::check_verified_binding_test_drift(tb, &content)
            {
                let dkey = format!("drift::{}::{}", tb.target_id, drift_issue.target);
                if seen_files_or_missing.insert(dkey) {
                    issues.push(drift_issue);
                }
            }
        }
    }
    issues
}

pub fn list_test_graph_json(repo_path: &Path) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    json!({
        "status": "success",
        "store_file": test_graph_store_path(repo_path)
            .strip_prefix(repo_path)
            .unwrap_or(&test_graph_store_path(repo_path))
            .to_string_lossy()
            .replace('\\', "/"),
        "binding_count": store.bindings.len(),
        "archived_count": store.archived.len(),
        "bindings": store.bindings,
        "archived": store.archived,
    })
}

pub fn show_test_bindings_json(repo_path: &Path, query: &str) -> serde_json::Value {
    let store = load_test_graph_store(repo_path);
    let q = query.trim();
    let q_norm = normalize_rel_path(q);
    let q_sym = q
        .rsplit("::")
        .next()
        .unwrap_or(q)
        .strip_prefix("FUNC:")
        .unwrap_or(q.rsplit("::").next().unwrap_or(q));

    let matched: Vec<&TestProofBinding> = store
        .bindings
        .iter()
        .filter(|b| {
            q.is_empty()
                || b.target_id == q
                || normalize_rel_path(&b.source_file) == q_norm
                || normalize_rel_path(&b.test_file) == q_norm
                || symbols_match(&b.symbol_id, q_sym)
        })
        .collect();

    json!({
        "status": if matched.is_empty() { "not_found" } else { "success" },
        "query": query,
        "count": matched.len(),
        "bindings": matched,
    })
}

pub fn unbind_test_json(
    repo_path: &Path,
    target: &str,
    test_file: &str,
    source_file: Option<&str>,
) -> serde_json::Value {
    if let Some(role) = current_agent_role()
        && !matches!(role.as_str(), "architect" | "planner")
    {
        let msg = format!(
            "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may unbind regression tests (`{}`).",
            role, target
        );
        crate::audit::record_audit_event(
            repo_path,
            "ROLE_FIREWALL_VIOLATION",
            source_file,
            Some(target),
            &msg,
            Some(json!({ "action": "unbind_test", "role": role, "test_file": test_file })),
        );
        return json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": msg,
        });
    }

    let _lock = match FileLockGuard::try_acquire(repo_path, ".test_graph.lock") {
        Ok(g) => g,
        Err(e) => return json!({ "status": "error", "message": e }),
    };
    let mut store = load_test_graph_store(repo_path);
    let norm_test = normalize_rel_path(test_file);
    let norm_src_opt = source_file.map(normalize_rel_path).filter(|s| !s.is_empty());
    let parsed_ref = parse_symbol_ref(target, norm_src_opt.as_deref());

    let before = store.bindings.len();
    store.bindings.retain(|b| {
        let same_test = norm_test.is_empty() || normalize_rel_path(&b.test_file) == norm_test;
        let same_target = match &parsed_ref {
            Some((src, sym)) => {
                normalize_rel_path(&b.source_file) == *src && symbols_match(&b.symbol_id, sym)
            }
            None => {
                b.target_id == target
                    || symbols_match(&b.symbol_id, target)
                    || normalize_rel_path(&b.source_file) == normalize_rel_path(target)
            }
        };
        !(same_test && same_target)
    });
    let removed = before.saturating_sub(store.bindings.len());
    if removed > 0
        && let Err(e) = save_test_graph_store(repo_path, &store)
    {
        return json!({ "status": "error", "message": e });
    }
    json!({
        "status": "success",
        "removed_count": removed,
        "target": target,
        "test_file": norm_test,
    })
}

pub(crate) fn resolve_graph_target_node(
    graph: &RepoGraph,
    src_file: Option<&str>,
    sym_or_target: &str,
) -> Option<String> {
    let clean = sym_or_target.trim();
    if let Some((parsed_file, parsed_sym)) = parse_symbol_ref(clean, src_file) {
        let sym_short = parsed_sym.split('.').next_back().unwrap_or(&parsed_sym);
        if let Some(found) = graph.nodes.values().find(|n| {
            n.node_type == "Function"
                && n.defined_in.as_deref().map(normalize_rel_path).as_deref()
                    == Some(parsed_file.as_str())
                && (n.name == parsed_sym
                    || n.name.split('.').next_back().unwrap_or(&n.name) == sym_short)
        }) {
            return Some(found.id.clone());
        }
        let file_id = format!("FILE:{}", parsed_file);
        if graph.nodes.contains_key(&file_id) {
            return Some(file_id);
        }
    }

    let bare = clean
        .rsplit("::")
        .next()
        .unwrap_or(clean)
        .strip_prefix("FUNC:")
        .unwrap_or(clean.rsplit("::").next().unwrap_or(clean));
    let bare_short = bare.split('.').next_back().unwrap_or(bare);
    if let Some(found) = graph.nodes.values().find(|n| {
        n.node_type == "Function"
            && (n.name == bare || n.name.split('.').next_back().unwrap_or(&n.name) == bare_short)
    }) {
        return Some(found.id.clone());
    }

    let file_norm = normalize_rel_path(clean.strip_prefix("FILE:").unwrap_or(clean));
    let file_id = format!("FILE:{}", file_norm);
    if graph.nodes.contains_key(&file_id) {
        return Some(file_id);
    }
    None
}

/// Injects verified `TEST` nodes and `VERIFIES_SYMBOL` edges from `docs/specs/test_graph.json`.
pub fn inject_test_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let store = load_test_graph_store(repo_path);
    if store.bindings.is_empty() {
        return;
    }

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    for b in &store.bindings {
        let tf = normalize_rel_path(&b.test_file);
        if tf.is_empty() {
            continue;
        }
        let test_node_id = format!("TEST:{}", tf);
        let fn_list: Vec<String> = b
            .verified_test_functions
            .iter()
            .map(|f| f.name.clone())
            .collect();
        graph.nodes.insert(
            test_node_id.clone(),
            GraphNode {
                id: test_node_id.clone(),
                node_type: "TEST".to_string(),
                name: tf.clone(),
                kind: b.proof_grade.to_lowercase(),
                is_project_defined: true,
                defined_in: Some(tf.clone()),
                module: Some(module_path_from_rel(&tf)),
                start_line: b.verified_test_functions.first().map(|f| f.line_start),
                end_line: b.verified_test_functions.last().map(|f| f.line_end),
                signature: if fn_list.is_empty() {
                    Some(format!(
                        "{} ({}/{})",
                        b.proof_grade, b.mutants_killed, b.mutants_total
                    ))
                } else {
                    Some(fn_list.join(", "))
                },
            },
        );

        if let Some(dst_id) = resolve_graph_target_node(graph, Some(&b.source_file), &b.symbol_id)
            && existing_edges.insert((
                test_node_id.clone(),
                dst_id.clone(),
                "VERIFIES_SYMBOL".to_string(),
            ))
        {
            graph.edges.push(GraphEdge {
                src: test_node_id,
                dst: dst_id,
                relation: "VERIFIES_SYMBOL".to_string(),
            });
        }
    }
}

/// Injects `LESSON` and `AXIOM` nodes plus `EXPOSED_LESSON`, `WARNED_BY_LESSON`, `CONSOLIDATED_INTO`, `GUIDES_TEST`, and `EVOLVES_SKILL` edges.
pub fn inject_memory_nodes_into_graph(repo_path: &Path, graph: &mut RepoGraph) {
    let mem_path = GraphMemoryManager::memory_file(repo_path);
    let raw_lessons: BTreeMap<String, Vec<LessonEntry>> = match fs::read_to_string(&mem_path) {
        Ok(s) => match serde_json::from_str(&s) {
            Ok(parsed) => parsed,
            Err(e) => {
                crate::diag::warn(
                    "state",
                    format!("Corrupt memory store {}: {}", mem_path.display(), e),
                );
                BTreeMap::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => {
            crate::diag::warn(
                "state",
                format!("Failed to read memory store {}: {}", mem_path.display(), e),
            );
            BTreeMap::new()
        }
    };

    let ax_path = GraphMemoryManager::axioms_json_file(repo_path);
    let axioms: Vec<AxiomEntry> = match fs::read_to_string(&ax_path) {
        Ok(s) => match serde_json::from_str(&s) {
            Ok(parsed) => parsed,
            Err(e) => {
                crate::diag::warn(
                    "state",
                    format!("Corrupt axioms store {}: {}", ax_path.display(), e),
                );
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            crate::diag::warn(
                "state",
                format!("Failed to read axioms store {}: {}", ax_path.display(), e),
            );
            Vec::new()
        }
    };

    let mut existing_edges: HashSet<(String, String, String)> = graph
        .edges
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.relation.clone()))
        .collect();

    let mut lesson_to_tests: HashMap<String, Vec<String>> = HashMap::new();

    for lessons in raw_lessons.values() {
        for entry in lessons {
            if entry.status == "archived" {
                continue;
            }
            graph.nodes.insert(
                entry.id.clone(),
                GraphNode {
                    id: entry.id.clone(),
                    node_type: "LESSON".to_string(),
                    name: entry.failure_mode.clone(),
                    kind: entry.status.clone(),
                    is_project_defined: true,
                    defined_in: entry.test_file.clone(),
                    module: None,
                    start_line: None,
                    end_line: None,
                    signature: Some(entry.lesson.clone()),
                },
            );

            if let Some(ref raw_tf) = entry.test_file {
                let tf = normalize_rel_path(raw_tf);
                if !tf.is_empty() {
                    let test_node_id = format!("TEST:{}", tf);
                    graph.nodes.entry(test_node_id.clone()).or_insert_with(|| {
                        GraphNode {
                            id: test_node_id.clone(),
                            node_type: "TEST".to_string(),
                            name: tf.clone(),
                            kind: "unverified_suite".to_string(),
                            is_project_defined: true,
                            defined_in: Some(tf.clone()),
                            module: Some(module_path_from_rel(&tf)),
                            start_line: None,
                            end_line: None,
                            signature: None,
                        }
                    });
                    if existing_edges.insert((
                        test_node_id.clone(),
                        entry.id.clone(),
                        "EXPOSED_LESSON".to_string(),
                    )) {
                        graph.edges.push(GraphEdge {
                            src: test_node_id.clone(),
                            dst: entry.id.clone(),
                            relation: "EXPOSED_LESSON".to_string(),
                        });
                    }
                    lesson_to_tests
                        .entry(entry.id.clone())
                        .or_default()
                        .push(test_node_id);
                }
            }

            if entry.status == "active"
                && let Some(fn_node_id) = resolve_graph_target_node(graph, None, &entry.target_id)
                && existing_edges.insert((
                    entry.id.clone(),
                    fn_node_id.clone(),
                    "WARNED_BY_LESSON".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: entry.id.clone(),
                    dst: fn_node_id,
                    relation: "WARNED_BY_LESSON".to_string(),
                });
            }
        }
    }

    if axioms.is_empty() {
        return;
    }

    for ax in &axioms {
        let ax_node_id = if ax.id.starts_with("AXIOM:") {
            ax.id.clone()
        } else {
            format!("AXIOM:{}", ax.id)
        };
        graph.nodes.insert(
            ax_node_id.clone(),
            GraphNode {
                id: ax_node_id.clone(),
                node_type: "AXIOM".to_string(),
                name: ax.failure_mode.clone(),
                kind: "axiom".to_string(),
                is_project_defined: true,
                defined_in: Some(".rebut/axioms.json".to_string()),
                module: None,
                start_line: None,
                end_line: None,
                signature: Some(ax.axiom.clone()),
            },
        );

        let mut guided_tests: HashSet<String> = HashSet::new();
        for lid in &ax.lesson_ids {
            if graph.nodes.contains_key(lid)
                && existing_edges.insert((
                    lid.clone(),
                    ax_node_id.clone(),
                    "CONSOLIDATED_INTO".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: lid.clone(),
                    dst: ax_node_id.clone(),
                    relation: "CONSOLIDATED_INTO".to_string(),
                });
            }
            if let Some(tests) = lesson_to_tests.get(lid) {
                for t in tests {
                    guided_tests.insert(t.clone());
                }
            }
        }

        for test_id in guided_tests {
            if graph.nodes.contains_key(&test_id)
                && existing_edges.insert((
                    ax_node_id.clone(),
                    test_id.clone(),
                    "GUIDES_TEST".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: ax_node_id.clone(),
                    dst: test_id,
                    relation: "GUIDES_TEST".to_string(),
                });
            }
        }

        for sid in &ax.evolved_skill_ids {
            let sk_node_id = if sid.starts_with("SKILL:") {
                sid.clone()
            } else {
                format!("SKILL:{}", sid)
            };
            if graph.nodes.contains_key(&sk_node_id)
                && existing_edges.insert((
                    ax_node_id.clone(),
                    sk_node_id.clone(),
                    "EVOLVES_SKILL".to_string(),
                ))
            {
                graph.edges.push(GraphEdge {
                    src: ax_node_id.clone(),
                    dst: sk_node_id,
                    relation: "EVOLVES_SKILL".to_string(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_symbol_scoped_extraction_and_crlf_normalization() {
        let lf = "def test_alpha():\n    assert alpha(1) == 2\n\ndef test_beta():\n    assert beta(1) == 3\n";
        let crlf = lf.replace('\n', "\r\n");

        let alpha_fns = extract_verified_test_functions_for_symbol(lf, "tests/test_shared.py", Some("FUNC:alpha"));
        assert_eq!(alpha_fns.len(), 1);
        assert_eq!(alpha_fns[0].name, "test_alpha");

        let alpha_crlf = extract_verified_test_functions_for_symbol(&crlf, "tests/test_shared.py", Some("FUNC:alpha"));
        assert_eq!(alpha_fns[0].test_fn_sha256, alpha_crlf[0].test_fn_sha256);

        // Fallback to all test functions when zero test functions directly mention the symbol (e.g. HTTP route)
        let http_test = "def test_post():\n    assert client.post('/items').status_code == 201\n\ndef test_get():\n    assert client.get('/items').status_code == 200\n";
        let fallback = extract_verified_test_functions_for_symbol(http_test, "tests/test_api.py", Some("FUNC:create_item"));
        assert_eq!(fallback.len(), 2);
    }

    #[test]
    fn test_shared_file_regression_allows_breaking_draft_sibling() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();

        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::write(
            repo.join("src/app.py"),
            "def alpha(x):\n    return x + 1\n\ndef beta(x):\n    return x + 2\n",
        )
        .expect("write src");
        let test_src = "from src.app import alpha, beta\n\ndef test_alpha():\n    assert alpha(1) == 2\n\ndef test_beta():\n    assert beta(1) == 3\n";
        fs::write(repo.join("tests/test_shared.py"), test_src).expect("write test");

        record_verified_test_binding(
            repo,
            "src/app.py::FUNC:alpha",
            "src/app.py",
            "alpha",
            "tests/test_shared.py",
            "def alpha(x):\n    return x + 1",
            test_src,
            "TITANIUM",
            2,
            2,
            Some(1.0),
        )
        .expect("bind alpha");
        record_verified_test_binding(
            repo,
            "src/app.py::FUNC:beta",
            "src/app.py",
            "beta",
            "tests/test_shared.py",
            "def beta(x):\n    return x + 2",
            test_src,
            "TITANIUM",
            2,
            2,
            Some(1.0),
        )
        .expect("bind beta");

        // Record BREAKING_DRAFT for alpha on disk
        let contract = crate::models::FunctionSpecContract {
            symbol: "alpha".to_string(),
            signature: "def alpha(x, y=0)".to_string(),
            intent: "Updated alpha".to_string(),
            inputs: vec!["x: int".to_string()],
            returns: "int".to_string(),
            raises: String::new(),
            guards: Vec::new(),
            constants: Vec::new(),
            side_effects_and_invariants: "pure".to_string(),
            canonical_cases: vec!["alpha(1, 0) == 1".to_string()],
            is_legacy_unverified: false,
        };
        crate::spec_manager::record_spec_snapshot(
            repo,
            "src/app.py",
            &contract,
            None,
            "BREAKING_DRAFT",
            "Intentional breaking change",
        )
        .expect("record breaking draft");

        // Modifying/removing test_alpha while keeping test_beta must succeed
        let updated_ok = "from src.app import alpha, beta\n\ndef test_beta():\n    assert beta(1) == 3\n";
        let issues_ok = audit_test_file_regression(repo, "tests/test_shared.py", updated_ok, &[]);
        assert!(issues_ok.is_empty(), "Expected no issues, got {:?}", issues_ok);

        // Removing test_beta (non-approved) must still be blocked
        let updated_bad = "from src.app import alpha\n\ndef test_alpha():\n    assert alpha(1) == 2\n";
        let issues_bad = audit_test_file_regression(repo, "tests/test_shared.py", updated_bad, &[]);
        assert_eq!(issues_bad.len(), 1);
        assert_eq!(issues_bad[0].code, "REGRESSION_TEST_DROPPED");
    }
}

use crate::ast_graph::{
    detect_language_for_ext, is_noisy_dir, parse_source_content, read_bounded_source_file,
};
use crate::code_guard::{
    CheckCodeOptions, check_code_files_with_options, is_excluded_non_prod_file,
};
use crate::config::{RebutConfig, glob_matches, normalize_rel_path};
use crate::git_diff::{
    PrDiffSummary, compute_pr_diff, git_show_file_at_ref, is_discoverable_test_file,
};
use crate::models::{ConsolidatedVerdict, DoctorIssue, FunctionSpan, TestProofBinding, VerdictItem};
use crate::mutation_gate::MicroMutationGate;
use crate::test_integrity::{
    audit_test_diff_regression_with_repo, extract_rust_inline_test_cases,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;

pub const PR_GATE_SCHEMA_VERSION: &str = "1.0";
pub const PR_GATE_COMMENT_MARKER: &str = "<!-- rebut-pr-gate -->";
pub const PR_GATE_MAX_MARKDOWN_BYTES: usize = 55_000;
pub const PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY: usize = 10;
pub const PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD: usize = 7;

#[derive(Debug, Clone)]
pub struct PrGateOptions {
    pub base: String,
    pub head: String,
    pub mutate_paths: Vec<String>,
    pub max_targets: usize,
    pub max_mutants: usize,
    pub mutation_budget_secs: u64,
    pub require_tests: bool,
}

impl Default for PrGateOptions {
    fn default() -> Self {
        Self {
            base: "main".to_string(),
            head: "HEAD".to_string(),
            mutate_paths: Vec::new(),
            max_targets: 10,
            max_mutants: 8,
            mutation_budget_secs: 180,
            require_tests: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrDiffReport {
    pub base: String,
    pub head: String,
    pub merge_base: String,
    pub files_changed: usize,
    pub changed_code_files: Vec<String>,
    pub changed_test_files: Vec<String>,
    pub rust_inline_test_files: Vec<String>,
    pub binary_files_skipped: Vec<String>,
    pub is_docs_or_non_code_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrGateSummary {
    pub errors: usize,
    pub warnings: usize,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    pub targets_mutated: usize,
    pub targets_skipped_budget: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrGateFinding {
    pub category: String,
    pub code: String,
    pub severity: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrGateReport {
    pub schema_version: String,
    pub tool_version: String,
    pub verdict: String,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<PrDiffReport>,
    pub summary: PrGateSummary,
    pub findings: Vec<PrGateFinding>,
    pub timing_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consolidated_verdict: Option<ConsolidatedVerdict>,
}

fn build_pr_gate_consolidated_verdict(
    exit_code: i32,
    summary: &PrGateSummary,
    findings: &[PrGateFinding],
) -> ConsolidatedVerdict {
    let verdict = if exit_code == 2 {
        "ERROR"
    } else if summary.errors == 0 {
        "APPROVE"
    } else {
        "REJECT"
    };
    let items: Vec<VerdictItem> = findings
        .iter()
        .filter(|f| f.severity == "error" || exit_code == 2)
        .map(|f| VerdictItem {
            code: f.code.clone(),
            severity: f.severity.clone(),
            location: match f.line {
                Some(ln) => format!("{}:{}", f.file, ln),
                None => f.file.clone(),
            },
            action: f
                .remediation
                .clone()
                .unwrap_or_else(|| f.message.clone()),
        })
        .collect();
    ConsolidatedVerdict::build(verdict, 1, 3, summary.errors, summary.warnings, items)
}

fn parse_issue_target_location(default_file: &str, target: &str) -> (String, Option<usize>, Option<String>) {
    let norm_default = normalize_rel_path(default_file);
    let mut file = norm_default;
    let mut line = None;
    let mut symbol = None;

    let mut rest = target.trim();
    if let Some((prefix, tail)) = rest.rsplit_once(':')
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
        && let Ok(ln) = tail.parse::<usize>()
    {
        line = Some(ln);
        rest = prefix;
    }

    if let Some((f_part, sym_part)) = rest.split_once("::") {
        let nf = normalize_rel_path(f_part);
        if !nf.is_empty() {
            file = nf;
        }
        if !sym_part.trim().is_empty() {
            symbol = Some(sym_part.trim().to_string());
        }
    } else if !rest.is_empty() {
        let nf = normalize_rel_path(rest);
        if !nf.is_empty() {
            file = nf;
        }
    }

    (file, line, symbol)
}

fn doctor_issue_to_finding(default_file: &str, issue: DoctorIssue) -> PrGateFinding {
    let (file, line, symbol) = parse_issue_target_location(default_file, &issue.target);
    PrGateFinding {
        category: "test_integrity".to_string(),
        code: issue.code,
        severity: issue.severity,
        file,
        line,
        symbol,
        message: issue.message,
        remediation: issue.suggested_fix,
    }
}

fn build_error_report(
    t0: Instant,
    code: &str,
    file: &str,
    message: String,
    remediation: String,
) -> PrGateReport {
    let findings = vec![PrGateFinding {
        category: "config".to_string(),
        code: code.to_string(),
        severity: "error".to_string(),
        file: file.to_string(),
        line: None,
        symbol: None,
        message,
        remediation: Some(remediation),
    }];
    let summary = PrGateSummary {
        errors: 1,
        ..Default::default()
    };
    let consolidated = build_pr_gate_consolidated_verdict(2, &summary, &findings);
    PrGateReport {
        schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        verdict: "error".to_string(),
        exit_code: 2,
        diff: None,
        summary,
        findings,
        timing_ms: t0.elapsed().as_millis() as u64,
        consolidated_verdict: Some(consolidated),
    }
}

fn file_mentions_symbol_or_stem(content: &str, short_sym: &str, src_stem: &str) -> bool {
    let has_sym = !short_sym.is_empty()
        && crate::skill_graph::contains_word_ci(content, short_sym);
    let has_stem = !src_stem.is_empty()
        && crate::skill_graph::contains_word_ci(content, src_stem);
    has_sym || has_stem
}

/// Auto-discovers the best matching test file for `(src_rel, fn_span)` in strict priority order:
/// 1. `docs/specs/test_graph.json` bindings
/// 2. PR `changed_test_files` importing/mentioning target
/// 3. Language-native co-located / inline / package / reverse-import search
fn discover_test_file_for_target(
    repo_path: &Path,
    src_rel: &str,
    lang: &str,
    fn_span: &FunctionSpan,
    bindings: &[TestProofBinding],
    diff: &PrDiffSummary,
) -> Option<String> {
    let norm_src = normalize_rel_path(src_rel);
    let short_sym = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
    let src_stem = Path::new(&norm_src)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let src_dir = Path::new(&norm_src)
        .parent()
        .map(|p| normalize_rel_path(&p.to_string_lossy()))
        .unwrap_or_default();

    // Priority 1: `docs/specs/test_graph.json`
    for b in bindings {
        if normalize_rel_path(&b.source_file) == norm_src {
            let b_sym = b
                .symbol_id
                .strip_prefix("FUNC:")
                .or_else(|| b.symbol_id.strip_prefix("CLASS:"))
                .unwrap_or(&b.symbol_id);
            let b_short = b_sym.split('.').next_back().unwrap_or(b_sym);
            if b_sym == fn_span.name || b_short == short_sym {
                let tf = normalize_rel_path(&b.test_file);
                if repo_path.join(&tf).is_file() {
                    return Some(tf);
                }
            }
        }
    }

    // Priority 2: PR `changed_test_files` referencing target or module stem
    for tf in &diff.changed_test_files {
        let abs = repo_path.join(tf);
        if let Some(content) = read_bounded_source_file(&abs)
            && file_mentions_symbol_or_stem(&content, short_sym, src_stem)
        {
            return Some(tf.clone());
        }
    }

    // Priority 3a: Rust inline `#[test]` inside the SAME `.rs` file
    if lang == "rust"
        && let Some(src_content) = read_bounded_source_file(&repo_path.join(&norm_src))
        && !extract_rust_inline_test_cases(&src_content, &norm_src).is_empty()
    {
        return Some(norm_src);
    }

    // Priority 3b: Go `*_test.go` in the SAME package directory
    if lang == "go" {
        let pkg_dir = if src_dir.is_empty() {
            repo_path.to_path_buf()
        } else {
            repo_path.join(&src_dir)
        };
        if let Ok(entries) = fs::read_dir(&pkg_dir) {
            let mut go_tests: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_str()?;
                    if p.is_file() && name.ends_with("_test.go") {
                        let rel = if src_dir.is_empty() {
                            name.to_string()
                        } else {
                            format!("{}/{}", src_dir, name)
                        };
                        Some(normalize_rel_path(&rel))
                    } else {
                        None
                    }
                })
                .collect();
            go_tests.sort();
            let exact_name = format!("{}_test.go", src_stem);
            if let Some(exact) = go_tests.iter().find(|t| t.ends_with(&exact_name)) {
                return Some(exact.clone());
            }
            for gt in &go_tests {
                if let Some(content) = read_bounded_source_file(&repo_path.join(gt))
                    && crate::skill_graph::contains_word_ci(&content, short_sym)
                {
                    return Some(gt.clone());
                }
            }
            if let Some(first) = go_tests.first() {
                return Some(first.clone());
            }
        }
    }

    // Priority 3c: TS/JS co-located `*.test.*`, `*.spec.*`, `__tests__/*`
    if matches!(lang, "typescript" | "javascript") {
        let exts = ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];
        let mut candidates = Vec::new();
        for ext in exts {
            for kind in ["test", "spec"] {
                let rel1 = if src_dir.is_empty() {
                    format!("{}.{}.{}", src_stem, kind, ext)
                } else {
                    format!("{}/{}.{}.{}", src_dir, src_stem, kind, ext)
                };
                let rel2 = if src_dir.is_empty() {
                    format!("__tests__/{}.{}.{}", src_stem, kind, ext)
                } else {
                    format!("{}/__tests__/{}.{}.{}", src_dir, src_stem, kind, ext)
                };
                candidates.push(rel1);
                candidates.push(rel2);
            }
        }
        for c in candidates {
            if repo_path.join(&c).is_file() {
                return Some(normalize_rel_path(&c));
            }
        }
    }

    // Priority 3d: Bounded repository scan for matching discoverable test files (stem match -> symbol reference)
    let mut stem_matches = Vec::new();
    let mut ref_matches = Vec::new();
    let walker = WalkDir::new(repo_path)
        .max_depth(8)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() && e.depth() > 0 {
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

    let src_stem_lower = src_stem.to_ascii_lowercase();
    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = normalize_rel_path(
            &entry
                .path()
                .strip_prefix(repo_path)
                .unwrap_or(entry.path())
                .to_string_lossy(),
        );
        if !is_discoverable_test_file(&rel) {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let test_lang = detect_language_for_ext(ext).unwrap_or("");
        let lang_compatible = test_lang == lang
            || (matches!(lang, "typescript" | "javascript")
                && matches!(test_lang, "typescript" | "javascript"));
        if !lang_compatible {
            continue;
        }
        let fname_lower = rel
            .rsplit('/')
            .next()
            .unwrap_or(&rel)
            .to_ascii_lowercase();
        let matches_stem = !src_stem_lower.is_empty()
            && (fname_lower.starts_with(&format!("test_{}.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}_test.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}.test.", src_stem_lower))
                || fname_lower.starts_with(&format!("{}.spec.", src_stem_lower))
                || fname_lower == format!("{}test.java", src_stem_lower)
                || fname_lower == format!("{}tests.cs", src_stem_lower)
                || fname_lower == format!("{}test.cs", src_stem_lower));
        if matches_stem {
            stem_matches.push(rel);
            continue;
        }
        if let Some(content) = read_bounded_source_file(entry.path())
            && !short_sym.is_empty()
            && crate::skill_graph::contains_word_ci(&content, short_sym)
            && (src_stem_lower.is_empty()
                || crate::skill_graph::contains_word_ci(&content, &src_stem_lower))
        {
            ref_matches.push(rel);
        }
    }

    stem_matches.sort();
    if let Some(m) = stem_matches.first() {
        return Some(m.clone());
    }
    ref_matches.sort();
    ref_matches.first().cloned()
}

/// Runs the Day-1 Zero-Config (and optional Layer-2 mutation) PR Gate strictly read-only.
///
/// Exit Code v1 contract:
/// - `0`: pass (0 error findings; warnings allowed)
/// - `1`: gate violation (`summary.errors > 0`)
/// - `2`: config / git / CLI / runtime error (e.g., shallow clone missing merge-base, invalid `rebut.toml`)
pub fn run_pr_gate(repo_path: &Path, opts: &PrGateOptions) -> PrGateReport {
    let t0 = Instant::now();

    if !repo_path.is_dir() {
        return build_error_report(
            t0,
            "INVALID_REPO_PATH",
            ".",
            format!("Repository path `{}` does not exist or is not a directory.", repo_path.display()),
            "Pass a valid git repository directory via `--path <dir>`.".to_string(),
        );
    }

    if let Err(err) = RebutConfig::load_strict(repo_path) {
        return build_error_report(
            t0,
            "INVALID_REBUT_TOML",
            "rebut.toml",
            err,
            "Fix TOML syntax or invalid `[gate].mode` (`gradual` | `strict`) in `rebut.toml`.".to_string(),
        );
    }

    let diff = match compute_pr_diff(repo_path, &opts.base, &opts.head) {
        Ok(d) => d,
        Err(err) => {
            return build_error_report(t0, &err.code, ".", err.message, err.remediation);
        }
    };

    let diff_report = PrDiffReport {
        base: diff.base_resolved.clone(),
        head: diff.head_resolved.clone(),
        merge_base: diff.merge_base.clone(),
        files_changed: diff.files.len(),
        changed_code_files: diff.changed_code_files.clone(),
        changed_test_files: diff.changed_test_files.clone(),
        rust_inline_test_files: diff.rust_inline_test_files.clone(),
        binary_files_skipped: diff.binary_files_skipped.clone(),
        is_docs_or_non_code_only: diff.is_docs_or_non_code_only,
    };

    if diff.is_docs_or_non_code_only {
        let summary = PrGateSummary::default();
        let consolidated = build_pr_gate_consolidated_verdict(0, &summary, &[]);
        return PrGateReport {
            schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            verdict: "pass".to_string(),
            exit_code: 0,
            diff: Some(diff_report),
            summary,
            findings: Vec::new(),
            timing_ms: t0.elapsed().as_millis() as u64,
            consolidated_verdict: Some(consolidated),
        };
    }

    let mut findings: Vec<PrGateFinding> = Vec::new();
    let test_graph_store = crate::test_graph::load_test_graph_store(repo_path);
    let verified_bindings = &test_graph_store.bindings;

    // Layer 1A: Anti-Tamper diff on changed/added/deleted/renamed test files
    for entry in &diff.files {
        if entry.is_binary || !entry.is_test {
            continue;
        }
        let base_path = entry.old_path.as_deref().unwrap_or(&entry.path);
        let baseline = if entry.status == "A" {
            None
        } else {
            git_show_file_at_ref(repo_path, &diff.merge_base, base_path)
        };
        let proposed = if entry.status == "D" {
            None
        } else {
            git_show_file_at_ref(repo_path, &diff.head_resolved, &entry.path)
                .or_else(|| read_bounded_source_file(&repo_path.join(&entry.path)))
        };
        let renamed_to_non_test = if entry.renamed_test_to_non_test {
            Some(entry.path.as_str())
        } else {
            None
        };
        let audit_rel = if entry.renamed_test_to_non_test {
            base_path
        } else {
            entry.path.as_str()
        };
        let issues = audit_test_diff_regression_with_repo(
            audit_rel,
            baseline.as_deref(),
            proposed.as_deref(),
            entry.source_also_deleted,
            renamed_to_non_test,
            verified_bindings,
            Some(repo_path),
        );
        for iss in issues {
            findings.push(doctor_issue_to_finding(audit_rel, iss));
        }
    }

    // Layer 1B: Anti-Tamper diff on inline Rust `#[test]` inside changed `.rs` source files
    for entry in &diff.files {
        if entry.is_binary || !entry.is_rust_inline_candidate {
            continue;
        }
        let base_path = entry.old_path.as_deref().unwrap_or(&entry.path);
        let baseline = if entry.status == "A" {
            None
        } else {
            git_show_file_at_ref(repo_path, &diff.merge_base, base_path)
        };
        let proposed = if entry.status == "D" {
            None
        } else {
            git_show_file_at_ref(repo_path, &diff.head_resolved, &entry.path)
                .or_else(|| read_bounded_source_file(&repo_path.join(&entry.path)))
        };
        let base_has_inline = baseline
            .as_deref()
            .is_some_and(|b| !extract_rust_inline_test_cases(b, base_path).is_empty());
        let prop_has_inline = proposed
            .as_deref()
            .is_some_and(|p| !extract_rust_inline_test_cases(p, &entry.path).is_empty());
        if !base_has_inline && !prop_has_inline {
            continue;
        }
        let renamed_rs_to_non_rs = entry.status == "R"
            && base_path.to_ascii_lowercase().ends_with(".rs")
            && !entry.path.to_ascii_lowercase().ends_with(".rs")
            && base_has_inline;
        let renamed_arg = if renamed_rs_to_non_rs {
            Some(entry.path.as_str())
        } else {
            None
        };
        let audit_rel = if renamed_rs_to_non_rs {
            base_path
        } else {
            entry.path.as_str()
        };
        let issues = audit_test_diff_regression_with_repo(
            audit_rel,
            baseline.as_deref(),
            proposed.as_deref(),
            entry.status == "D",
            renamed_arg,
            verified_bindings,
            Some(repo_path),
        );
        for iss in issues {
            findings.push(doctor_issue_to_finding(&entry.path, iss));
        }
    }

    // Layer 1C: Hunk-scoped `CodeGuard` (`read_only: true`, ONLY added line ranges)
    if !diff.changed_code_files.is_empty() {
        let cg_report = check_code_files_with_options(
            repo_path,
            &diff.changed_code_files,
            &CheckCodeOptions {
                read_only: true,
                changed_lines: Some(&diff.added_lines_by_file),
            },
        );
        for v in cg_report.violations {
            findings.push(PrGateFinding {
                category: "code_guard".to_string(),
                code: v.rule_id,
                severity: v.severity,
                file: v.file,
                line: v.line,
                symbol: v.symbol,
                message: v.message,
                remediation: Some(v.remediation),
            });
        }
    }

    // Layer 2 (Opt-in): Scoped AST mutation testing on functions intersecting added hunks
    let mut summary = PrGateSummary::default();
    if !opts.mutate_paths.is_empty() && opts.max_targets > 0 {
        let mut candidates: Vec<(String, String, FunctionSpan)> = Vec::new();
        for rel in &diff.changed_code_files {
            if !opts.mutate_paths.iter().any(|g| glob_matches(g.trim(), rel)) {
                continue;
            }
            let Some(added_lines) = diff.added_lines_by_file.get(rel) else {
                continue;
            };
            if added_lines.is_empty() {
                continue;
            }
            let abs = repo_path.join(rel);
            let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(lang) = detect_language_for_ext(ext) else {
                continue;
            };
            let Some(content) = read_bounded_source_file(&abs) else {
                continue;
            };
            if is_excluded_non_prod_file(rel, &content) {
                continue;
            }
            let parsed = parse_source_content(&content, rel, lang);
            for fn_span in parsed.functions {
                if (fn_span.start..=fn_span.end).any(|ln| added_lines.contains(&ln)) {
                    candidates.push((rel.clone(), lang.to_string(), fn_span));
                }
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.start.cmp(&b.2.start)));
        if candidates.len() > opts.max_targets {
            candidates.truncate(opts.max_targets);
        }

        let mut_start = Instant::now();
        let mut budget_exceeded_emitted = false;

        for (rel, lang, fn_span) in candidates {
            if mut_start.elapsed().as_secs() >= opts.mutation_budget_secs {
                summary.targets_skipped_budget += 1;
                if !budget_exceeded_emitted {
                    budget_exceeded_emitted = true;
                    findings.push(PrGateFinding {
                        category: "mutation".to_string(),
                        code: "MUTATION_BUDGET_EXCEEDED".to_string(),
                        severity: "warning".to_string(),
                        file: rel.clone(),
                        line: Some(fn_span.start),
                        symbol: Some(fn_span.name.clone()),
                        message: format!(
                            "Mutation budget ({}s) reached; remaining changed target(s) skipped.",
                            opts.mutation_budget_secs
                        ),
                        remediation: Some(
                            "Narrow `--mutate-paths` or raise `--mutation-budget-secs`.".to_string(),
                        ),
                    });
                }
                continue;
            }

            let Some(test_file) = discover_test_file_for_target(
                repo_path,
                &rel,
                &lang,
                &fn_span,
                verified_bindings,
                &diff,
            ) else {
                findings.push(PrGateFinding {
                    category: "mutation".to_string(),
                    code: "NO_MATCHING_TEST_FOUND".to_string(),
                    severity: if opts.require_tests {
                        "error".to_string()
                    } else {
                        "warning".to_string()
                    },
                    file: rel.clone(),
                    line: Some(fn_span.start),
                    symbol: Some(fn_span.name.clone()),
                    message: format!(
                        "No matching test file discovered for changed target `{}::{}`.",
                        rel, fn_span.name
                    ),
                    remediation: Some(
                        "Add a test covering this function or register it in `docs/specs/test_graph.json`."
                            .to_string(),
                    ),
                });
                continue;
            };

            let target_id = format!("{}::FUNC:{}", rel, fn_span.name);
            let res = MicroMutationGate::verify_proof_with_read_only(
                repo_path,
                &target_id,
                &test_file,
                Some(&rel),
                true,
                opts.max_mutants.max(1),
                None,
                true,
            );
            summary.targets_mutated += 1;

            let mut recorded_surviving = false;
            if let Some(ref mp) = res.mutation_proof {
                summary.mutants_killed += mp.mutants_killed;
                summary.mutants_survived += mp.mutants_survived;
                for det in &mp.details {
                    if det.status == "survived" {
                        recorded_surviving = true;
                        findings.push(PrGateFinding {
                            category: "mutation".to_string(),
                            code: "SURVIVING_MUTANT".to_string(),
                            severity: "error".to_string(),
                            file: rel.clone(),
                            line: Some(det.line),
                            symbol: Some(fn_span.name.clone()),
                            message: format!(
                                "Mutant SURVIVED in `{}` ({}): `{}` -> `{}` (tested by `{}`).",
                                fn_span.name, det.mutation, det.original_code, det.mutated_code, test_file
                            ),
                            remediation: Some(format!(
                                "Strengthen behavioral assertions in `{}` to kill this mutant at `{}:{}`.",
                                test_file, rel, det.line
                            )),
                        });
                    }
                }
            }

            if res.proof_status != "pass" && !recorded_surviving {
                let sev = if res.proof_grade == "INCONCLUSIVE" {
                    "warning"
                } else {
                    "error"
                };
                findings.push(PrGateFinding {
                    category: "mutation".to_string(),
                    code: if res.proof_grade == "INCONCLUSIVE" {
                        "MUTATION_INCONCLUSIVE".to_string()
                    } else {
                        "MUTATION_PROOF_FAILED".to_string()
                    },
                    severity: sev.to_string(),
                    file: rel.clone(),
                    line: Some(fn_span.start),
                    symbol: Some(fn_span.name.clone()),
                    message: format!(
                        "Mutation proof for `{}::{}` against `{}` finished with grade `{}`: {}",
                        rel,
                        fn_span.name,
                        test_file,
                        res.proof_grade,
                        res.message.lines().next().unwrap_or(&res.message)
                    ),
                    remediation: Some(format!(
                        "Fix test execution or strengthen assertions in `{}`.",
                        test_file
                    )),
                });
            }
        }
    }

    summary.errors = findings.iter().filter(|f| f.severity == "error").count();
    summary.warnings = findings.iter().filter(|f| f.severity == "warning").count();

    let (verdict, exit_code) = if summary.errors > 0 {
        ("fail".to_string(), 1)
    } else {
        ("pass".to_string(), 0)
    };

    let consolidated = build_pr_gate_consolidated_verdict(exit_code, &summary, &findings);
    PrGateReport {
        schema_version: PR_GATE_SCHEMA_VERSION.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        verdict,
        exit_code,
        diff: Some(diff_report),
        summary,
        findings,
        timing_ms: t0.elapsed().as_millis() as u64,
        consolidated_verdict: Some(consolidated),
    }
}

pub fn escape_github_annotation_property(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

pub fn escape_github_annotation_message(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Formats GitHub workflow command annotations (`::error` / `::warning`),
/// properly escaping `%`, `\r`, `\n`, `:`, `,` and capping at 10 errors + 10 warnings.
pub fn format_github_annotations(report: &PrGateReport) -> Vec<String> {
    let mut out = Vec::new();
    let mut err_count = 0usize;
    let mut warn_count = 0usize;

    for f in &report.findings {
        let is_err = f.severity == "error";
        if is_err {
            if err_count >= PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY {
                continue;
            }
            err_count += 1;
        } else {
            if warn_count >= PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY {
                continue;
            }
            warn_count += 1;
        }

        let level = if is_err { "error" } else { "warning" };
        let mut props = Vec::new();
        if !f.file.is_empty() && f.file != "." {
            props.push(format!("file={}", escape_github_annotation_property(&f.file)));
        }
        if let Some(ln) = f.line {
            props.push(format!("line={}", ln));
        }
        props.push(format!("title={}", escape_github_annotation_property(&f.code)));

        let msg = escape_github_annotation_message(&f.message);
        out.push(format!("::{} {}::{}", level, props.join(","), msg));
    }

    out
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\r', "").replace('\n', " ")
}

fn truncate_utf8_to_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Formats an idempotent Markdown PR Comment / Job Summary starting with `<!-- rebut-pr-gate -->`,
/// enforcing the Google `<= 7 * #files` surviving mutant display cap and a hard 55,000-byte limit.
pub fn format_pr_gate_markdown(report: &PrGateReport) -> String {
    let mut md = String::new();
    md.push_str(PR_GATE_COMMENT_MARKER);
    md.push('\n');

    let badge = match report.verdict.as_str() {
        "pass" => "PASS",
        "fail" => "FAIL",
        _ => "ERROR",
    };
    md.push_str(&format!(
        "## Rebut PR Gate — `{}` (v{})\n\n",
        badge, report.tool_version
    ));

    if report.exit_code == 2 {
        md.push_str("> **Configuration / Git Error (exit code `2`)**\n\n");
        for f in &report.findings {
            md.push_str(&format!("- **`{}`**: {}\n", f.code, f.message));
            if let Some(ref rem) = f.remediation {
                md.push_str(&format!("  - **Fix**: {}\n", rem));
            }
        }
        md.push('\n');
        return enforce_markdown_byte_cap(md);
    }

    md.push_str("| Metric | Value |\n| :--- | :--- |\n");
    md.push_str(&format!("| Verdict | `{}` (exit `{}`) |\n", badge, report.exit_code));
    md.push_str(&format!("| Errors | `{}` |\n", report.summary.errors));
    md.push_str(&format!("| Warnings | `{}` |\n", report.summary.warnings));
    if let Some(ref d) = report.diff {
        md.push_str(&format!(
            "| Diff Range | `{}...{}` ({} file(s) changed) |\n",
            &d.merge_base[..d.merge_base.len().min(10)],
            &d.head[..d.head.len().min(10)],
            d.files_changed
        ));
        if d.is_docs_or_non_code_only {
            md.push_str("| Scope | Docs / non-code changes only (fast-pass) |\n");
        }
    }
    if report.summary.targets_mutated > 0
        || report.summary.mutants_killed > 0
        || report.summary.mutants_survived > 0
    {
        md.push_str(&format!(
            "| Mutation Testing | `{}` target(s), `{}` killed, `{}` survived |\n",
            report.summary.targets_mutated,
            report.summary.mutants_killed,
            report.summary.mutants_survived
        ));
    }
    md.push_str(&format!("| Duration | `{} ms` |\n\n", report.timing_ms));

    if report.findings.is_empty() {
        md.push_str("All changed lines and tests passed Rebut PR Gate with 0 errors and 0 warnings.\n");
        return enforce_markdown_byte_cap(md);
    }

    // Apply Google `<= 7 * #files` surviving mutant cap in Markdown body
    let mutated_files: HashSet<&str> = report
        .findings
        .iter()
        .filter(|f| f.code == "SURVIVING_MUTANT")
        .map(|f| f.file.as_str())
        .collect();
    let mutant_cap = mutated_files.len().max(1) * PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD;
    let mut shown_mutants = 0usize;
    let mut omitted_mutants = 0usize;

    md.push_str("### Findings\n\n");
    md.push_str("| Severity | Rule | Location | Message |\n");
    md.push_str("| :--- | :--- | :--- | :--- |\n");

    for f in &report.findings {
        if f.code == "SURVIVING_MUTANT" {
            if shown_mutants >= mutant_cap {
                omitted_mutants += 1;
                continue;
            }
            shown_mutants += 1;
        }
        let loc = match f.line {
            Some(ln) => format!("`{}:{}`", f.file, ln),
            None => format!("`{}`", f.file),
        };
        md.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            escape_md_cell(&f.severity),
            escape_md_cell(&f.code),
            escape_md_cell(&loc),
            escape_md_cell(&f.message)
        ));
    }

    if omitted_mutants > 0 {
        md.push_str(&format!(
            "\n> _{} additional surviving mutant(s) omitted (Google display cap: <= {} per mutated file). See full JSON report._\n",
            omitted_mutants, PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD
        ));
    }

    enforce_markdown_byte_cap(md)
}

fn enforce_markdown_byte_cap(md: String) -> String {
    if md.len() <= PR_GATE_MAX_MARKDOWN_BYTES {
        return md;
    }
    const FOOTER: &str = "\n\n> _Output truncated to stay within the 55,000-byte GitHub comment limit. See full JSON report for complete findings._\n";
    let budget = PR_GATE_MAX_MARKDOWN_BYTES.saturating_sub(FOOTER.len());
    let mut truncated = truncate_utf8_to_bytes(&md, budget).to_string();
    truncated.push_str(FOOTER);
    truncated
}

/// Writes `--out-json` and `--out-markdown` unconditionally (including on exit code `2`),
/// creating parent directories as needed.
pub fn write_pr_gate_outputs(
    report: &PrGateReport,
    out_json: Option<&str>,
    out_markdown: Option<&str>,
) -> Result<(), String> {
    if let Some(json_path) = out_json {
        let p = Path::new(json_path);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create parent dir for {}: {}", json_path, e))?;
        }
        let payload = serde_json::to_string_pretty(report)
            .map_err(|e| format!("Failed to serialize PR gate JSON: {}", e))?;
        fs::write(p, payload)
            .map_err(|e| format!("Failed to write PR gate JSON to {}: {}", json_path, e))?;
    }
    if let Some(md_path) = out_markdown {
        let p = Path::new(md_path);
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create parent dir for {}: {}", md_path, e))?;
        }
        let md = format_pr_gate_markdown(report);
        fs::write(p, md)
            .map_err(|e| format!("Failed to write PR gate Markdown to {}: {}", md_path, e))?;
    }
    Ok(())
}

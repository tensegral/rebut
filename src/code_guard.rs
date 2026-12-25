mod rules;
mod signature;

use crate::ast_graph::{
    detect_language_for_ext, is_test_file_path, mask_brace_line, mask_python_line,
    parse_source_content, read_bounded_source_file, sanitize_repo_relative_path,
};
use crate::blueprint::assess_file_risk_tier;
use crate::config::{RebutConfig, SessionState, glob_matches, normalize_rel_path};
use crate::models::{
    CodeCheckReport, CodeViolation, FunctionSpan, FunctionSpecContract, SpecLockEntry, SpecSnippet,
};
use crate::oracle::{
    audit_changed_files_env_keys, collect_unverified_literals, discover_target_specs,
};
use crate::skill_graph::contains_word_ci;
use crate::spec_manager::load_module_spec;
use regex::Regex;
pub(crate) use rules::is_excluded_non_prod_file;
use rules::{check_ast_rules, is_line_suppressed};
use signature::{
    CallerRepoFile, check_caller_signature_breakages, check_signature_against_spec,
    collect_caller_repo_files,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct CheckCodeOptions<'a> {
    /// When `true`, skips writing `.rebut/audit_events.jsonl` (mandatory for CI & `pr-gate`).
    pub read_only: bool,
    /// Optional per-file changed 1-based line numbers (for diff-hunk scoping in `--base` & `pr-gate`).
    pub changed_lines: Option<&'a HashMap<String, HashSet<usize>>>,
}

fn contains_import_pkg(import_line: &str, pkg: &str) -> bool {
    let imp_l = import_line.to_lowercase();
    let pkg_l = pkg.trim().to_lowercase();
    if pkg_l.is_empty() {
        return false;
    }
    contains_word_ci(&imp_l, &pkg_l)
}

fn check_explicit_spec_guards(
    file: &str,
    fn_span: &FunctionSpan,
    guards: &[String],
    lang: &str,
) -> Vec<CodeViolation> {
    let is_brace = lang != "python";
    let mut in_bc = false;
    let masked_lines: Vec<String> = fn_span
        .source
        .lines()
        .map(|l| {
            if is_brace {
                mask_brace_line(l, &mut in_bc)
            } else {
                mask_python_line(l)
            }
        })
        .collect();
    let active_lower = masked_lines.join("\n").to_lowercase();

    let Ok(ident_re) = Regex::new(r"[A-Za-z_][A-Za-z0-9_]{2,}") else {
        return Vec::new();
    };
    const STOPWORDS: &[&str] = &[
        "not", "and", "or", "true", "false", "null", "none", "nil", "self", "cls", "len", "str",
        "int", "bool", "float", "must", "check", "guard", "with", "from", "into", "positive",
        "negative", "valid", "invalid", "empty", "nonzero", "threshold", "limit", "error",
        "exception", "value", "allowed", "forbidden", "required", "greater", "less", "than",
        "equal", "zero", "bound", "bounds", "range", "before", "after", "only", "when", "then",
        "else", "return", "raise", "throw", "should", "cannot", "never", "always", "otherwise",
        "non", "min", "max",
    ];

    let mut out = Vec::new();
    for guard in guards {
        let g = guard.trim();
        if g.is_empty() || matches!(g.to_lowercase().as_str(), "none" | "n/a" | "-") {
            continue;
        }
        let mut idents: Vec<String> = Vec::new();
        for cap in ident_re.captures_iter(g) {
            if let Some(m) = cap.get(0) {
                let tok = m.as_str().to_lowercase();
                if !STOPWORDS.contains(&tok.as_str()) && !idents.contains(&tok) {
                    idents.push(tok);
                }
            }
        }
        if idents.is_empty() {
            continue;
        }

        // Check explicit helper function calls first (`ensure_*`, `verify_*`, `require_*`, `check_*`, `validate_*`)
        let helper_idents: Vec<&String> = idents
            .iter()
            .filter(|id| {
                id.starts_with("ensure_")
                    || id.starts_with("verify_")
                    || id.starts_with("require_")
                    || id.starts_with("check_")
                    || id.starts_with("validate_")
            })
            .collect();

        // Check dotted attribute tails (e.g. `user.is_locked` -> prioritize `is_locked` over generic `user`)
        let mut dotted_attrs: Vec<String> = Vec::new();
        for part in g.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.') {
            if let Some((_, attr)) = part.rsplit_once('.') {
                let al = attr.to_lowercase();
                if al.len() >= 3 && !STOPWORDS.contains(&al.as_str()) && !dotted_attrs.contains(&al)
                {
                    dotted_attrs.push(al);
                }
            }
        }

        let candidates: Vec<&str> = if !helper_idents.is_empty() {
            helper_idents.iter().map(|s| s.as_str()).collect()
        } else if !dotted_attrs.is_empty() {
            dotted_attrs.iter().map(String::as_str).collect()
        } else {
            idents.iter().map(String::as_str).collect()
        };

        let has_guard_check = candidates.iter().any(|cand| {
            let is_helper = cand.starts_with("ensure_")
                || cand.starts_with("verify_")
                || cand.starts_with("require_")
                || cand.starts_with("check_")
                || cand.starts_with("validate_");
            if is_helper && contains_word_ci(&active_lower, cand) {
                return true;
            }
            masked_lines.iter().any(|ml| {
                let l = ml.to_lowercase();
                let has_cond_or_call = l.contains("if ")
                    || l.contains("if(")
                    || l.contains("assert")
                    || l.contains("ensure_")
                    || l.contains("verify_")
                    || l.contains("require_")
                    || l.contains("check_")
                    || l.contains("validate_")
                    || l.contains("match ")
                    || l.contains("switch ");
                has_cond_or_call && contains_word_ci(&l, cand)
            })
        });

        if !has_guard_check {
            out.push(CodeViolation {
                rule_id: "MISSING_GUARD".to_string(),
                severity: "error".to_string(),
                file: file.to_string(),
                symbol: Some(fn_span.name.clone()),
                line: Some(fn_span.start),
                message: format!(
                    "Function '{}' appears to omit Spec-mandated guard `{}`.",
                    fn_span.name, g
                ),
                remediation: format!("Enforce guard `{}` explicitly in '{}'.", g, fn_span.name),
            });
        }
    }
    out
}

fn is_platform_builtin_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("CARGO_")
        || upper.starts_with("NODE_")
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("XDG_")
        || upper.starts_with("GO_")
        || upper.starts_with("CGO_")
        || matches!(
            upper.as_str(),
            "GOOS"
                | "GOARCH"
                | "GOPATH"
                | "GOROOT"
                | "GOMOD"
                | "GOMODCACHE"
                | "GOCACHE"
                | "GOPROXY"
                | "GOFLAGS"
                | "GO111MODULE"
                | "GOENV"
                | "GOBIN"
                | "GOTOOLCHAIN"
                | "GOWORK"
                | "GODEBUG"
                | "GOMAXPROCS"
                | "GONOSUMDB"
                | "GOPRIVATE"
                | "GONOPROXY"
        )
}

fn env_read_line_has_fallback_default(
    content: &str,
    line_1based: usize,
    key: &str,
    lang: &str,
) -> bool {
    let lines: Vec<&str> = content.lines().collect();
    let Some(&line) = lines.get(line_1based.saturating_sub(1)) else {
        return false;
    };
    let trimmed = line.trim();
    match lang {
        "python" => {
            // Only treat 2nd argument inside `getenv("KEY", default)` or `.get("KEY", default)` as a fallback!
            // Never trigger on `call(os.environ["KEY"], timeout=5)`.
            let is_get_call = trimmed.contains("getenv(") || trimmed.contains(".get(");
            if is_get_call
                && let Some(pos) = line.find(key)
            {
                let after = &line[pos + key.len()..];
                if let Some(paren_end) = after.find(')') {
                    if after[..paren_end].contains(',') {
                        return true;
                    }
                } else if after.contains(',') {
                    return true;
                }
            }
            trimmed.contains(" or ")
        }
        "typescript" | "javascript" => {
            if trimmed.contains("??") || trimmed.contains("||") {
                return true;
            }
            // Only match destructuring default `{ KEY = "default" } = process.env` (NEVER `const x = process.env.KEY;`)
            if let Some(open_b) = trimmed.find('{')
                && let Some(close_b) = trimmed.find('}')
                && open_b < close_b
                && let Some(kpos) = trimmed[open_b..close_b].find(key)
            {
                let after_key = trimmed[open_b + kpos + key.len()..close_b].trim_start();
                if after_key.starts_with('=') && !after_key.starts_with("==") {
                    return true;
                }
            }
            false
        }
        "rust" => trimmed.contains(".unwrap_or") || trimmed.contains(".ok()"),
        "go" => {
            let next_line = lines.get(line_1based).copied().unwrap_or("").trim();
            next_line.contains("== \"\"") && next_line.starts_with("if ")
        }
        _ => false,
    }
}

fn find_import_line_1based(content: &str, imp: &str, forbid: &str) -> usize {
    let imp_trimmed = imp.trim();
    for (idx, line) in content.lines().enumerate() {
        let lt = line.trim();
        if (!imp_trimmed.is_empty() && lt.contains(imp_trimmed))
            || contains_import_pkg(lt, forbid)
        {
            return idx + 1;
        }
    }
    1
}

fn collect_monorepo_env_example_keys(repo_path: &Path, rel_file: &str) -> (bool, HashSet<String>) {
    let mut found_any = false;
    let mut keys = HashSet::new();
    let mut cur = repo_path
        .join(rel_file)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_path.to_path_buf());
    loop {
        for tmpl in [".env.example", ".env.sample", ".env.template"] {
            let p = cur.join(tmpl);
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && let Some(raw) = read_bounded_source_file(&p)
            {
                found_any = true;
                for line in raw.trim_start_matches('\u{feff}').lines() {
                    let t = line.trim().trim_start_matches('\u{feff}');
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    let stripped = t.strip_prefix("export ").unwrap_or(t).trim();
                    if let Some((lhs, _)) = stripped.split_once('=') {
                        let k = lhs.trim();
                        if !k.is_empty() {
                            keys.insert(k.to_string());
                        }
                    }
                }
            }
        }
        if cur == repo_path {
            break;
        }
        match cur.parent() {
            Some(parent) if parent.starts_with(repo_path) => cur = parent.to_path_buf(),
            _ => break,
        }
    }
    (found_any, keys)
}

fn violation_in_changed_lines(
    v: &CodeViolation,
    file_changed: Option<&HashSet<usize>>,
    fn_spans: &[FunctionSpan],
) -> bool {
    let Some(changed) = file_changed else {
        return true;
    };
    if changed.is_empty() {
        return false;
    }
    if let Some(ln) = v.line {
        if changed.contains(&ln) {
            return true;
        }
        // For function-level spec rules (`SPEC_SIGNATURE_MISMATCH`, `MISSING_GUARD`), match if any line of the function changed
        if matches!(v.rule_id.as_str(), "SPEC_SIGNATURE_MISMATCH" | "MISSING_GUARD")
            && let Some(ref sym) = v.symbol
            && let Some(span) = fn_spans.iter().find(|f| &f.name == sym)
        {
            return (span.start..=span.end).any(|l| changed.contains(&l));
        }
        return false;
    }
    true
}

pub fn check_code_files(repo_path: &Path, files: &[String]) -> CodeCheckReport {
    check_code_files_with_options(repo_path, files, &CheckCodeOptions::default())
}

pub fn check_code_files_with_options(
    repo_path: &Path,
    files: &[String],
    opts: &CheckCodeOptions<'_>,
) -> CodeCheckReport {
    let cfg = match RebutConfig::load_strict(repo_path) {
        Ok(c) => c,
        Err(err) => {
            crate::diag::warn("config", &err);
            let violation = CodeViolation {
                rule_id: "INVALID_REBUT_TOML".to_string(),
                severity: "error".to_string(),
                file: "rebut.toml".to_string(),
                symbol: None,
                line: Some(1),
                message: err,
                remediation: "Fix TOML syntax or invalid `[gate].mode` (`gradual` | `strict`) in `rebut.toml`.".to_string(),
            };
            return CodeCheckReport {
                status: "violations_found".to_string(),
                passed: false,
                risk_tier: "HIGH".to_string(),
                checked_files: vec!["rebut.toml".to_string()],
                violations: vec![violation],
                unverified_business_rules: Vec::new(),
            };
        }
    };
    let session = SessionState::load(repo_path);

    let mut checked_files = Vec::new();
    let mut violations = Vec::new();
    let mut unverified_business_rules = Vec::new();
    let mut highest_risk = "LOW".to_string();
    let session_active = !session.blueprinted_files.is_empty()
        || !session.modified_files.is_empty()
        || !session.active_read_skills.is_empty()
        || !session.spec_locks.is_empty();

    let risk_rank = |r: &str| match r {
        "HIGH" => 3,
        "MEDIUM" => 2,
        _ => 1,
    };

    let skill_ctx = if session_active {
        Some(crate::skill_graph::SkillInspectionContext::new(repo_path))
    } else {
        None
    };
    let mut caller_repo_files: Option<Vec<CallerRepoFile>> = None;

    for raw_file in files {
        let Some(safe_rel) = sanitize_repo_relative_path(repo_path, raw_file) else {
            continue;
        };
        let norm = normalize_rel_path(&safe_rel);
        let abs = repo_path.join(&norm);
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        let Some(ext) = abs.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        if is_excluded_non_prod_file(&norm, &content) {
            continue;
        }

        checked_files.push(norm.clone());
        let parsed = parse_source_content(&content, &norm, lang);
        let empty_changed_lines = HashSet::new();
        let file_changed = opts
            .changed_lines
            .map(|m| m.get(&norm).unwrap_or(&empty_changed_lines));

        let file_risk = assess_file_risk_tier(repo_path, &norm, Some(&content), 0);
        if risk_rank(&file_risk) > risk_rank(&highest_risk) {
            highest_risk = file_risk;
        }

        let mut file_violations: Vec<CodeViolation> = Vec::new();

        // 1. LAYER_VIOLATION (using exact import line number for diff-hunk scoping)
        for layer in &cfg.architecture_layers {
            if layer.globs.iter().any(|g| glob_matches(g, &norm)) {
                for imp in &parsed.imports {
                    for forbid in &layer.forbid_imports {
                        if contains_import_pkg(imp, forbid) {
                            let imp_line = find_import_line_1based(&content, imp, forbid);
                            file_violations.push(CodeViolation {
                                rule_id: "LAYER_VIOLATION".to_string(),
                                severity: "error".to_string(),
                                file: norm.clone(),
                                symbol: None,
                                line: Some(imp_line),
                                message: format!(
                                    "Layer `{}` forbids importing `{}` (matched `{}`): {}",
                                    layer.name, forbid, imp, layer.reason
                                ),
                                remediation: format!(
                                    "Remove `{}` from `{}` and call an allowed downstream layer.",
                                    forbid, norm
                                ),
                            });
                        }
                    }
                }
            }
        }

        // 2. ENV_CONFIG_DRIFT (warning, exempting platform prefixes, fallback defaults, and monorepo `.env.example`)
        let env_audit = audit_changed_files_env_keys(repo_path, std::slice::from_ref(&norm));
        let (has_monorepo_env, monorepo_keys) = collect_monorepo_env_example_keys(repo_path, &norm);
        if has_monorepo_env || !env_audit.env_example_files.is_empty() {
            let mut declared_all: HashSet<String> = env_audit
                .declared_env_example_keys
                .iter()
                .cloned()
                .collect();
            declared_all.extend(monorepo_keys);

            let mut seen_missing = HashSet::new();
            for usage in &env_audit.referenced_env_keys {
                if is_platform_builtin_env_key(&usage.key) {
                    continue;
                }
                if declared_all.contains(&usage.key) {
                    continue;
                }
                if !env_audit.missing_env_example_keys.contains(&usage.key) {
                    continue;
                }
                if env_read_line_has_fallback_default(&content, usage.line, &usage.key, lang) {
                    continue;
                }
                if seen_missing.insert((usage.key.clone(), usage.line)) {
                    file_violations.push(CodeViolation {
                        rule_id: "ENV_CONFIG_DRIFT".to_string(),
                        severity: "warning".to_string(),
                        file: norm.clone(),
                        symbol: None,
                        line: Some(usage.line),
                        message: format!(
                            "Environment key `{}` referenced in `{}:{}` is missing from `.env.example`.",
                            usage.key, norm, usage.line
                        ),
                        remediation: format!("Document `{}=` in `.env.example`.", usage.key),
                    });
                }
            }
        }

        // Structured spec + authoritative SpecLock (strictly requiring `spec_sha256.is_some()`)
        let structured_mod = load_module_spec(repo_path, &norm);
        if let Some(ref sm) = structured_mod
            && !sm.header.env_keys.is_empty()
        {
            for usage in &env_audit.referenced_env_keys {
                if is_platform_builtin_env_key(&usage.key) {
                    continue;
                }
                if !sm.header.env_keys.iter().any(|k| k == &usage.key) {
                    file_violations.push(CodeViolation {
                        rule_id: "ENV_CONFIG_DRIFT".to_string(),
                        severity: "warning".to_string(),
                        file: norm.clone(),
                        symbol: None,
                        line: Some(usage.line),
                        message: format!(
                            "Environment key `{}` used on line {} is omitted from `Env Keys` in `{}`.",
                            usage.key, usage.line, sm.spec_file
                        ),
                        remediation: format!(
                            "Add `{}` to `- **Env Keys**:` in `{}`.",
                            usage.key, sm.spec_file
                        ),
                    });
                }
            }
        }

        let skill_map = skill_ctx
            .as_ref()
            .map(|ctx| ctx.inspect_target_with_parsed(&norm, None, &content, &parsed));

        // 3. Per-function checks (SPEC_SIGNATURE_MISMATCH, UNVERIFIED_BUSINESS_RULE, explicit spec MISSING_GUARD,
        //    FREE-function CALLER_SIGNATURE_BREAKAGE, UNLOADED_BOUND_SKILL_ADVISORY)
        //    Note: sibling-heuristic MISSING_GUARD is intentionally omitted from check-code/pr-gate
        //    (retained informatively in `rebut context` and `rebut blueprint`).
        for fn_span in &parsed.functions {
            let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short.starts_with("test_") || is_test_file_path(&norm) {
                continue;
            }

            let matched_contract: Option<&FunctionSpecContract> =
                structured_mod.as_ref().and_then(|sm| {
                    sm.functions.iter().find(|fc| {
                        let fs = fc.symbol.split('.').next_back().unwrap_or(&fc.symbol);
                        fc.symbol == fn_span.name || fs == short
                    })
                });
            let fn_lock: Option<&SpecLockEntry> = session
                .spec_locks
                .get(&format!("{}::{}", norm, fn_span.name))
                .or_else(|| session.spec_locks.get(&format!("{}::{}", norm, short)))
                .filter(|l| l.spec_sha256.is_some());

            if let Some(fc) = matched_contract {
                if let Some(v) = check_signature_against_spec(&norm, fn_span, fc, lang) {
                    file_violations.push(v);
                }
                if !fc.is_legacy_unverified {
                    file_violations.extend(check_explicit_spec_guards(
                        &norm,
                        fn_span,
                        &fc.guards,
                        lang,
                    ));
                }
            } else if let Some(lock) = fn_lock {
                if let Some(ref locked_sig) = lock.locked_signature {
                    let temp_contract = FunctionSpecContract {
                        symbol: fn_span.name.clone(),
                        signature: locked_sig.clone(),
                        ..FunctionSpecContract::default()
                    };
                    if let Some(v) =
                        check_signature_against_spec(&norm, fn_span, &temp_contract, lang)
                    {
                        file_violations.push(v);
                    }
                }
                if !lock.locked_guards.is_empty() {
                    file_violations.extend(check_explicit_spec_guards(
                        &norm,
                        fn_span,
                        &lock.locked_guards,
                        lang,
                    ));
                }
            }

            // UNVERIFIED_BUSINESS_RULE — ONLY when backed by real structured spec or `spec_sha256.is_some()` lock!
            let mut lock_snips: Vec<SpecSnippet> = Vec::new();
            let mut has_spec_authority = false;

            if let Some(fc) = matched_contract
                && !fc.is_legacy_unverified
            {
                has_spec_authority = true;
                let mut text_parts = Vec::new();
                if !fc.signature.is_empty() {
                    text_parts.push(fc.signature.clone());
                }
                if !fc.intent.is_empty() {
                    text_parts.push(fc.intent.clone());
                }
                text_parts.extend(fc.inputs.iter().cloned());
                if !fc.returns.is_empty() {
                    text_parts.push(fc.returns.clone());
                }
                if !fc.raises.is_empty() {
                    text_parts.push(fc.raises.clone());
                }
                text_parts.extend(fc.guards.iter().cloned());
                text_parts.extend(fc.constants.iter().cloned());
                if !fc.side_effects_and_invariants.is_empty() {
                    text_parts.push(fc.side_effects_and_invariants.clone());
                }
                text_parts.extend(fc.canonical_cases.iter().cloned());
                if let Some(ref sm) = structured_mod
                    && !sm.header.module_invariants.is_empty()
                {
                    text_parts.push(sm.header.module_invariants.clone());
                }
                if !text_parts.is_empty() {
                    lock_snips.push(SpecSnippet {
                        source: "structured_spec".to_string(),
                        location: norm.clone(),
                        excerpt: text_parts.join(", "),
                    });
                }
            } else if let Some(lock) = fn_lock
                && lock.spec_sha256.is_some()
            {
                has_spec_authority = true;
                if !lock.locked_constants.is_empty() {
                    lock_snips.push(SpecSnippet {
                        source: "spec_lock".to_string(),
                        location: norm.clone(),
                        excerpt: lock.locked_constants.join(", "),
                    });
                }
            }

            if fn_lock.is_some_and(|l| l.spec_sha256.is_some()) {
                let ext_specs = discover_target_specs(
                    repo_path,
                    &norm,
                    short,
                    &fn_span.docstring,
                    None,
                    &[],
                );
                for es in ext_specs {
                    if es.source != "structured_spec" {
                        lock_snips.push(es);
                    }
                }
            } else if has_spec_authority && !fn_span.docstring.trim().is_empty() {
                lock_snips.push(SpecSnippet {
                    source: "docstring".to_string(),
                    location: norm.clone(),
                    excerpt: fn_span.docstring.clone(),
                });
            }

            if has_spec_authority {
                let unverified = collect_unverified_literals(
                    &fn_span.source,
                    lang,
                    &lock_snips,
                    &content,
                    fn_span.start,
                );
                for ul in unverified {
                    if is_line_suppressed(&content, Some(ul.line), "UNVERIFIED_BUSINESS_RULE") {
                        continue;
                    }
                    if let Some(ch) = file_changed
                        && !ch.contains(&ul.line)
                    {
                        continue;
                    }
                    let rule_msg = format!(
                        "[UNVERIFIED_BUSINESS_RULE] {}::{} line {}: literal `{}` (`{}`) is not backed by locked Spec constants or named module constants.",
                        norm, fn_span.name, ul.line, ul.literal, ul.code_line
                    );
                    unverified_business_rules.push(rule_msg.clone());
                    file_violations.push(CodeViolation {
                        rule_id: "UNVERIFIED_BUSINESS_RULE".to_string(),
                        severity: "error".to_string(),
                        file: norm.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(ul.line),
                        message: rule_msg,
                        remediation: "Confirm the business rule with the user, document it in `Constants` of docs/specs/, or update code to match Spec Lock.".to_string(),
                    });
                }
            }

            // CALLER_SIGNATURE_BREAKAGE strictly for FREE functions with direct import verification,
            // honoring BOTH `rebut:ignore[CALLER_SIGNATURE_BREAKAGE]` on the caller file AND `changed_lines` diff scoping!
            let repo_callers = caller_repo_files
                .get_or_insert_with(|| collect_caller_repo_files(repo_path));
            let target_fn_changed = file_changed.is_none_or(|ch| {
                (fn_span.start..=fn_span.end).any(|l| ch.contains(&l))
            });
            let caller_breaks =
                check_caller_signature_breakages(repo_callers, &norm, fn_span, lang);
            for cb in caller_breaks {
                let caller_content = repo_callers
                    .iter()
                    .find(|c| c.rel == cb.file)
                    .map(|c| c.content.as_str());
                if caller_content
                    .is_some_and(|cc| is_line_suppressed(cc, cb.line, &cb.rule_id))
                    || is_line_suppressed(&content, Some(fn_span.start), &cb.rule_id)
                {
                    continue;
                }
                if let Some(changed_map) = opts.changed_lines {
                    let caller_line_changed = cb.line.is_some_and(|ln| {
                        changed_map
                            .get(&cb.file)
                            .is_some_and(|s| s.contains(&ln))
                    });
                    if !target_fn_changed && !caller_line_changed {
                        continue;
                    }
                }
                if cb.severity == "error" {
                    highest_risk = "HIGH".to_string();
                }
                violations.push(cb);
            }

            // UNLOADED_BOUND_SKILL_ADVISORY
            if let Some(ref smap) = skill_map
                && let Some(fn_map) = smap.functions.iter().find(|fm| {
                    let fm_clean = fm.symbol.strip_prefix("FUNC:").unwrap_or(&fm.symbol);
                    let fm_short = fm_clean.split('.').next_back().unwrap_or(fm_clean);
                    fm_clean == fn_span.name || fm_short == short
                })
                && !fn_map.bound_skills.is_empty()
            {
                let any_loaded = fn_map.bound_skills.iter().any(|b| {
                    session
                        .active_read_skills
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(&b.skill_id))
                });
                if !any_loaded {
                    let summaries: Vec<String> = fn_map
                        .bound_skills
                        .iter()
                        .map(|b| format!("{} ({})", b.skill_id, b.description))
                        .collect();
                    file_violations.push(CodeViolation {
                        rule_id: "UNLOADED_BOUND_SKILL_ADVISORY".to_string(),
                        severity: "warning".to_string(),
                        file: norm.clone(),
                        symbol: Some(fn_span.name.clone()),
                        line: Some(fn_span.start),
                        message: format!(
                            "Function '{}' has bound skill(s) not yet loaded in this session: {}",
                            fn_span.name,
                            summaries.join("; ")
                        ),
                        remediation: "Run `rebut skill show <skill_id>` if your current task touches this skill's domain.".to_string(),
                    });
                }
            }
        }

        // 4. Tree-sitter Zero-FP `error` rules & non-blocking `warning` rules
        if cfg.gate.forbid_ai_shortcuts && !is_test_file_path(&norm) {
            file_violations.extend(check_ast_rules(&norm, &content, lang, &parsed.imports));
        }

        // Apply inline `rebut:ignore[<rule_id>]` suppression and optional `changed_lines` diff-hunk scoping
        for v in file_violations {
            if is_line_suppressed(&content, v.line, &v.rule_id) {
                continue;
            }
            if !violation_in_changed_lines(&v, file_changed, &parsed.functions) {
                continue;
            }
            violations.push(v);
        }
    }

    let has_errors = violations.iter().any(|v| v.severity == "error")
        || !unverified_business_rules.is_empty();

    let report = CodeCheckReport {
        status: if has_errors {
            "violations_found".to_string()
        } else {
            "success".to_string()
        },
        passed: !has_errors,
        risk_tier: highest_risk,
        checked_files,
        violations,
        unverified_business_rules,
    };

    if !opts.read_only && !report.passed {
        let error_violations: Vec<&CodeViolation> = report
            .violations
            .iter()
            .filter(|v| v.severity == "error")
            .collect();
        let first_err = error_violations.first();
        let first_file = first_err
            .map(|v| v.file.as_str())
            .or_else(|| report.checked_files.first().map(String::as_str));
        let first_sym = first_err.and_then(|v| v.symbol.as_deref());
        let rule_ids: Vec<&str> = error_violations
            .iter()
            .map(|v| v.rule_id.as_str())
            .collect();
        let err_count = error_violations
            .len()
            .max(report.unverified_business_rules.len());
        let first_msg = first_err
            .map(|v| v.message.as_str())
            .or_else(|| report.unverified_business_rules.first().map(String::as_str))
            .unwrap_or("code check failed");
        let detail = format!(
            "CodeGuard caught {} error violation(s) across {} checked file(s): {}",
            err_count,
            report.checked_files.len(),
            first_msg
        );
        crate::audit::record_audit_event(
            repo_path,
            "CODE_GUARD_CATCH",
            first_file,
            first_sym,
            detail,
            Some(serde_json::json!({
                "risk_tier": report.risk_tier,
                "error_count": error_violations.len(),
                "rule_ids": rule_ids,
                "checked_files": report.checked_files,
            })),
        );
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_spec_returns_raises_guards_cases_and_audit_catch() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("docs/specs/src")).expect("mkdir specs");

        fs::write(
            repo.join("docs/specs/src/billing.py.spec.md"),
            r#"# Module Spec: `src/billing.py`
- **Domain**: Billing

## FUNC:compute_fee
- **Signature**: `def compute_fee(amount: int) -> int`
- **Intent**: Compute fee with cap
- **Inputs**:
  - `amount: int` — order amount
- **Output & Errors**:
  - **Returns**: `int` fee capped at 500
  - **Raises**: `ValueError` if amount > 10000
- **Guards**: amount <= 10000
- **Constants**: none
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `(100) -> 25`
"#,
        )
        .expect("write spec");

        fs::write(
            repo.join("src/billing.py"),
            r#"def compute_fee(amount: int) -> int:
    if amount > 10000:
        raise ValueError("too high")
    return min(500, 25)
"#,
        )
        .expect("write billing");

        let ok_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(ok_report.passed, "expected pass, got {:?}", ok_report.violations);

        // Now add an unverified magic number 777 so CodeGuard fails and logs CODE_GUARD_CATCH
        fs::write(
            repo.join("src/billing.py"),
            r#"def compute_fee(amount: int) -> int:
    if amount > 10000:
        raise ValueError("too high")
    return 777
"#,
        )
        .expect("write bad billing");

        let fail_report = check_code_files(repo, &["src/billing.py".to_string()]);
        assert!(!fail_report.passed);
        let events = crate::audit::read_audit_events(repo, Some("CODE_GUARD_CATCH"), None, None);
        assert_eq!(events.len(), 1, "expected 1 CODE_GUARD_CATCH event: {:?}", events);
    }
}

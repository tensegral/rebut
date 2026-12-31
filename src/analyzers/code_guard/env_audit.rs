use crate::analyzers::ts_parser::{
    mask_comments_and_strings_via_ast, mask_comments_only_via_ast,
};
use crate::foundation::fs_util::{read_bounded_source_file, sanitize_repo_relative_path};
use crate::foundation::text::is_test_file_path;
use crate::foundation::ts_lang::detect_language_for_ext;
use crate::foundation::types::{AuditStrictness, CodeViolation, ConfigAuditReport, EnvKeyUsage};
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const ALLOWED_ENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

const OS_BUILTIN_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "PWD",
    "SHELL",
    "TERM",
    "LANG",
    "LC_ALL",
    "CI",
    "GITHUB_ACTIONS",
    "RUST_BACKTRACE",
    "CARGO_MANIFEST_DIR",
    "PYTHONPATH",
    "GOPATH",
    "GOCACHE",
];

/// Returns `true` for `.env` or `.env.<env>` secret files while allowing `.env.example`,
/// `.env.sample`, and `.env.template`.
pub fn is_secret_env_file(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let fname = norm
        .rsplit('/')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase();
    if ALLOWED_ENV_TEMPLATES.contains(&fname.as_str()) {
        return false;
    }
    fname == ".env" || fname.starts_with(".env.")
}

fn env_read_regexes() -> &'static Vec<Regex> {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        let patterns = [
            r#"\b(?:os\.)?getenv\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"#,
            r#"\b(?:os\.)?environ\.get\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"#,
            r#"\b(?:os\.)?environ\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"#,
            r#"(?:std::)?env::var(?:_os)?\(\s*"([A-Za-z_][A-Za-z0-9_]*)""#,
            r#"(?:option_)?env!\(\s*"([A-Za-z_][A-Za-z0-9_]*)""#,
            r#"process\.env\.([A-Za-z_][A-Za-z0-9_]*)"#,
            r#"process\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"#,
            r#"import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"#,
            r#"import\.meta\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"#,
            r#"Deno\.env\.get\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']"#,
            r#"Bun\.env\.([A-Za-z_][A-Za-z0-9_]*)"#,
            r#"Bun\.env\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]"#,
            r#"os\.(?:Getenv|LookupEnv)\(\s*["`]([A-Za-z_][A-Za-z0-9_]*)["`]"#,
        ];
        patterns.iter().filter_map(|p| Regex::new(p).ok()).collect()
    })
}

fn env_destructure_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\{\s*([^{};]+?)\s*\}\s*=\s*(?:process\.env|import\.meta\.env|Bun\.env)\b").ok()
    })
    .as_ref()
}

fn line_number_at_offset(buf: &str, byte_offset: usize) -> usize {
    let end = byte_offset.min(buf.len());
    1 + buf.as_bytes()[..end]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn parse_env_template_keys(content: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let stripped_bom = content.trim_start_matches('\u{feff}');
    for raw_line in stripped_bom.lines() {
        let trimmed = raw_line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((lhs, _)) = without_export.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        if !key.is_empty()
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !keys.contains(&key.to_string())
        {
            keys.push(key.to_string());
        }
    }
    keys
}

fn push_destructured_env_segment(
    seg: &str,
    inner_start: usize,
    seg_start: usize,
    active_keep_strings: &str,
    safe_rel: &str,
    seen_usages: &mut HashSet<(String, String, usize)>,
    referenced_env_keys: &mut Vec<EnvKeyUsage>,
) {
    let trimmed_seg = seg.trim();
    if trimmed_seg.is_empty() || trimmed_seg.starts_with("...") {
        return;
    }
    let before_eq = trimmed_seg.split('=').next().unwrap_or(trimmed_seg);
    let key = before_eq.split(':').next().unwrap_or(before_eq).trim();
    let valid_ident = !key.is_empty()
        && key.chars().enumerate().all(|(i, c)| {
            c == '_'
                || (i == 0 && c.is_ascii_alphabetic())
                || (i > 0 && c.is_ascii_alphanumeric())
        });
    if !valid_ident {
        return;
    }
    let lead_ws = seg.len() - seg.trim_start().len();
    let key_offset = inner_start + seg_start + lead_ws;
    let line_no = line_number_at_offset(active_keep_strings, key_offset);
    let usage_id = (key.to_string(), safe_rel.to_string(), line_no);
    if seen_usages.insert(usage_id) {
        referenced_env_keys.push(EnvKeyUsage {
            key: key.to_string(),
            file: safe_rel.to_string(),
            line: line_no,
        });
    }
}

/// Scans `changed_files` for Core-4 environment variable reads using Tree-sitter AST masking
/// (`mask_comments_only_via_ast` + `mask_comments_and_strings_via_ast`) and compares referenced
/// key names against `.env.example` / `.env.sample` / `.env.template` (never reading `.env`).
pub fn audit_changed_files_env_keys(
    repo_path: &Path,
    changed_files: &[String],
) -> ConfigAuditReport {
    let mut env_example_files = Vec::new();
    let mut declared_set = HashSet::new();
    let mut declared_env_example_keys = Vec::new();

    for &tmpl in ALLOWED_ENV_TEMPLATES {
        let abs_tmpl = repo_path.join(tmpl);
        if let Ok(meta) = fs::symlink_metadata(&abs_tmpl)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && let Some(content) = read_bounded_source_file(&abs_tmpl)
        {
            env_example_files.push(tmpl.to_string());
            for k in parse_env_template_keys(&content) {
                if declared_set.insert(k.clone()) {
                    declared_env_example_keys.push(k);
                }
            }
        }
    }
    declared_env_example_keys.sort();

    if changed_files.is_empty() {
        return ConfigAuditReport {
            env_example_files,
            referenced_env_keys: Vec::new(),
            declared_env_example_keys,
            missing_env_example_keys: Vec::new(),
        };
    }

    let regexes = env_read_regexes();
    let mut referenced_env_keys = Vec::new();
    let mut seen_usages = HashSet::new();

    for rel_file in changed_files {
        if is_test_file_path(rel_file) || is_secret_env_file(rel_file) {
            continue;
        }
        let Some(safe_rel) = sanitize_repo_relative_path(repo_path, rel_file) else {
            continue;
        };
        let abs_p = repo_path.join(&safe_rel);
        let Some(ext) = abs_p.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let Some(content) = read_bounded_source_file(&abs_p) else {
            continue;
        };

        let active_keep_strings = mask_comments_only_via_ast(&content, &safe_rel, lang);
        let fully_masked = mask_comments_and_strings_via_ast(&content, &safe_rel, lang);
        if fully_masked.trim().is_empty() {
            continue;
        }

        let keep_bytes = active_keep_strings.as_bytes();
        let masked_bytes = fully_masked.as_bytes();

        for re in regexes {
            for cap in re.captures_iter(&active_keep_strings) {
                let (Some(full_m), Some(key_m)) = (cap.get(0), cap.get(1)) else {
                    continue;
                };
                let start = full_m.start();
                if masked_bytes.get(start) != keep_bytes.get(start)
                    || masked_bytes.get(start) == Some(&b' ')
                {
                    continue;
                }
                let key = key_m.as_str().trim();
                if key.is_empty() {
                    continue;
                }
                let line_no = line_number_at_offset(&active_keep_strings, start);
                let usage_id = (key.to_string(), safe_rel.clone(), line_no);
                if seen_usages.insert(usage_id) {
                    referenced_env_keys.push(EnvKeyUsage {
                        key: key.to_string(),
                        file: safe_rel.clone(),
                        line: line_no,
                    });
                }
            }
        }

        if matches!(lang, "typescript" | "javascript")
            && let Some(destr_re) = env_destructure_regex()
        {
            for cap in destr_re.captures_iter(&active_keep_strings) {
                let (Some(full_m), Some(inner_m)) = (cap.get(0), cap.get(1)) else {
                    continue;
                };
                let start = full_m.start();
                if masked_bytes.get(start) != keep_bytes.get(start)
                    || masked_bytes.get(start) == Some(&b' ')
                {
                    continue;
                }
                let inner_start = inner_m.start();
                let inner_end = inner_m.end().min(fully_masked.len());
                if inner_start >= inner_end {
                    continue;
                }
                let masked_inner = &fully_masked[inner_start..inner_end];
                let mut seg_start = 0usize;
                for (rel_i, b) in masked_inner.bytes().enumerate() {
                    if b == b',' {
                        push_destructured_env_segment(
                            &masked_inner[seg_start..rel_i],
                            inner_start,
                            seg_start,
                            &active_keep_strings,
                            &safe_rel,
                            &mut seen_usages,
                            &mut referenced_env_keys,
                        );
                        seg_start = rel_i + 1;
                    }
                }
                if seg_start <= masked_inner.len() {
                    push_destructured_env_segment(
                        &masked_inner[seg_start..],
                        inner_start,
                        seg_start,
                        &active_keep_strings,
                        &safe_rel,
                        &mut seen_usages,
                        &mut referenced_env_keys,
                    );
                }
            }
        }
    }

    referenced_env_keys.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut missing_set = HashSet::new();
    let mut missing_env_example_keys = Vec::new();
    for usage in &referenced_env_keys {
        if OS_BUILTIN_ENV_KEYS.contains(&usage.key.as_str()) {
            continue;
        }
        if !declared_set.contains(&usage.key) && missing_set.insert(usage.key.clone()) {
            missing_env_example_keys.push(usage.key.clone());
        }
    }
    missing_env_example_keys.sort();

    ConfigAuditReport {
        env_example_files,
        referenced_env_keys,
        declared_env_example_keys,
        missing_env_example_keys,
    }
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

fn collect_monorepo_env_example_keys(repo_path: &Path, rel_file: &str) -> (bool, HashSet<String>) {
    let mut found_any = false;
    let mut keys = HashSet::new();
    let mut cur = repo_path
        .join(rel_file)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_path.to_path_buf());
    loop {
        for tmpl in ALLOWED_ENV_TEMPLATES {
            let p = cur.join(tmpl);
            if let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file() && !meta.file_type().is_symlink()
                    && let Some(tmpl_text) = read_bounded_source_file(&p) {
                        found_any = true;
                        for k in parse_env_template_keys(&tmpl_text) {
                            keys.insert(k);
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

/// Emits `ENV_CONFIG_DRIFT` violations (`warning` in `VerifyDefault`, `error` in `StrictOrRlvr`).
pub(super) fn collect_env_drift_violations(
    repo_path: &Path,
    norm_file: &str,
    content: &str,
    lang: &str,
    strictness: AuditStrictness,
) -> Vec<CodeViolation> {
    let env_audit = audit_changed_files_env_keys(repo_path, &[norm_file.to_string()]);
    let (has_monorepo_env, monorepo_keys) = collect_monorepo_env_example_keys(repo_path, norm_file);
    if !has_monorepo_env && env_audit.env_example_files.is_empty() {
        return Vec::new();
    }
    let mut declared_all: HashSet<String> = env_audit
        .declared_env_example_keys
        .iter()
        .cloned()
        .collect();
    declared_all.extend(monorepo_keys);

    let sev = match strictness {
        AuditStrictness::VerifyDefault => "warning",
        AuditStrictness::StrictOrRlvr => "error",
    };

    let mut seen_missing = HashSet::new();
    let mut out = Vec::new();
    for usage in &env_audit.referenced_env_keys {
        if is_platform_builtin_env_key(&usage.key)
            || declared_all.contains(&usage.key)
            || !env_audit.missing_env_example_keys.contains(&usage.key)
            || env_read_line_has_fallback_default(content, usage.line, &usage.key, lang)
        {
            continue;
        }
        if seen_missing.insert((usage.key.clone(), usage.line)) {
            out.push(CodeViolation {
                rule_id: "ENV_CONFIG_DRIFT".to_string(),
                severity: sev.to_string(),
                file: norm_file.to_string(),
                symbol: None,
                line: Some(usage.line),
                message: format!(
                    "Environment key `{}` referenced in `{}:{}` is missing from `.env.example`.",
                    usage.key, norm_file, usage.line
                ),
                remediation: format!("Document `{}=` in `.env.example`.", usage.key),
            });
        }
    }
    out
}

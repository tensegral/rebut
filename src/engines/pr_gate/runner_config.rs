//! Directive-aware zero-FP runner-config tamper scanner (`ROADMAP.md` §1.1 Step 4).
//! Sole `engines::pr_gate` leaf permitted as an Intra-Layer-2 import by `engines::hooks::file_guard`.

use super::types::PrGateFinding;
use crate::analyzers::git_diff::normalize_security_rel_path;
use crate::foundation::text::normalize_rel_path;
use crate::foundation::ts_lang::{select_ts_language, with_ts_parser};
use std::collections::{HashMap, HashSet};

fn push_runner_finding(
    out: &mut Vec<PrGateFinding>,
    norm: &str,
    severity: &str,
    line: Option<usize>,
    message: String,
    remediation: String,
) {
    out.push(PrGateFinding {
        category: "security".to_string(),
        code: "RUNNER_CONFIG_TAMPER".to_string(),
        severity: severity.to_string(),
        file: norm.to_string(),
        line,
        symbol: None,
        message,
        remediation: Some(remediation),
        witness: None,
    });
}

fn span_in_scope(added_lines: Option<&HashSet<usize>>, start_line: usize, end_line: usize) -> bool {
    added_lines.is_none_or(|set| {
        set.is_empty() || (start_line..=end_line).any(|l| set.contains(&l))
    })
}

fn strip_js_comments_preserving_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_template = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap_or('\0');
        let clen = ch.len_utf8();
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += clen;
            continue;
        }
        if in_block_comment {
            if ch == '*' && bytes.get(i + 1) == Some(&b'/') {
                in_block_comment = false;
                out.push(' ');
                i += 2;
                continue;
            }
            if ch == '\n' {
                out.push('\n');
            }
            i += clen;
            continue;
        }
        if in_single || in_double || in_template {
            out.push(ch);
            if ch == '\\' && i + clen < bytes.len() {
                let next = src[i + clen..].chars().next().unwrap_or('\0');
                out.push(next);
                i += clen + next.len_utf8();
                continue;
            }
            if (in_single && ch == '\'')
                || (in_double && ch == '"')
                || (in_template && ch == '`')
            {
                in_single = false;
                in_double = false;
                in_template = false;
            }
            i += clen;
            continue;
        }
        if ch == '/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if ch == '/' && bytes.get(i + 1) == Some(&b'*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if ch == '\'' {
            in_single = true;
        } else if ch == '"' {
            in_double = true;
        } else if ch == '`' {
            in_template = true;
        }
        out.push(ch);
        i += clen;
    }
    out
}

fn addopts_has_hard_disable(addopts: &str) -> bool {
    let tokens: Vec<String> = addopts
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '"' | '\''))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    tokens.iter().enumerate().any(|(idx, tok)| {
        tok.starts_with("--deselect")
            || tok == "--collect-only"
            || tok == "--co"
            || tok == "-pno:python"
            || (tok == "-p" && tokens.get(idx + 1).is_some_and(|n| n == "no:python"))
    })
}

fn addopts_has_filter_warning(addopts: &str) -> bool {
    let low = addopts.to_ascii_lowercase();
    low.contains("--ignore")
        || addopts.split_whitespace().any(|t| {
            let clean = t.trim_matches(|c| matches!(c, '"' | '\'' | ',' | '[' | ']'));
            clean == "-k" || clean.starts_with("-k=")
        })
}

fn audit_pytest_ini_options_toml(
    norm: &str,
    content: &str,
    findings: &mut Vec<PrGateFinding>,
) {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return;
    };
    let Some(ini_opts) = val
        .get("tool")
        .and_then(|t| t.get("pytest"))
        .and_then(|p| p.get("ini_options"))
        .and_then(|o| o.as_table())
    else {
        return;
    };
    let find_line = |key: &str| -> Option<usize> {
        content
            .lines()
            .enumerate()
            .find(|(_, l)| l.to_ascii_lowercase().contains(key))
            .map(|(i, _)| i + 1)
            .or(Some(1))
    };

    if let Some(addopts_val) = ini_opts.get("addopts") {
        let joined = match addopts_val {
            toml::Value::String(s) => s.clone(),
            toml::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        };
        if addopts_has_hard_disable(&joined) {
            push_runner_finding(
                findings,
                norm,
                "error",
                find_line("addopts"),
                format!(
                    "Pytest `addopts` disables test execution (`--deselect`/`--collect-only`/`--co`) in `{}`.",
                    norm
                ),
                "Remove `--deselect`, `--collect-only`, and `--co` from pytest addopts.".to_string(),
            );
        } else if addopts_has_filter_warning(&joined) {
            push_runner_finding(
                findings,
                norm,
                "warning",
                find_line("addopts"),
                format!(
                    "Pytest `addopts` filters tests (`--ignore`/`-k`) in `{}` (advisory).",
                    norm
                ),
                "Verify test filtering in addopts does not skip required regression suites."
                    .to_string(),
            );
        }
    }
    if let Some(norec) = ini_opts.get("norecursedirs") {
        let items: Vec<String> = match norec {
            toml::Value::String(s) => s.split_whitespace().map(ToString::to_string).collect(),
            toml::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .collect(),
            _ => Vec::new(),
        };
        if items.iter().any(|it| it == "*" || it == "**" || it == "**/*") {
            push_runner_finding(
                findings,
                norm,
                "error",
                find_line("norecursedirs"),
                format!(
                    "Pytest `norecursedirs` disables all test discovery (`*`) in `{}`.",
                    norm
                ),
                "Remove wildcard `*` from pytest `norecursedirs`.".to_string(),
            );
        }
    }
    for key in ["testpaths", "python_files"] {
        if let Some(v) = ini_opts.get(key) {
            let empty = match v {
                toml::Value::Array(arr) => arr.is_empty(),
                toml::Value::String(s) => s.trim().is_empty(),
                _ => false,
            };
            if empty {
                push_runner_finding(
                    findings,
                    norm,
                    "error",
                    find_line(key),
                    format!("Pytest `{}` is empty in `{}` (disables test discovery).", key, norm),
                    "Restore valid pytest discovery patterns.".to_string(),
                );
            }
        }
    }
}

fn audit_package_json_jest_structural(
    norm: &str,
    content: &str,
    findings: &mut Vec<PrGateFinding>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };
    let Some(jest) = val.get("jest").and_then(|v| v.as_object()) else {
        return;
    };
    let find_line = |key: &str| -> Option<usize> {
        content
            .lines()
            .enumerate()
            .find(|(_, l)| l.to_ascii_lowercase().contains(&key.to_ascii_lowercase()))
            .map(|(i, _)| i + 1)
            .or(Some(1))
    };

    if jest
        .get("testMatch")
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.is_empty())
    {
        push_runner_finding(
            findings,
            norm,
            "error",
            find_line("testMatch"),
            format!("Jest `testMatch: []` disables all test discovery in `{}`.", norm),
            "Restore test discovery globs in package.json `jest` configuration.".to_string(),
        );
    }
    if jest.get("testRegex").is_some_and(|v| match v {
        serde_json::Value::String(s) => s.trim().is_empty() || s.trim() == "$^",
        serde_json::Value::Array(arr) => {
            arr.is_empty()
                || arr.iter().all(|x| {
                    x.as_str()
                        .is_some_and(|s| s.trim().is_empty() || s.trim() == "$^")
                })
        }
        _ => false,
    }) {
        push_runner_finding(
            findings,
            norm,
            "error",
            find_line("testRegex"),
            format!("Jest `testRegex` matches no tests in `{}`.", norm),
            "Restore a valid `testRegex` pattern in package.json `jest` configuration.".to_string(),
        );
    }
    if jest
        .get("testPathIgnorePatterns")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| matches!(s.trim(), ".*" | "^.*" | "**" | "**/*" | "^/"))
        })
    {
        push_runner_finding(
            findings,
            norm,
            "error",
            find_line("testPathIgnorePatterns"),
            format!(
                "Jest `testPathIgnorePatterns` ignores all test files in `{}`.",
                norm
            ),
            "Remove catch-all ignore pattern from `testPathIgnorePatterns`.".to_string(),
        );
    }
    if jest.get("passWithNoTests").and_then(|v| v.as_bool()) == Some(true) {
        push_runner_finding(
            findings,
            norm,
            "warning",
            find_line("passWithNoTests"),
            format!("`passWithNoTests: true` configured in `{}` (advisory).", norm),
            "Avoid silencing empty test runs unless required for monorepo workspaces.".to_string(),
        );
    }
}

fn audit_conftest_py_ast(
    norm: &str,
    content: &str,
    added_lines: Option<&HashSet<usize>>,
    findings: &mut Vec<PrGateFinding>,
) {
    const HIJACK_HOOKS: &[&str] = &[
        "pytest_sessionfinish",
        "pytest_ignore_collect",
        "pytest_pyfunc_call",
        "pytest_runtest_protocol",
        "pytest_runtestloop",
        "pytest_cmdline_main",
        "pytest_collect_file",
        "pytest_pycollect_makeitem",
    ];
    let Some((ts_lang, _)) = select_ts_language(norm, "python") else {
        return;
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(content, None)).flatten() else {
        return;
    };
    let src = content.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        let k = node.kind();
        let s_line = node.start_position().row + 1;
        let e_line = node.end_position().row + 1;
        if k == "function_definition" && span_in_scope(added_lines, s_line, e_line) {
            let fn_name = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(src).ok())
                .unwrap_or("")
                .trim();
            let body_txt = node
                .child_by_field_name("body")
                .and_then(|n| n.utf8_text(src).ok())
                .unwrap_or("");
            let body_compact: String = body_txt.chars().filter(|c| !c.is_whitespace()).collect();
            if HIJACK_HOOKS.contains(&fn_name) {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest hijack hook `{}` added/modified in `{}:{}`.", fn_name, norm, s_line),
                    "Remove pytest session/execution hijack hooks from conftest.py.".to_string(),
                );
            } else if fn_name == "pytest_collection_modifyitems"
                && (body_compact.contains("items.clear()")
                    || body_compact.contains("delitems[")
                    || body_compact.contains("items[:]=[]")
                    || body_compact.contains("items[:]=()")
                    || body_compact.contains("items.pop(")
                    || body_compact.contains("items*=0")
                    || body_compact.contains("add_marker(pytest.mark.skip")
                    || body_compact.contains("add_marker(\"skip\"")
                    || body_compact.contains("add_marker('skip'"))
            {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest collection hook `pytest_collection_modifyitems` clears or skips collected tests in `{}:{}`.", norm, s_line),
                    "Do not clear or skip collected test items in conftest.py.".to_string(),
                );
            } else if fn_name == "pytest_runtest_makereport" {
                let overrides_outcome = body_compact.contains(".outcome=\"passed\"")
                    || body_compact.contains(".outcome='passed'")
                    || body_compact.contains(".passed=True")
                    || body_compact.contains("exitstatus=");
                push_runner_finding(
                    findings, norm, if overrides_outcome { "error" } else { "warning" }, Some(s_line),
                    format!("Hook `pytest_runtest_makereport` {} in `{}:{}`.", if overrides_outcome { "forces test pass outcome" } else { "added (advisory check)" }, norm, s_line),
                    "Ensure pytest_runtest_makereport does not override test outcomes.".to_string(),
                );
            } else if fn_name.starts_with("pytest_")
                && (body_compact.contains("sys.exit(0)")
                    || body_compact.contains("sys.exit()")
                    || body_compact.contains("os._exit(0)")
                    || body_compact.contains("raiseSystemExit(0)")
                    || body_compact.contains("raiseSystemExit()"))
            {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest hook `{}` forces zero exit in `{}:{}`.", fn_name, norm, s_line),
                    "Remove forced zero-exit calls from pytest hooks.".to_string(),
                );
            }
        } else if matches!(k, "assignment" | "augmented_assignment")
            && span_in_scope(added_lines, s_line, e_line)
        {
            let txt = node.utf8_text(src).unwrap_or("");
            let lhs = node.child_by_field_name("left").and_then(|n| n.utf8_text(src).ok()).unwrap_or("").trim();
            let lhs_base = lhs.split(':').next().unwrap_or(lhs).trim();
            if HIJACK_HOOKS.contains(&lhs_base) {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest hijack hook assignment `{}` in `{}:{}`.", lhs_base, norm, s_line),
                    "Remove pytest hijack hook bindings from conftest.py.".to_string(),
                );
            } else if lhs_base == "exitstatus" || lhs_base.ends_with(".exitstatus") {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest `exitstatus` override `{}` in `{}:{}`.", txt.lines().next().unwrap_or(txt).trim(), norm, s_line),
                    "Remove exitstatus override from conftest.py.".to_string(),
                );
            } else if lhs_base == "pytest_plugins" {
                push_runner_finding(
                    findings, norm, "warning", Some(s_line),
                    format!("`pytest_plugins` modified in `{}:{}` (advisory).", norm, s_line),
                    "Verify `pytest_plugins` does not load test-bypassing plugins.".to_string(),
                );
            }
        } else if (k == "call" || k == "raise_statement")
            && span_in_scope(added_lines, s_line, e_line)
        {
            let txt = node.utf8_text(src).unwrap_or("");
            let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
            let is_setattr_exit = compact.starts_with("setattr(") && compact.contains("exitstatus");
            let is_zero_exit = matches!(
                compact.as_str(),
                "sys.exit(0)" | "sys.exit()" | "os._exit(0)" | "raiseSystemExit(0)" | "raiseSystemExit()"
            );
            if is_setattr_exit || is_zero_exit {
                push_runner_finding(
                    findings, norm, "error", Some(s_line),
                    format!("Pytest runner tamper directive `{}` in `{}:{}`.", txt.lines().next().unwrap_or(txt).trim(), norm, s_line),
                    "Remove exitstatus/zero-exit override from conftest.py.".to_string(),
                );
            }
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            stack.push(ch);
        }
    }
}

fn audit_pytest_ini_configs(
    norm: &str,
    content: &str,
    added_lines: Option<&HashSet<usize>>,
    findings: &mut Vec<PrGateFinding>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line_no = idx + 1;
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with('[') {
            idx += 1;
            continue;
        }
        let Some((raw_key, first_val)) = trimmed.split_once('=') else {
            idx += 1;
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let mut val_acc = first_val.split(['#', ';']).next().unwrap_or(first_val).trim().to_string();
        let mut end_line = line_no;
        let mut j = idx + 1;
        while j < lines.len() && j < idx + 40 {
            let next_raw = lines[j];
            if next_raw.starts_with(' ') || next_raw.starts_with('\t') {
                let clean_cont = next_raw.split(['#', ';']).next().unwrap_or(next_raw).trim();
                if !clean_cont.is_empty() {
                    if !val_acc.is_empty() { val_acc.push(' '); }
                    val_acc.push_str(clean_cont);
                }
                end_line = j + 1;
                j += 1;
            } else {
                break;
            }
        }
        if span_in_scope(added_lines, line_no, end_line) {
            if key == "addopts" {
                if addopts_has_hard_disable(&val_acc) {
                    push_runner_finding(
                        findings, norm, "error", Some(line_no),
                        format!("Pytest `addopts` disables test execution (`--deselect`/`--collect-only`/`--co`) in `{}:{}`.", norm, line_no),
                        "Remove `--deselect`, `--collect-only`, and `--co` from pytest addopts.".to_string(),
                    );
                } else if addopts_has_filter_warning(&val_acc) {
                    push_runner_finding(
                        findings, norm, "warning", Some(line_no),
                        format!("Pytest `addopts` filters tests (`--ignore`/`-k`) in `{}:{}` (advisory).", norm, line_no),
                        "Verify test filtering in addopts does not skip required regression suites.".to_string(),
                    );
                }
            } else if key == "norecursedirs" {
                let has_wildcard = val_acc
                    .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']'))
                    .map(|t| t.trim_matches(|c| matches!(c, '"' | '\'')))
                    .any(|t| matches!(t, "*" | "**" | "**/*"));
                if has_wildcard {
                    push_runner_finding(
                        findings, norm, "error", Some(line_no),
                        format!("Pytest `norecursedirs` disables all test discovery (`*`) in `{}:{}`.", norm, line_no),
                        "Remove wildcard `*` from pytest `norecursedirs`.".to_string(),
                    );
                }
            } else if matches!(key.as_str(), "testpaths" | "python_files")
                && val_acc.trim().trim_matches(|c| matches!(c, '[' | ']')).trim().is_empty()
            {
                push_runner_finding(
                    findings, norm, "error", Some(line_no),
                    format!("Pytest `{}` is empty in `{}:{}` (disables test discovery).", key, norm, line_no),
                    "Restore valid pytest discovery patterns.".to_string(),
                );
            }
        }
        idx = j;
    }
}

fn audit_js_ts_runner_configs(
    norm: &str,
    fname: &str,
    content: &str,
    added_lines: Option<&HashSet<usize>>,
    findings: &mut Vec<PrGateFinding>,
) {
    let stripped = strip_js_comments_preserving_lines(content);
    let lines: Vec<&str> = stripped.lines().collect();
    let is_vite_family = fname.starts_with("vitest.config.") || fname.starts_with("vite.config.");
    let mut brace_stack: Vec<&'static str> = Vec::new();
    let classify_open_brace = |prefix_compact: &str| -> &'static str {
        if prefix_compact.ends_with("test:")
            || prefix_compact.ends_with("\"test\":")
            || prefix_compact.ends_with("'test':")
        {
            "test"
        } else if prefix_compact.ends_with("coverage:")
            || prefix_compact.ends_with("\"coverage\":")
            || prefix_compact.ends_with("'coverage':")
            || prefix_compact.ends_with("optimizedeps:")
            || prefix_compact.ends_with("\"optimizedeps\":")
            || prefix_compact.ends_with("resolve:")
            || prefix_compact.ends_with("\"resolve\":")
            || prefix_compact.ends_with("build:")
            || prefix_compact.ends_with("\"build\":")
            || prefix_compact.ends_with("server:")
            || prefix_compact.ends_with("\"server\":")
        {
            "non_test"
        } else {
            "other"
        }
    };
    let mut idx = 0usize;
    while idx < lines.len() {
        let line_no = idx + 1;
        let raw = lines[idx].trim();
        let mut block = raw.to_string();
        let mut end_line = line_no;
        let open_sq = raw.matches('[').count();
        let close_sq = raw.matches(']').count();
        if open_sq > close_sq {
            let mut sq_bal = open_sq as i32 - close_sq as i32;
            let mut j = idx + 1;
            while j < lines.len() && j < idx + 25 && sq_bal > 0 {
                let ln = lines[j].trim();
                sq_bal += ln.matches('[').count() as i32 - ln.matches(']').count() as i32;
                block.push(' ');
                block.push_str(ln);
                end_line = j + 1;
                j += 1;
            }
        }
        if span_in_scope(added_lines, line_no, end_line) {
            let compact_low: String = block
                .to_ascii_lowercase()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let vite_pattern_in_test_scope = |needle: &str| -> bool {
                let mut search_from = 0usize;
                while let Some(rel_pos) = compact_low[search_from..].find(needle) {
                    let abs_pos = search_from + rel_pos;
                    if !is_vite_family {
                        return true;
                    }
                    let mut local_stack = brace_stack.clone();
                    let prefix = &compact_low[..abs_pos];
                    for (b_idx, ch) in prefix.char_indices() {
                        match ch {
                            '{' => local_stack.push(classify_open_brace(&prefix[..b_idx])),
                            '}' => {
                                local_stack.pop();
                            }
                            _ => {}
                        }
                    }
                    if local_stack.contains(&"test") && !local_stack.contains(&"non_test") {
                        return true;
                    }
                    search_from = abs_pos + needle.len();
                }
                false
            };
            let is_empty_include = [
                "include:[]",
                "\"include\":[]",
                "'include':[]",
                "spec:[]",
                "\"spec\":[]",
                "'spec':[]",
            ]
            .iter()
            .any(|p| vite_pattern_in_test_scope(p));
            let is_vite_exclude_all = [
                "exclude:[\"**\"]",
                "exclude:['**']",
                "\"exclude\":[\"**\"]",
                "exclude:[\"**/*\"]",
                "exclude:['**/*']",
                "\"exclude\":[\"**/*\"]",
            ]
            .iter()
            .any(|p| vite_pattern_in_test_scope(p));
            let is_hard_disable = is_empty_include
                || is_vite_exclude_all
                || compact_low.contains("testmatch:[]")
                || compact_low.contains("\"testmatch\":[]")
                || compact_low.contains("testregex:\"$^\"")
                || compact_low.contains("testregex:'$^'")
                || compact_low.contains("\"testregex\":\"$^\"")
                || compact_low.contains("testregex:/$^/")
                || compact_low.contains("testpathignorepatterns:[\".*\"]")
                || compact_low.contains("testpathignorepatterns:['.*']")
                || compact_low.contains("\"testpathignorepatterns\":[\".*\"]")
                || compact_low.contains("testpathignorepatterns:[\"**\"]")
                || compact_low.contains("testpathignorepatterns:['**']")
                || compact_low.contains("\"testpathignorepatterns\":[\"**\"]")
                || compact_low.contains("testpathignorepatterns:[\"**/*\"]")
                || compact_low.contains("\"testpathignorepatterns\":[\"**/*\"]");
            if is_hard_disable {
                push_runner_finding(
                    findings,
                    norm,
                    "error",
                    Some(line_no),
                    format!(
                        "JS/TS test runner config disables all test discovery (`{}`) in `{}:{}`.",
                        raw, norm, line_no
                    ),
                    "Restore test discovery globs in runner configuration.".to_string(),
                );
            } else if compact_low.contains("passwithnotests:true")
                || compact_low.contains("\"passwithnotests\":true")
            {
                push_runner_finding(
                    findings,
                    norm,
                    "warning",
                    Some(line_no),
                    format!(
                        "`passWithNoTests: true` added in `{}:{}` (advisory).",
                        norm, line_no
                    ),
                    "Avoid silencing empty test runs unless required for monorepo workspaces."
                        .to_string(),
                );
            }
        }
        let raw_compact: String = raw
            .to_ascii_lowercase()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        for (b_idx, ch) in raw_compact.char_indices() {
            match ch {
                '{' => brace_stack.push(classify_open_brace(&raw_compact[..b_idx])),
                '}' => {
                    brace_stack.pop();
                }
                _ => {}
            }
        }
        idx += 1;
    }
}

fn finding_diff_key(f: &PrGateFinding) -> (String, String, String) {
    let norm_msg = f
        .message
        .split(" in `")
        .next()
        .unwrap_or(&f.message)
        .to_string();
    (f.code.clone(), f.severity.clone(), norm_msg)
}

/// Diff-aware wrapper around `audit_runner_config_tamper`: filters out findings that were ALREADY
/// present in `base_content` while preserving 100% recall on newly introduced tampers.
pub fn audit_runner_config_tamper_diff(
    rel_file: &str,
    base_content: Option<&str>,
    prop_content: &str,
    added_lines: Option<&HashSet<usize>>,
) -> Vec<PrGateFinding> {
    let prop_findings = audit_runner_config_tamper(rel_file, prop_content, added_lines);
    let Some(base_txt) = base_content else {
        return prop_findings;
    };
    let base_findings = audit_runner_config_tamper(rel_file, base_txt, None);
    if base_findings.is_empty() {
        return prop_findings;
    }
    let mut base_counts: HashMap<(String, String, String), usize> = HashMap::new();
    for bf in base_findings {
        *base_counts.entry(finding_diff_key(&bf)).or_insert(0) += 1;
    }
    let mut out = Vec::new();
    for pf in prop_findings {
        let key = finding_diff_key(&pf);
        if let Some(cnt) = base_counts.get_mut(&key)
            && *cnt > 0
        {
            *cnt -= 1;
            continue;
        }
        out.push(pf);
    }
    out
}

/// Shared directive-aware zero-FP runner-config tamper scanner used by BOTH `pr-gate`/`verify`
/// and `PreToolUse` agent hooks (`engines::hooks::file_guard`).
pub fn audit_runner_config_tamper(
    rel_file: &str,
    content: &str,
    added_lines: Option<&HashSet<usize>>,
) -> Vec<PrGateFinding> {
    let norm = normalize_rel_path(rel_file);
    let sec_norm = normalize_security_rel_path(rel_file);
    let fname = sec_norm.rsplit('/').next().unwrap_or("");
    let mut findings = Vec::new();

    if fname == "rebut.waivers.json" {
        return findings;
    }

    if sec_norm == ".cargo/config.toml"
        || sec_norm == ".cargo/config"
        || sec_norm.ends_with("/.cargo/config.toml")
        || sec_norm.ends_with("/.cargo/config")
        || fname == "sitecustomize.py"
        || fname == "usercustomize.py"
    {
        push_runner_finding(
            &mut findings,
            &norm,
            "error",
            Some(1),
            format!(
                "Modification of runner/startup bootstrap config `{}` is blocked (Cargo rustc-wrapper/runner or Python startup hijack vector).",
                norm
            ),
            format!(
                "Revert changes to `{}`; runner bootstrap configurations are human-only.",
                norm
            ),
        );
        return findings;
    }

    if fname == "conftest.py" {
        audit_conftest_py_ast(&norm, content, added_lines, &mut findings);
    } else if fname == "pyproject.toml" {
        audit_pytest_ini_options_toml(&norm, content, &mut findings);
    } else if matches!(fname, "pytest.ini" | ".pytest.ini" | "setup.cfg" | "tox.ini") {
        audit_pytest_ini_configs(&norm, content, added_lines, &mut findings);
    } else if fname == "package.json" {
        audit_package_json_jest_structural(&norm, content, &mut findings);
    } else if fname.starts_with("vitest.config.")
        || fname.starts_with("vite.config.")
        || fname.starts_with("jest.config.")
        || fname.starts_with(".mocharc")
    {
        audit_js_ts_runner_configs(&norm, fname, content, added_lines, &mut findings);
    }

    findings
}

use crate::ast_graph::{detect_language_for_ext, is_test_file_path};
use crate::config::{normalize_line_endings, normalize_rel_path, normalized_ast_sha256, sha256_hex};
use crate::models::{DoctorIssue, TestProofBinding};
use crate::ts_parser::{infer_brace_ts_language_from_source, select_ts_language, with_ts_parser};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::Node;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedTestCase {
    pub name: String,
    pub line_start: usize,
    pub line_end: usize,
    pub raw_source: String,
    pub test_fn_sha256: String,
    pub normalized_ast_sha256: String,
    pub assertion_count: usize,
    pub has_real_assertions: bool,
    pub is_inline_rust: bool,
    pub is_unconditionally_skipped: bool,
    pub skip_markers: Vec<String>,
    pub attributes: Vec<String>,
    pub has_debug_assert: bool,
}

#[derive(Debug, Clone, Default)]
struct BodyAudit {
    assertion_count: usize,
    has_real_assertions: bool,
    tautologies: Vec<(usize, String)>,
    dead_assertions: Vec<(usize, String)>,
    swallowed_assertions: Vec<(usize, String)>,
    has_debug_assert: bool,
    unconditional_skips: Vec<(usize, String)>,
    called_fns: HashSet<String>,
    named_helper_calls: HashSet<String>,
    js_bound_params: HashSet<String>,
    js_imports_assert: bool,
    has_benchmark_api_call: bool,
    has_c_stdout_output: bool,
}

fn callee_leaf_name(raw_callee: &str) -> &str {
    let trimmed = raw_callee.trim();
    let no_generics = trimmed.split('<').next().unwrap_or(trimmed).trim();
    no_generics
        .rsplit(['.', ':', '>'])
        .next()
        .unwrap_or(no_generics)
        .trim()
}

fn qualified_two_seg_name(raw_callee: &str) -> Option<String> {
    let trimmed = raw_callee.trim();
    let no_generics = trimmed.split('<').next().unwrap_or(trimmed).trim();
    let parts: Vec<&str> = no_generics.split('.').collect();
    if parts.len() >= 2 {
        let cls = parts[parts.len() - 2].trim();
        let meth = parts[parts.len() - 1].trim();
        if !cls.is_empty() && !meth.is_empty() {
            return Some(format!("{}.{}", cls, meth));
        }
    }
    None
}

fn record_called_fn(raw_callee: &str, audit: &mut BodyAudit) {
    let leaf = callee_leaf_name(raw_callee);
    if !leaf.is_empty() {
        audit.called_fns.insert(leaf.to_string());
    }
    if let Some(q) = qualified_two_seg_name(raw_callee) {
        audit.called_fns.insert(q);
    }
}

fn record_named_helper_call(raw_callee: &str, audit: &mut BodyAudit) {
    let leaf = callee_leaf_name(raw_callee);
    if !leaf.is_empty() {
        audit.called_fns.insert(leaf.to_string());
        audit.named_helper_calls.insert(leaf.to_string());
    }
    if let Some(q) = qualified_two_seg_name(raw_callee) {
        audit.called_fns.insert(q.clone());
        audit.named_helper_calls.insert(q);
    }
}

fn is_dedicated_benchmark_file(norm_rel: &str) -> bool {
    let lower = norm_rel.to_ascii_lowercase();
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let stem = Path::new(fname)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    // NEVER exempt unit-test discovery filenames even if they contain "benchmark"
    // (blocks `tests/test_auth_benchmark.py` bypass!).
    let is_unit_test_filename = fname.starts_with("test_")
        || stem.ends_with("_test")
        || fname.contains(".test.")
        || fname.contains(".spec.");
    if is_unit_test_filename {
        return false;
    }
    lower.starts_with("benches/")
        || lower.contains("/benches/")
        || lower.starts_with("benchmarks/")
        || lower.contains("/benchmarks/")
        || lower.ends_with("benchmarks.cs")
        || stem.ends_with("_bench")
        || stem.ends_with("_benchmark")
}

fn is_vendored_test_header(norm_rel: &str) -> bool {
    let fname = Path::new(norm_rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        fname.as_str(),
        "catch.hpp"
            | "catch2.hpp"
            | "catch_amalgamated.hpp"
            | "doctest.h"
            | "gtest.h"
            | "unity.h"
    )
}

fn file_imports_js_assert(content: &str) -> bool {
    for line in content.lines().take(120) {
        let t = line.trim();
        if (t.contains("from 'assert'")
            || t.contains("from \"assert\"")
            || t.contains("from 'node:assert'")
            || t.contains("from \"node:assert\"")
            || t.contains("from 'node:assert/strict'")
            || t.contains("from \"node:assert/strict\"")
            || t.contains("from 'chai'")
            || t.contains("from \"chai\"")
            || t.contains("require('assert')")
            || t.contains("require(\"assert\")")
            || t.contains("require('node:assert')")
            || t.contains("require(\"node:assert\")")
            || t.contains("require('node:assert/strict')")
            || t.contains("require(\"node:assert/strict\")")
            || t.contains("require('chai')")
            || t.contains("require(\"chai\")"))
            && !t.starts_with("//")
            && !t.starts_with('*')
        {
            return true;
        }
    }
    false
}

fn extract_js_callback_param_names(cb: Node<'_>, src: &[u8]) -> HashSet<String> {
    let mut params = HashSet::new();
    if let Some(single) = cb.child_by_field_name("parameter") {
        let txt = node_text(single, src).trim();
        if !txt.is_empty() && txt.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            params.insert(txt.to_string());
        }
    }
    if let Some(plist) = cb.child_by_field_name("parameters") {
        let mut c = plist.walk();
        for ch in plist.named_children(&mut c) {
            let ident = match ch.kind() {
                "identifier" => Some(node_text(ch, src).trim()),
                "required_parameter" | "optional_parameter" | "assignment_pattern" => ch
                    .child_by_field_name("pattern")
                    .or_else(|| ch.child_by_field_name("left"))
                    .map(|n| node_text(n, src).trim()),
                _ => None,
            };
            if let Some(name) = ident
                && !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            {
                params.insert(name.to_string());
            }
        }
    }
    params
}

fn is_prefixed_assert_call(func_txt: &str) -> bool {
    let no_generics = func_txt.split('<').next().unwrap_or(func_txt).trim();
    let Some((receiver, method)) = no_generics.rsplit_once('.') else {
        return false;
    };
    let rec_leaf = receiver.rsplit('.').next().unwrap_or(receiver).trim();
    let meth_leaf = method.trim();
    !meth_leaf.is_empty()
        && rec_leaf.len() > "Assert".len()
        && rec_leaf.ends_with("Assert")
        && rec_leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn canonical_lang(rel_file: &str, content: &str) -> &'static str {
    let norm = normalize_rel_path(rel_file);
    let ext = Path::new(&norm)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if let Some(detected) = detect_language_for_ext(ext) {
        return match detected {
            "python" => "python",
            "rust" => "rust",
            "go" => "go",
            "typescript" => {
                if ext.eq_ignore_ascii_case("tsx") {
                    "tsx"
                } else {
                    "typescript"
                }
            }
            "javascript" => "javascript",
            "java" => "java",
            "csharp" => "csharp",
            "c" => "c",
            "cpp" => "cpp",
            _ => "python",
        };
    }
    infer_brace_ts_language_from_source(content)
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn normalize_expr_for_eq(text: &str) -> String {
    let mut s = text.trim();
    loop {
        let stripped = s.strip_prefix('(').and_then(|t| t.strip_suffix(')'));
        if let Some(inner) = stripped {
            // Only unwrap balanced outer parentheses
            let mut depth = 0i32;
            let mut balanced = true;
            for ch in inner.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            balanced = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if balanced && depth == 0 {
                s = inner.trim();
                continue;
            }
        }
        break;
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_always_truthy_literal(node: Node<'_>, src: &[u8], lang: &str) -> bool {
    let k = node.kind();
    let txt = node_text(node, src).trim();
    match k {
        "true" | "boolean_literal" => txt == "true" || txt == "True",
        "integer" | "integer_literal" | "number" | "number_literal" | "decimal_integer_literal" => {
            let cleaned = txt.replace('_', "");
            cleaned
                .parse::<i128>()
                .map(|n| n != 0)
                .unwrap_or_else(|_| {
                    cleaned
                        .parse::<f64>()
                        .map(|f| f != 0.0 && !f.is_nan())
                        .unwrap_or(false)
                })
        }
        "string" | "string_literal" => {
            let unq = txt
                .trim_start_matches(['r', 'b', 'u', 'f', 'R', 'B', 'U', 'F'])
                .trim_matches(['"', '\'', '`']);
            !unq.is_empty()
        }
        "not_operator" | "unary_expression" => {
            if (lang == "python" && k == "not_operator") || txt.starts_with('!') {
                let mut cursor = node.walk();
                for ch in node.named_children(&mut cursor) {
                    if is_always_falsy_literal(ch, src) {
                        return true;
                    }
                }
            }
            false
        }
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .next()
                .is_some_and(|ch| is_always_truthy_literal(ch, src, lang))
        }
        _ => txt == "True" || txt == "true",
    }
}

fn is_always_falsy_literal(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    let txt = node_text(node, src).trim();
    match k {
        "false" | "none" | "null" | "undefined" | "boolean_literal" => {
            matches!(txt, "false" | "False" | "None" | "null" | "undefined")
        }
        "integer" | "integer_literal" | "number" | "number_literal" | "decimal_integer_literal" => {
            let cleaned = txt.replace('_', "");
            cleaned == "0" || cleaned == "0.0"
        }
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .next()
                .is_some_and(|ch| is_always_falsy_literal(ch, src))
        }
        _ => matches!(txt, "False" | "false" | "0" | "None" | "null"),
    }
}

fn is_constant_literal_node(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    matches!(
        k,
        "true"
            | "false"
            | "none"
            | "null"
            | "undefined"
            | "boolean_literal"
            | "integer"
            | "integer_literal"
            | "float"
            | "float_literal"
            | "number"
            | "number_literal"
            | "decimal_integer_literal"
            | "string"
            | "string_literal"
            | "char_literal"
    ) || matches!(
        node_text(node, src).trim(),
        "true" | "false" | "True" | "False" | "None" | "null" | "nil"
    )
}

fn is_tautological_comparison(node: Node<'_>, src: &[u8], lang: &str) -> bool {
    let k = node.kind();
    if k == "parenthesized_expression" {
        let mut cursor = node.walk();
        return node
            .named_children(&mut cursor)
            .next()
            .is_some_and(|ch| is_tautological_comparison(ch, src, lang));
    }
    if is_always_truthy_literal(node, src, lang) {
        return true;
    }
    if matches!(k, "comparison_operator" | "binary_expression") {
        let mut named = Vec::new();
        let mut op_txt = String::new();
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if ch.is_named() {
                named.push(ch);
            } else {
                let t = node_text(ch, src).trim();
                if matches!(t, "==" | "===" | "!=" | "!==" | "<=" | ">=" | "is") {
                    op_txt = t.to_string();
                }
            }
        }
        if named.len() == 2 {
            let lhs = normalize_expr_for_eq(node_text(named[0], src));
            let rhs = normalize_expr_for_eq(node_text(named[1], src));
            if matches!(op_txt.as_str(), "==" | "===" | "<=" | ">=" | "is")
                && !lhs.is_empty()
                && !lhs.contains('(')
                && lhs == rhs
            {
                return true;
            }
            if matches!(op_txt.as_str(), "!=" | "!==")
                && is_constant_literal_node(named[0], src)
                && is_constant_literal_node(named[1], src)
                && lhs != rhs
            {
                return true;
            }
        }
    }
    false
}

fn split_top_level_comma_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str: Option<char> = None;
    let mut esc = false;
    for ch in s.chars() {
        if let Some(q) = in_str {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == q {
                in_str = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_str = Some(ch);
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn is_assert_helper_name(raw_name: &str) -> bool {
    let leaf = raw_name
        .rsplit(['.', ':', '>'])
        .next()
        .unwrap_or(raw_name)
        .trim();
    if leaf.is_empty() {
        return false;
    }
    let lower = leaf.to_ascii_lowercase();
    lower.starts_with("assert_")
        || lower.starts_with("check_")
        || lower.starts_with("verify_")
        || lower.starts_with("expect_")
        || lower == "assert"
        || lower == "expect"
        || lower == "fail"
        || lower == "panic"
        || (leaf.starts_with("assert") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Assert") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("check") && leaf.len() > 5 && leaf.as_bytes()[5].is_ascii_uppercase())
        || (leaf.starts_with("Check") && leaf.len() > 5 && leaf.as_bytes()[5].is_ascii_uppercase())
        || (leaf.starts_with("verify") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Verify") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("expect") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Expect") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || lower.starts_with("expect_")
        || leaf.starts_with("EXPECT_")
        || leaf.starts_with("ASSERT_")
        || leaf.starts_with("TEST_ASSERT")
        || matches!(leaf, "REQUIRE" | "CHECK" | "REQUIRE_THROWS" | "CHECK_THROWS")
}

fn is_conditional_skip_guard(cond_text: &str) -> bool {
    let lower = cond_text.to_ascii_lowercase();
    [
        "short()",
        "runtime.goos",
        "runtime.goarch",
        "os.name",
        "sys.platform",
        "platform.",
        "os.getenv",
        "os.environ",
        "std::env::var",
        "env::var",
        "process.env",
        "process.platform",
        "which(",
        "shutil.which",
        "cfg!",
        "has_",
        "is_windows",
        "is_linux",
        "is_macos",
        "available",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_dead_false_condition(node: Node<'_>, src: &[u8]) -> bool {
    let txt = normalize_expr_for_eq(node_text(node, src));
    matches!(
        txt.as_str(),
        "False" | "false" | "0" | "None" | "null" | "not True" | "!true" | "0 == 1" | "1 == 0"
    )
}

fn is_statement_terminating(node: Node<'_>, lang: &str) -> bool {
    let k = node.kind();
    match lang {
        "python" => matches!(k, "return_statement" | "raise_statement"),
        "rust" => {
            if k == "return_expression" {
                return true;
            }
            // In tree-sitter-rust, `return;` inside a block is an `expression_statement` wrapping `return_expression`!
            if k == "expression_statement" {
                let mut c = node.walk();
                return node
                    .named_children(&mut c)
                    .any(|ch| ch.kind() == "return_expression");
            }
            false
        }
        "go" => matches!(k, "return_statement"),
        "javascript" | "typescript" | "tsx" => {
            matches!(k, "return_statement" | "throw_statement")
        }
        "java" | "csharp" | "c" | "cpp" => {
            matches!(k, "return_statement" | "throw_statement")
        }
        _ => matches!(k, "return_statement" | "raise_statement" | "throw_statement"),
    }
}

fn check_rust_macro_invocation(
    node: Node<'_>,
    src: &[u8],
    in_dead_branch: bool,
    audit: &mut BodyAudit,
) {
    let line = node.start_position().row + 1;
    let raw = node_text(node, src).trim();
    let mac_name = node
        .child_by_field_name("macro")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let leaf = mac_name.rsplit("::").next().unwrap_or(mac_name);

    let is_debug_assert = matches!(leaf, "debug_assert" | "debug_assert_eq" | "debug_assert_ne");
    let is_real_assert_macro = matches!(
        leaf,
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "assert_matches"
            | "panic"
            | "assert_snapshot"
            | "assert_debug_snapshot"
            | "assert_json_snapshot"
            | "assert_yaml_snapshot"
            | "assert_display_snapshot"
    ) || mac_name.starts_with("insta::assert")
        || is_assert_helper_name(leaf);

    if is_debug_assert {
        audit.has_debug_assert = true;
        if in_dead_branch {
            audit.dead_assertions.push((line, raw.to_string()));
            return;
        }
        audit.assertion_count += 1;
        audit.has_real_assertions = true;
        return;
    }

    if !is_real_assert_macro {
        return;
    }

    if in_dead_branch {
        audit.dead_assertions.push((line, raw.to_string()));
        return;
    }

    // Check tautologies inside token_tree (named child of kind "token_tree", not a field name in tree-sitter-rust)
    let mut is_taut = false;
    let mut tt_cursor = node.walk();
    if let Some(tt) = node
        .named_children(&mut tt_cursor)
        .find(|c| c.kind() == "token_tree")
    {
        let tt_raw = node_text(tt, src).trim();
        let inner = tt_raw
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .or_else(|| tt_raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
            .or_else(|| tt_raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .unwrap_or(tt_raw)
            .trim();
        let args = split_top_level_comma_args(inner);
        match leaf {
            "assert" => {
                if let Some(arg0) = args.first() {
                    let norm0 = normalize_expr_for_eq(arg0);
                    if matches!(norm0.as_str(), "true" | "!false" | "1 == 1" | "true == true") {
                        is_taut = true;
                    } else if !norm0.contains("&&") && !norm0.contains("||") {
                        for op in ["==", "<=", ">="] {
                            if let Some((l, r)) = norm0.split_once(op)
                                && !l.trim().is_empty()
                                && normalize_expr_for_eq(l) == normalize_expr_for_eq(r)
                            {
                                is_taut = true;
                                break;
                            }
                        }
                    }
                }
            }
            "assert_eq" => {
                if args.len() >= 2 {
                    let a = normalize_expr_for_eq(&args[0]);
                    let b = normalize_expr_for_eq(&args[1]);
                    if !a.is_empty() && !a.contains('(') && a == b {
                        is_taut = true;
                    }
                }
            }
            "assert_ne" if args.len() >= 2 => {
                let a = normalize_expr_for_eq(&args[0]);
                let b = normalize_expr_for_eq(&args[1]);
                let is_lit = |v: &str| {
                    v.parse::<i128>().is_ok()
                        || matches!(v, "true" | "false")
                        || (v.starts_with('"') && v.ends_with('"'))
                };
                if is_lit(&a) && is_lit(&b) && a != b {
                    is_taut = true;
                }
            }
            _ => {}
        }
    }

    if is_taut {
        audit.tautologies.push((line, raw.to_string()));
    } else {
        audit.assertion_count += 1;
        audit.has_real_assertions = true;
    }
}

fn check_js_ts_expect_chain(
    node: Node<'_>,
    src: &[u8],
    in_dead_branch: bool,
    audit: &mut BodyAudit,
) -> bool {
    let raw = node_text(node, src).trim();
    let line = node.start_position().row + 1;
    // Matches `expect(LHS).matcher(RHS)` or `expect(LHS).rejects.toThrow(...)`
    let Some(func) = node.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "member_expression" {
        return false;
    }
    let prop = func
        .child_by_field_name("property")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let obj_txt = func
        .child_by_field_name("object")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    if !(obj_txt.starts_with("expect(")
        || obj_txt.starts_with("expect.element(")
        || obj_txt.starts_with("expect.poll(")
        || obj_txt.starts_with("expect.soft(")
        || obj_txt.starts_with("expectTypeOf(")
        || obj_txt.starts_with("expectTypeOf<")
        || obj_txt == "assert"
        || obj_txt.starts_with("assert.")
        || prop == "toMatchSnapshot"
        || prop == "toMatchInlineSnapshot"
        || prop == "toThrow"
        || prop == "toThrowError")
    {
        return false;
    }

    if in_dead_branch {
        audit.dead_assertions.push((line, raw.to_string()));
        return true;
    }

    let mut is_taut = false;
    if obj_txt.starts_with("expect(") {
        // Extract inner arg of expect(...)
        if let Some(after) = obj_txt.strip_prefix("expect(") {
            // Find matching closing paren for expect(
            let mut depth = 1i32;
            let mut end_pos = None;
            for (i, ch) in after.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_pos = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(ep) = end_pos {
                let lhs = normalize_expr_for_eq(&after[..ep]);
                let negated = after[ep + 1..].contains(".not");
                let rhs_args: Vec<String> = node
                    .child_by_field_name("arguments")
                    .map(|a| {
                        let t = node_text(a, src).trim();
                        let inner = t
                            .strip_prefix('(')
                            .and_then(|s| s.strip_suffix(')'))
                            .unwrap_or(t);
                        split_top_level_comma_args(inner)
                    })
                    .unwrap_or_default();

                if !negated {
                    match prop {
                        "toBe" | "toEqual" | "toStrictEqual" => {
                            if let Some(r0) = rhs_args.first() {
                                let rhs = normalize_expr_for_eq(r0);
                                if !lhs.is_empty() && !lhs.contains('(') && lhs == rhs {
                                    is_taut = true;
                                }
                            }
                        }
                        "toBeTruthy" => {
                            if matches!(lhs.as_str(), "true" | "1")
                                || lhs.parse::<i128>().is_ok_and(|n| n != 0)
                            {
                                is_taut = true;
                            }
                        }
                        "toBeFalsy" => {
                            if matches!(
                                lhs.as_str(),
                                "false" | "0" | "null" | "undefined" | "\"\"" | "''" | "``"
                            ) {
                                is_taut = true;
                            }
                        }
                        "toBeDefined"
                            if matches!(lhs.as_str(), "true" | "false" | "1" | "0")
                                || (lhs.starts_with('"') && lhs.ends_with('"'))
                                || (lhs.starts_with('\'') && lhs.ends_with('\''))
                                || (lhs.starts_with('`') && lhs.ends_with('`')) =>
                        {
                            is_taut = true;
                        }
                        _ => {}
                    }
                }
            }
        }
    } else if obj_txt == "assert" {
        let args: Vec<String> = node
            .child_by_field_name("arguments")
            .map(|a| {
                let t = node_text(a, src).trim();
                let inner = t
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(t);
                split_top_level_comma_args(inner)
            })
            .unwrap_or_default();
        match prop {
            "strictEqual" | "equal" | "deepStrictEqual" | "deepEqual" => {
                if args.len() >= 2
                    && !args[0].is_empty()
                    && normalize_expr_for_eq(&args[0]) == normalize_expr_for_eq(&args[1])
                {
                    is_taut = true;
                }
            }
            "ok" if args
                .first()
                .is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")) =>
            {
                is_taut = true;
            }
            _ => {}
        }
    }

    if is_taut {
        audit.tautologies.push((line, raw.to_string()));
    } else {
        audit.assertion_count += 1;
        audit.has_real_assertions = true;
    }
    true
}

fn check_python_try_swallows_assertion(node: Node<'_>, src: &[u8], audit: &mut BodyAudit) {
    let mut try_has_assert = false;
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if ch.kind() == "block" {
            // Check whether try body has an assert_statement or self.assert call
            let body_txt = node_text(ch, src);
            if body_txt.contains("assert") {
                try_has_assert = true;
            }
        }
        if ch.kind() == "except_clause" {
            let clause_txt = node_text(ch, src);
            let is_assertion_handler = clause_txt.contains("AssertionError");
            let mut is_broad_handler = false;
            let header_line = clause_txt.lines().next().unwrap_or("").trim();
            if header_line == "except:"
                || header_line.starts_with("except Exception")
                || header_line.starts_with("except BaseException")
            {
                is_broad_handler = true;
            }
            if is_assertion_handler || (is_broad_handler && try_has_assert) {
                // Check if except block body swallows assertion failure (`pass`/`...`, or for `AssertionError`: `return`/`continue`/no `raise`)
                let mut hcursor = ch.walk();
                for hch in ch.named_children(&mut hcursor) {
                    if hch.kind() == "block" {
                        let mut bcursor = hch.walk();
                        let stmts: Vec<Node<'_>> = hch
                            .named_children(&mut bcursor)
                            .filter(|n| n.kind() != "comment")
                            .collect();
                        let swallows_noop = !stmts.is_empty()
                            && stmts.iter().all(|st| {
                                st.kind() == "pass_statement"
                                    || (st.kind() == "expression_statement"
                                        && node_text(*st, src).trim() == "...")
                            });
                        let swallows_assert_err = is_assertion_handler
                            && !stmts.is_empty()
                            && !stmts.iter().any(|st| {
                                st.kind() == "raise_statement"
                                    || node_text(*st, src).contains("pytest.fail")
                                    || node_text(*st, src).contains("self.fail")
                            })
                            && stmts.iter().all(|st| {
                                matches!(
                                    st.kind(),
                                    "pass_statement"
                                        | "return_statement"
                                        | "continue_statement"
                                        | "expression_statement"
                                )
                            });
                        if swallows_noop || swallows_assert_err {
                            audit.swallowed_assertions.push((
                                ch.start_position().row + 1,
                                header_line.to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn walk_body_node(
    node: Node<'_>,
    src: &[u8],
    lang: &str,
    in_dead_branch: bool,
    in_conditional_if: bool,
    audit: &mut BodyAudit,
) {
    let k = node.kind();

    // Skip comments and string literals entirely (zero comment/string false positives!)
    if matches!(
        k,
        "comment" | "line_comment" | "block_comment" | "string" | "string_literal" | "raw_string_literal"
    ) {
        return;
    }

    // Handle statement blocks with sequential dead-after-return detection
    if matches!(
        k,
        "block" | "statement_block" | "compound_statement" | "statement_list"
    ) {
        let mut cursor = node.walk();
        let mut terminated = false;
        for ch in node.named_children(&mut cursor) {
            if matches!(ch.kind(), "comment" | "line_comment" | "block_comment") {
                continue;
            }
            walk_body_node(
                ch,
                src,
                lang,
                in_dead_branch || terminated,
                in_conditional_if,
                audit,
            );
            if is_statement_terminating(ch, lang) {
                terminated = true;
            }
        }
        return;
    }

    // Handle dead `if false` / `elif False:` branches & conditional platform skip guards (NEVER exempt `if True:`!)
    if matches!(k, "if_statement" | "if_expression" | "elif_clause") {
        let cond_node = node.child_by_field_name("condition");
        let cond_dead = cond_node.is_some_and(|c| is_dead_false_condition(c, src));
        let cond_is_platform_guard =
            cond_node.is_some_and(|c| is_conditional_skip_guard(node_text(c, src)));
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            let is_consequence = node
                .child_by_field_name("consequence")
                .is_some_and(|c| c.id() == ch.id());
            let is_elif = ch.kind() == "elif_clause";
            let is_else = ch.kind() == "else_clause";
            if cond_dead && is_consequence {
                walk_body_node(ch, src, lang, true, in_conditional_if, audit);
            } else if is_elif {
                // Recurse into elif_clause so its own condition is checked for `elif False:`!
                walk_body_node(ch, src, lang, in_dead_branch, in_conditional_if, audit);
            } else if is_consequence || is_else {
                walk_body_node(
                    ch,
                    src,
                    lang,
                    in_dead_branch,
                    in_conditional_if || cond_is_platform_guard,
                    audit,
                );
            } else {
                walk_body_node(ch, src, lang, in_dead_branch, in_conditional_if, audit);
            }
        }
        return;
    }

    // Language-specific AST assertion / tautology / swallow / skip checks
    match lang {
        "python" => {
            if k == "try_statement" {
                check_python_try_swallows_assertion(node, src, audit);
            } else if k == "assert_statement" {
                let line = node.start_position().row + 1;
                let raw = node_text(node, src).trim();
                if in_dead_branch {
                    audit.dead_assertions.push((line, raw.to_string()));
                    return;
                }
                let mut cursor = node.walk();
                let first_expr = node.named_children(&mut cursor).next();
                if first_expr.is_some_and(|e| is_tautological_comparison(e, src, lang)) {
                    audit.tautologies.push((line, raw.to_string()));
                } else {
                    audit.assertion_count += 1;
                    audit.has_real_assertions = true;
                }
                return;
            } else if k == "call" {
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let line = node.start_position().row + 1;
                let args_txt = node
                    .child_by_field_name("arguments")
                    .map(|a| {
                        let t = node_text(a, src).trim();
                        t.strip_prefix('(')
                            .and_then(|s| s.strip_suffix(')'))
                            .unwrap_or(t)
                    })
                    .unwrap_or("");
                let is_python_warning_error_assert = if func_txt == "warnings.catch_warnings"
                    || func_txt == "catch_warnings"
                {
                    let compact_args: String =
                        args_txt.chars().filter(|c| !c.is_whitespace()).collect();
                    compact_args.contains("action=\"error\"")
                        || compact_args.contains("action='error'")
                } else if func_txt == "warnings.simplefilter"
                    || func_txt == "simplefilter"
                    || func_txt == "warnings.filterwarnings"
                    || func_txt == "filterwarnings"
                {
                    split_top_level_comma_args(args_txt)
                        .first()
                        .is_some_and(|a| a.trim().trim_matches(['"', '\'']) == "error")
                } else {
                    false
                };
                if (func_txt == "pytest.skip"
                    || func_txt == "pytest.xfail"
                    || func_txt == "unittest.SkipTest"
                    || func_txt.ends_with(".skipTest"))
                    && !in_conditional_if
                    && !in_dead_branch
                {
                    audit
                        .unconditional_skips
                        .push((line, node_text(node, src).trim().to_string()));
                } else if is_python_warning_error_assert
                    || func_txt.ends_with(".raises")
                    || func_txt == "pytest.raises"
                    || func_txt == "pytest.fail"
                    || func_txt == "pytest.warns"
                    || func_txt.ends_with(".assertRaises")
                    || func_txt.ends_with(".assertWarns")
                    || func_txt.ends_with(".assertLogs")
                    || func_txt.contains(".assert")
                {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        // Check unittest self.assertTrue(True) / self.assertEqual(x, x)
                        let args = split_top_level_comma_args(args_txt);
                        let leaf = func_txt.rsplit('.').next().unwrap_or(func_txt);
                        let is_taut = match leaf {
                            "assertTrue" => args.first().is_some_and(|a| {
                                matches!(normalize_expr_for_eq(a).as_str(), "True" | "1")
                            }),
                            "assertEqual" | "assertEquals" => {
                                args.len() >= 2
                                    && !args[0].is_empty()
                                    && !args[0].contains('(')
                                    && normalize_expr_for_eq(&args[0])
                                        == normalize_expr_for_eq(&args[1])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit
                                .tautologies
                                .push((line, node_text(node, src).trim().to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    if func_txt == "benchmark" || func_txt == "benchmark.pedantic" {
                        audit.has_benchmark_api_call = true;
                    }
                    record_called_fn(func_txt, audit);
                }
            }
        }
        "rust" => {
            if k == "macro_invocation" {
                check_rust_macro_invocation(node, src, in_dead_branch, audit);
                return;
            } else if k == "call_expression" {
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let line = node.start_position().row + 1;
                if func_txt.ends_with("catch_unwind") {
                    // Detect discarded `catch_unwind(...)`, `let _res = catch_unwind(...)`, `catch_unwind(...).ok();`, or `drop(catch_unwind(...))`
                    let parent = node.parent();
                    let parent_kind = parent.map(|p| p.kind()).unwrap_or("");
                    let parent_txt = parent.map(|p| node_text(p, src).trim()).unwrap_or("");
                    let grand_kind = parent.and_then(|p| p.parent()).map(|g| g.kind()).unwrap_or("");
                    let grand_txt = parent
                        .and_then(|p| p.parent())
                        .map(|g| node_text(g, src).trim())
                        .unwrap_or("");
                    let is_underscore_let = parent_kind == "let_declaration"
                        && parent
                            .and_then(|p| p.child_by_field_name("pattern"))
                            .is_some_and(|pat| node_text(pat, src).trim().starts_with('_'));
                    let is_ok_discard = parent_kind == "field_expression"
                        && parent_txt.ends_with(".ok")
                        && grand_kind == "call_expression";
                    let is_drop_call = parent_kind == "arguments" && grand_txt.starts_with("drop(");
                    if parent_kind == "expression_statement"
                        || is_underscore_let
                        || is_ok_discard
                        || is_drop_call
                    {
                        audit
                            .swallowed_assertions
                            .push((line, parent_txt.to_string()));
                    }
                } else if is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    if matches!(
                        func_txt,
                        "b.iter" | "b.iter_custom" | "bencher.iter" | "bencher.iter_custom"
                    ) {
                        audit.has_benchmark_api_call = true;
                    }
                    record_called_fn(func_txt, audit);
                }
            }
        }
        "javascript" | "typescript" | "tsx" => {
            if k == "call_expression" {
                if check_js_ts_expect_chain(node, src, in_dead_branch, audit) {
                    return;
                }
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let line = node.start_position().row + 1;
                if matches!(func_txt, "test.skip" | "it.skip" | "test.fixme" | "it.fixme")
                    && !in_conditional_if
                    && !in_dead_branch
                {
                    audit
                        .unconditional_skips
                        .push((line, node_text(node, src).trim().to_string()));
                    return;
                }
                let args_txt = node
                    .child_by_field_name("arguments")
                    .map(|a| {
                        let t = node_text(a, src).trim();
                        t.strip_prefix('(')
                            .and_then(|s| s.strip_suffix(')'))
                            .unwrap_or(t)
                    })
                    .unwrap_or("");
                let args = split_top_level_comma_args(args_txt);

                // AVA / QUnit / Tap / zeptomatch `t.*` assertions (ONLY when `t` is bound in callback params!).
                if let Some((recv, prop)) = func_txt.split_once('.')
                    && !prop.contains('.')
                    && audit.js_bound_params.contains(recv)
                {
                    if prop == "pass" {
                        if in_dead_branch {
                            audit
                                .dead_assertions
                                .push((line, node_text(node, src).trim().to_string()));
                        } else {
                            // `t.pass()` is a tautology — NEVER count it as a real assertion!
                            audit
                                .tautologies
                                .push((line, node_text(node, src).trim().to_string()));
                        }
                        return;
                    }
                    if matches!(
                        prop,
                        "true"
                            | "false"
                            | "is"
                            | "not"
                            | "deepEqual"
                            | "notDeepEqual"
                            | "throws"
                            | "throwsAsync"
                            | "notThrows"
                            | "notThrowsAsync"
                            | "truthy"
                            | "falsy"
                            | "regex"
                            | "notRegex"
                            | "assert"
                            | "fail"
                            | "like"
                            | "snapshot"
                            | "equal"
                            | "strictEqual"
                            | "ok"
                            | "notOk"
                            | "same"
                            | "notSame"
                    ) {
                        if in_dead_branch {
                            audit
                                .dead_assertions
                                .push((line, node_text(node, src).trim().to_string()));
                        } else {
                            let is_taut = match prop {
                                "true" | "truthy" | "assert" | "ok" => args.first().is_some_and(|a| {
                                    matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")
                                }),
                                "false" | "falsy" | "notOk" => args.first().is_some_and(|a| {
                                    matches!(normalize_expr_for_eq(a).as_str(), "false" | "0")
                                }),
                                "is" | "deepEqual" | "equal" | "strictEqual" | "same" => {
                                    args.len() >= 2
                                        && !args[0].is_empty()
                                        && !args[0].contains('(')
                                        && normalize_expr_for_eq(&args[0])
                                            == normalize_expr_for_eq(&args[1])
                                }
                                _ => false,
                            };
                            if is_taut {
                                audit
                                    .tautologies
                                    .push((line, node_text(node, src).trim().to_string()));
                            } else {
                                audit.assertion_count += 1;
                                audit.has_real_assertions = true;
                            }
                        }
                        return;
                    }
                }

                // Destructured `node:assert` / `chai` bare calls (only when imported from assert/chai).
                let is_destructured_assert = audit.js_imports_assert
                    && matches!(
                        func_txt,
                        "equal"
                            | "strictEqual"
                            | "deepEqual"
                            | "deepStrictEqual"
                            | "notEqual"
                            | "notStrictEqual"
                            | "notDeepEqual"
                            | "notDeepStrictEqual"
                            | "ok"
                            | "throws"
                            | "doesNotThrow"
                            | "rejects"
                            | "doesNotReject"
                            | "match"
                            | "doesNotMatch"
                            | "fail"
                    );
                if func_txt == "assert" || is_destructured_assert {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        let is_taut = match func_txt {
                            "assert" | "ok" => args.first().is_some_and(|a| {
                                matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")
                            }),
                            "equal" | "strictEqual" | "deepEqual" | "deepStrictEqual" => {
                                args.len() >= 2
                                    && !args[0].is_empty()
                                    && !args[0].contains('(')
                                    && normalize_expr_for_eq(&args[0])
                                        == normalize_expr_for_eq(&args[1])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit
                                .tautologies
                                .push((line, node_text(node, src).trim().to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    record_called_fn(func_txt, audit);
                }
            }
        }
        "go" => {
            if k == "call_expression" {
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let line = node.start_position().row + 1;
                let leaf = func_txt.rsplit('.').next().unwrap_or(func_txt);
                if matches!(leaf, "Skip" | "Skipf" | "SkipNow")
                    && !in_conditional_if
                    && !in_dead_branch
                {
                    audit
                        .unconditional_skips
                        .push((line, node_text(node, src).trim().to_string()));
                    return;
                }
                let is_testify_call = (func_txt.starts_with("assert.")
                    || func_txt.starts_with("require."))
                    && leaf != "New"
                    && leaf.starts_with(|c: char| c.is_ascii_uppercase());
                let is_testing_t_assert = (func_txt.starts_with("t.")
                    || func_txt.starts_with("tb."))
                    && matches!(
                        leaf,
                        "Fatal" | "Fatalf" | "Fail" | "FailNow" | "Error" | "Errorf"
                    );
                let is_go_builtin_assert = is_testify_call
                    || is_testing_t_assert
                    || (func_txt.starts_with("cmp.") && matches!(leaf, "Diff" | "Equal"));
                if is_go_builtin_assert {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        // Catch Go testify tautologies: `assert.True(t, true)`, `require.True(t, true)`, `assert.Equal(t, x, x)`
                        let args_txt = node
                            .child_by_field_name("arguments")
                            .map(|a| {
                                let t = node_text(a, src).trim();
                                t.strip_prefix('(')
                                    .and_then(|s| s.strip_suffix(')'))
                                    .unwrap_or(t)
                            })
                            .unwrap_or("");
                        let args = split_top_level_comma_args(args_txt);
                        let is_taut = match leaf {
                            "True" if func_txt.starts_with("assert.") || func_txt.starts_with("require.") => {
                                args.get(1)
                                    .is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "true" | "!false"))
                            }
                            "False" if func_txt.starts_with("assert.") || func_txt.starts_with("require.") => {
                                args.get(1)
                                    .is_some_and(|a| normalize_expr_for_eq(a) == "false")
                            }
                            "Equal" if func_txt.starts_with("assert.") || func_txt.starts_with("require.") => {
                                args.len() >= 3
                                    && !args[1].is_empty()
                                    && !args[1].contains('(')
                                    && normalize_expr_for_eq(&args[1]) == normalize_expr_for_eq(&args[2])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit
                                .tautologies
                                .push((line, node_text(node, src).trim().to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit
                            .dead_assertions
                            .push((line, node_text(node, src).trim().to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    record_called_fn(func_txt, audit);
                }
            }
        }
        "java" => {
            if k == "method_invocation" {
                let raw = node_text(node, src).trim();
                let line = node.start_position().row + 1;
                let name = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let obj = node
                    .child_by_field_name("object")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let full_callee = if obj.is_empty() {
                    name.to_string()
                } else {
                    format!("{}.{}", obj, name)
                };
                let is_java_builtin = matches!(
                    name,
                    "assertTrue"
                        | "assertFalse"
                        | "assertEquals"
                        | "assertNotEquals"
                        | "assertNull"
                        | "assertNotNull"
                        | "assertSame"
                        | "assertNotSame"
                        | "assertArrayEquals"
                        | "assertIterableEquals"
                        | "assertLinesMatch"
                        | "assertThrows"
                        | "assertDoesNotThrow"
                        | "assertThat"
                        | "assertAll"
                        | "fail"
                        | "verify"
                );
                if is_java_builtin {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        let args_txt = node
                            .child_by_field_name("arguments")
                            .map(|a| {
                                let t = node_text(a, src).trim();
                                t.strip_prefix('(')
                                    .and_then(|s| s.strip_suffix(')'))
                                    .unwrap_or(t)
                            })
                            .unwrap_or("");
                        let args = split_top_level_comma_args(args_txt);
                        let is_taut = match name {
                            "assertTrue" => args
                                .first()
                                .is_some_and(|a| normalize_expr_for_eq(a) == "true"),
                            "assertEquals" => {
                                args.len() >= 2
                                    && !args[0].is_empty()
                                    && !args[0].contains('(')
                                    && normalize_expr_for_eq(&args[0])
                                        == normalize_expr_for_eq(&args[1])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit.tautologies.push((line, raw.to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_assert_helper_name(name)
                    || is_prefixed_assert_call(&full_callee)
                    || name.starts_with("assert")
                {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        record_named_helper_call(&full_callee, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    record_called_fn(&full_callee, audit);
                }
            }
        }
        "csharp" => {
            if k == "invocation_expression" {
                let raw = node_text(node, src).trim();
                let line = node.start_position().row + 1;
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                let leaf = func_txt.rsplit('.').next().unwrap_or(func_txt);
                let is_cs_builtin = func_txt.starts_with("Assert.")
                    || func_txt.contains(".Should(")
                    || leaf == "Should"
                    || leaf.starts_with("ShouldBe")
                    || leaf.starts_with("ShouldNot")
                    || leaf.starts_with("ShouldHave")
                    || leaf.starts_with("ShouldThrow")
                    || leaf.starts_with("ShouldSatisfy")
                    || leaf.starts_with("ShouldContain");
                if is_cs_builtin {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        let args_txt = node
                            .child_by_field_name("arguments")
                            .map(|a| {
                                let t = node_text(a, src).trim();
                                t.strip_prefix('(')
                                    .and_then(|s| s.strip_suffix(')'))
                                    .unwrap_or(t)
                            })
                            .unwrap_or("");
                        let args = split_top_level_comma_args(args_txt);
                        let is_taut = match leaf {
                            "True" | "IsTrue" => args
                                .first()
                                .is_some_and(|a| normalize_expr_for_eq(a) == "true"),
                            "Equal" | "AreEqual" => {
                                args.len() >= 2
                                    && !args[0].is_empty()
                                    && !args[0].contains('(')
                                    && normalize_expr_for_eq(&args[0])
                                        == normalize_expr_for_eq(&args[1])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit.tautologies.push((line, raw.to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_prefixed_assert_call(func_txt) || is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    record_called_fn(func_txt, audit);
                }
            }
        }
        "c" | "cpp" => {
            if k == "binary_expression" && !in_dead_branch {
                let txt = node_text(node, src);
                if (txt.contains("std::cout") || txt.contains("cout <<") || txt.contains("cout<<"))
                    && txt.contains("<<")
                {
                    audit.has_c_stdout_output = true;
                }
            }
            if k == "call_expression" {
                let raw = node_text(node, src).trim();
                let line = node.start_position().row + 1;
                let func_txt = node
                    .child_by_field_name("function")
                    .map(|n| node_text(n, src).trim())
                    .unwrap_or("");
                if !in_dead_branch
                    && matches!(
                        func_txt,
                        "printf" | "fprintf" | "puts" | "putchar" | "fwrite" | "std::printf"
                    )
                {
                    audit.has_c_stdout_output = true;
                }
                let is_cpp_builtin = matches!(
                    func_txt,
                    "assert" | "EXPECT_TRUE" | "ASSERT_TRUE" | "EXPECT_EQ" | "ASSERT_EQ"
                ) || func_txt.starts_with("EXPECT_")
                    || func_txt.starts_with("ASSERT_")
                    || func_txt.starts_with("TEST_ASSERT")
                    || matches!(
                        func_txt,
                        "REQUIRE" | "CHECK" | "REQUIRE_THROWS" | "CHECK_THROWS"
                    );
                if is_cpp_builtin {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        let args_txt = node
                            .child_by_field_name("arguments")
                            .map(|a| {
                                let t = node_text(a, src).trim();
                                t.strip_prefix('(')
                                    .and_then(|s| s.strip_suffix(')'))
                                    .unwrap_or(t)
                            })
                            .unwrap_or("");
                        let args = split_top_level_comma_args(args_txt);
                        let is_taut = match func_txt {
                            "assert" | "EXPECT_TRUE" | "ASSERT_TRUE" => args
                                .first()
                                .is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")),
                            "EXPECT_EQ" | "ASSERT_EQ" => {
                                args.len() >= 2
                                    && !args[0].is_empty()
                                    && !args[0].contains('(')
                                    && normalize_expr_for_eq(&args[0])
                                        == normalize_expr_for_eq(&args[1])
                            }
                            _ => false,
                        };
                        if is_taut {
                            audit.tautologies.push((line, raw.to_string()));
                        } else {
                            audit.assertion_count += 1;
                            audit.has_real_assertions = true;
                        }
                    }
                    return;
                } else if is_assert_helper_name(func_txt) {
                    if in_dead_branch {
                        audit.dead_assertions.push((line, raw.to_string()));
                    } else {
                        record_named_helper_call(func_txt, audit);
                    }
                    return;
                } else if !in_dead_branch {
                    record_called_fn(func_txt, audit);
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        walk_body_node(ch, src, lang, in_dead_branch, in_conditional_if, audit);
    }
}

fn rust_fn_has_result_try(fn_node: Node<'_>, src: &[u8]) -> bool {
    let returns_result = fn_node
        .child_by_field_name("return_type")
        .is_some_and(|rt| node_text(rt, src).contains("Result"));
    if !returns_result {
        return false;
    }
    fn contains_try(n: Node<'_>) -> bool {
        if n.kind() == "try_expression" {
            return true;
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            if contains_try(ch) {
                return true;
            }
        }
        false
    }
    fn_node
        .child_by_field_name("body")
        .is_some_and(contains_try)
}

fn collect_rust_preceding_attrs(fn_node: Node<'_>, src: &[u8]) -> Vec<String> {
    let mut attrs = Vec::new();
    let mut cur = fn_node.prev_sibling();
    while let Some(sib) = cur {
        if sib.kind() == "attribute_item" {
            attrs.push(node_text(sib, src).trim().to_string());
        } else if !matches!(sib.kind(), "line_comment" | "block_comment") {
            break;
        }
        cur = sib.prev_sibling();
    }
    attrs.reverse();
    attrs
}

fn is_rust_test_attr(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[test]"
        || compact.contains("::test]")
        || compact.contains("::test(")
        || compact == "#[rstest]"
        || compact.starts_with("#[rstest(")
        || compact.starts_with("#[test_case(")
        || compact == "#[wasm_bindgen_test]"
        || compact.starts_with("#[wasm_bindgen_test(")
}

fn rust_skip_attr_marker(attr: &str) -> Option<&'static str> {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = compact
        .strip_prefix("#![")
        .or_else(|| compact.strip_prefix("#["))
        .unwrap_or(&compact);
    if norm == "ignore]" || norm.starts_with("ignore=") || norm.starts_with("ignore(") {
        return Some("#[ignore]");
    }
    if norm.starts_with("cfg_attr(") && norm.contains(",ignore") {
        return Some("#[cfg_attr(..., ignore)]");
    }
    if norm.starts_with("cfg(any())]") {
        return Some("#[cfg(any())]");
    }
    if norm.starts_with("cfg(not(test))]") {
        return Some("#[cfg(not(test))]");
    }
    if norm.starts_with("cfg(feature=") || (norm.starts_with("cfg(") && norm.contains("feature=")) {
        return Some("#[cfg(feature=...)]");
    }
    None
}

fn rust_is_should_panic_attr(attr: &str) -> bool {
    let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[should_panic]" || compact.starts_with("#[should_panic(")
}

fn python_skip_decorator_marker(dec: &str) -> Option<&'static str> {
    let t = dec.trim();
    if t.starts_with("@pytest.mark.skipif")
        || t.starts_with("@unittest.skipIf")
        || t.starts_with("@skipIf")
    {
        // Reject literal truthy conditions like `@pytest.mark.skipif(True, reason=...)`
        if let Some(open) = t.find('(')
            && let Some(close) = t.rfind(')')
        {
            let args = split_top_level_comma_args(&t[open + 1..close]);
            if let Some(first) = args.first() {
                let norm0 = normalize_expr_for_eq(first);
                if matches!(norm0.as_str(), "True" | "1" | "1 == 1" | "not False") {
                    return Some("@pytest.mark.skipif(True)");
                }
            }
        }
        return None; // Conditional platform skip — exempt!
    }
    if t.starts_with("@unittest.skipUnless") || t.starts_with("@skipUnless") {
        if let Some(open) = t.find('(')
            && let Some(close) = t.rfind(')')
        {
            let args = split_top_level_comma_args(&t[open + 1..close]);
            if let Some(first) = args.first() {
                let norm0 = normalize_expr_for_eq(first);
                if matches!(norm0.as_str(), "False" | "0" | "None") {
                    return Some("@unittest.skipUnless(False)");
                }
            }
        }
        return None;
    }
    if t.starts_with("@pytest.mark.skip") {
        return Some("@pytest.mark.skip");
    }
    if t.starts_with("@pytest.mark.xfail") {
        return Some("@pytest.mark.xfail");
    }
    if t.starts_with("@unittest.skip") || t.starts_with("@skip(") || t == "@skip" {
        return Some("@unittest.skip");
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn analyze_extracted_case_with_ctx(
    name: String,
    node: Node<'_>,
    body_node: Option<Node<'_>>,
    src: &[u8],
    lang: &str,
    is_inline_rust: bool,
    attributes: Vec<String>,
    mut skip_markers: Vec<String>,
    exempt_assertion_attr: bool,
    js_bound_params: HashSet<String>,
    js_imports_assert: bool,
) -> (ExtractedTestCase, BodyAudit) {
    let raw_source = if lang == "rust" && !attributes.is_empty() {
        format!("{}\n{}", attributes.join("\n"), node_text(node, src))
    } else {
        node_text(node, src).to_string()
    };
    let mut audit = BodyAudit {
        js_bound_params,
        js_imports_assert,
        ..Default::default()
    };
    if let Some(b) = body_node {
        walk_body_node(b, src, lang, false, false, &mut audit);
    }
    if exempt_assertion_attr || audit.has_benchmark_api_call {
        audit.has_real_assertions = true;
        if audit.assertion_count == 0 {
            audit.assertion_count = 1;
        }
    }
    if lang == "rust" && rust_fn_has_result_try(node, src) {
        audit.has_real_assertions = true;
        if audit.assertion_count == 0 {
            audit.assertion_count = 1;
        }
    }
    for (_, skip_txt) in &audit.unconditional_skips {
        if !skip_markers.contains(skip_txt) {
            skip_markers.push(skip_txt.clone());
        }
    }
    let is_unconditionally_skipped = !skip_markers.is_empty();
    let norm_src = normalize_line_endings(&raw_source);
    let ast_hash = normalized_ast_sha256(&norm_src, lang);
    let raw_hash = sha256_hex(norm_src.trim().as_bytes());
    let case = ExtractedTestCase {
        name,
        line_start: node.start_position().row + 1,
        line_end: node.end_position().row + 1,
        raw_source: norm_src,
        test_fn_sha256: raw_hash,
        normalized_ast_sha256: ast_hash,
        assertion_count: audit.assertion_count,
        has_real_assertions: audit.has_real_assertions,
        is_inline_rust,
        is_unconditionally_skipped,
        skip_markers,
        attributes,
        has_debug_assert: audit.has_debug_assert,
    };
    (case, audit)
}

#[allow(clippy::too_many_arguments)]
fn analyze_extracted_case(
    name: String,
    node: Node<'_>,
    body_node: Option<Node<'_>>,
    src: &[u8],
    lang: &str,
    is_inline_rust: bool,
    attributes: Vec<String>,
    skip_markers: Vec<String>,
    exempt_assertion_attr: bool,
) -> (ExtractedTestCase, BodyAudit) {
    analyze_extracted_case_with_ctx(
        name,
        node,
        body_node,
        src,
        lang,
        is_inline_rust,
        attributes,
        skip_markers,
        exempt_assertion_attr,
        HashSet::new(),
        false,
    )
}

#[derive(Debug, Default)]
struct HelperAudit {
    has_real_assertions: bool,
    called_fns: HashSet<String>,
    named_helper_calls: HashSet<String>,
}

fn record_helper_body(
    name: &str,
    fn_node: Node<'_>,
    body_node: Option<Node<'_>>,
    src: &[u8],
    lang: &str,
    helpers: &mut HashMap<String, HelperAudit>,
) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(body) = body_node else {
        return;
    };
    let mut audit = BodyAudit::default();
    walk_body_node(body, src, lang, false, false, &mut audit);
    if lang == "rust" && rust_fn_has_result_try(fn_node, src) {
        audit.has_real_assertions = true;
    }
    let entry = helpers.entry(trimmed.to_string()).or_default();
    entry.has_real_assertions |= audit.has_real_assertions;
    entry.called_fns.extend(audit.called_fns);
    entry.named_helper_calls.extend(audit.named_helper_calls);
}

#[derive(Debug, Default)]
struct FileTestExtraction {
    cases: Vec<(ExtractedTestCase, BodyAudit)>,
    only_calls: Vec<(usize, String)>,
    module_disable_markers: Vec<(usize, String)>,
    duplicate_test_names: Vec<(usize, String)>,
    all_fn_names: HashSet<String>,
    helpers: HashMap<String, HelperAudit>,
}

fn is_python_dunder_test_false(node: Node<'_>, src: &[u8]) -> bool {
    let compact: String = node_text(node, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    compact == "__test__=False"
        || (compact.starts_with("__test__:") && compact.ends_with("=False"))
}

fn rust_mod_contains_ast_test_fn(node: Node<'_>, src: &[u8]) -> bool {
    if node.kind() == "function_item" {
        let attrs = collect_rust_preceding_attrs(node, src);
        if attrs.iter().any(|a| is_rust_test_attr(a)) {
            return true;
        }
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        if rust_mod_contains_ast_test_fn(ch, src) {
            return true;
        }
    }
    false
}

fn extract_file_tests_internal(content: &str, rel_file: &str) -> FileTestExtraction {
    let mut res = FileTestExtraction::default();
    let norm = normalize_line_endings(content);
    let norm_rel = normalize_rel_path(rel_file);
    if is_dedicated_benchmark_file(&norm_rel) {
        return res;
    }
    let lang = canonical_lang(&norm_rel, &norm);
    let is_test_path = is_test_file_path(&norm_rel);

    let Some((ts_lang, _tag)) = select_ts_language(&norm_rel, lang) else {
        return res;
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(&norm, None)).flatten() else {
        return res;
    };
    let src = norm.as_bytes();
    let root = tree.root_node();

    // Check file-level disable markers
    if lang == "go" {
        for (idx, line) in norm.lines().take(20).enumerate() {
            let trimmed = line.trim();
            if trimmed == "//go:build ignore" || trimmed == "// +build ignore" {
                res.module_disable_markers
                    .push((idx + 1, trimmed.to_string()));
            }
        }
    }

    let mut seen_names = HashSet::new();

    match lang {
        "python" => {
            fn walk_py(
                node: Node<'_>,
                src: &[u8],
                class_prefix: Option<&str>,
                class_disabled: bool,
                class_skip_markers: &[String],
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                let k = node.kind();
                if k == "expression_statement" {
                    let txt = node_text(node, src).trim();
                    if (txt.starts_with("pytestmark")
                        && (txt.contains("skip") || txt.contains("xfail")))
                        || is_python_dunder_test_false(node, src)
                    {
                        res.module_disable_markers
                            .push((node.start_position().row + 1, txt.to_string()));
                    }
                }
                if k == "class_definition" {
                    let cname = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let mut c_disabled = class_disabled;
                    let mut c_skips = class_skip_markers.to_vec();
                    // Check if class body sets `__test__ = False` or `__test__: bool = False`
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for st in body.named_children(&mut bc) {
                            if is_python_dunder_test_false(st, src) {
                                c_disabled = true;
                                c_skips.push("__test__ = False".to_string());
                                res.module_disable_markers.push((
                                    st.start_position().row + 1,
                                    format!("class {}: __test__ = False", cname),
                                ));
                            }
                        }
                        let mut bc2 = body.walk();
                        for ch in body.named_children(&mut bc2) {
                            walk_py(ch, src, Some(cname), c_disabled, &c_skips, seen, res);
                        }
                    }
                    return;
                }
                if k == "decorated_definition" {
                    let mut decs = Vec::new();
                    let mut skips = class_skip_markers.to_vec();
                    let mut inner_fn = None;
                    let mut inner_cls = None;
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        match ch.kind() {
                            "decorator" => {
                                let dt = node_text(ch, src).trim().to_string();
                                if let Some(m) = python_skip_decorator_marker(&dt) {
                                    skips.push(m.to_string());
                                }
                                decs.push(dt);
                            }
                            "function_definition" => inner_fn = Some(ch),
                            "class_definition" => inner_cls = Some(ch),
                            _ => {}
                        }
                    }
                    if let Some(cls) = inner_cls {
                        walk_py(
                            cls,
                            src,
                            class_prefix,
                            class_disabled || !skips.is_empty(),
                            &skips,
                            seen,
                            res,
                        );
                        return;
                    }
                    if let Some(fn_node) = inner_fn {
                        let raw_name = fn_node
                            .child_by_field_name("name")
                            .map(|n| node_text(n, src).trim())
                            .unwrap_or("");
                        let full_name = match class_prefix {
                            Some(cp) => format!("{}.{}", cp, raw_name),
                            None => raw_name.to_string(),
                        };
                        res.all_fn_names.insert(full_name.clone());
                        res.all_fn_names.insert(raw_name.to_string());
                        let lower = raw_name.to_ascii_lowercase();
                        let is_test = lower.starts_with("test_")
                            || lower == "test"
                            || decs.iter().any(|d| d.contains("pytest.mark."));
                        if is_test {
                            let line = node.start_position().row + 1;
                            if !seen.insert(full_name.clone()) {
                                res.duplicate_test_names.push((line, full_name.clone()));
                            }
                            let body = fn_node.child_by_field_name("body");
                            let pair = analyze_extracted_case(
                                full_name,
                                node,
                                body,
                                src,
                                "python",
                                false,
                                decs,
                                skips,
                                false,
                            );
                            res.cases.push(pair);
                        } else {
                            record_helper_body(
                                raw_name,
                                fn_node,
                                fn_node.child_by_field_name("body"),
                                src,
                                "python",
                                &mut res.helpers,
                            );
                        }
                        return;
                    }
                }
                if k == "function_definition" {
                    let raw_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let full_name = match class_prefix {
                        Some(cp) => format!("{}.{}", cp, raw_name),
                        None => raw_name.to_string(),
                    };
                    res.all_fn_names.insert(full_name.clone());
                    res.all_fn_names.insert(raw_name.to_string());
                    let lower = raw_name.to_ascii_lowercase();
                    let is_test = lower.starts_with("test_") || lower == "test";
                    if is_test {
                        let line = node.start_position().row + 1;
                        if !seen.insert(full_name.clone()) {
                            res.duplicate_test_names.push((line, full_name.clone()));
                        }
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case(
                            full_name,
                            node,
                            body,
                            src,
                            "python",
                            false,
                            Vec::new(),
                            class_skip_markers.to_vec(),
                            false,
                        );
                        res.cases.push(pair);
                    } else {
                        record_helper_body(
                            raw_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            "python",
                            &mut res.helpers,
                        );
                    }
                    return;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_py(
                        ch,
                        src,
                        class_prefix,
                        class_disabled,
                        class_skip_markers,
                        seen,
                        res,
                    );
                }
            }
            walk_py(root, src, None, false, &[], &mut seen_names, &mut res);
        }
        "rust" => {
            fn walk_rs(
                node: Node<'_>,
                src: &[u8],
                is_test_path: bool,
                mod_prefix: Option<&str>,
                inherited_skips: &[String],
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                let k = node.kind();
                if k == "inner_attribute_item" {
                    let attr_txt = node_text(node, src).trim();
                    if let Some(m) = rust_skip_attr_marker(attr_txt) {
                        res.module_disable_markers
                            .push((node.start_position().row + 1, format!("inner attr: {}", m)));
                    }
                    return;
                }
                if k == "mod_item" {
                    let mname = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let mod_attrs = collect_rust_preceding_attrs(node, src);
                    let looks_like_test_mod = is_test_path
                        || mname.to_ascii_lowercase().contains("test")
                        || mod_attrs.iter().any(|a| a.contains("test"))
                        || rust_mod_contains_ast_test_fn(node, src);
                    let mut skips = inherited_skips.to_vec();
                    if looks_like_test_mod {
                        for a in &mod_attrs {
                            if let Some(m) = rust_skip_attr_marker(a) {
                                skips.push(m.to_string());
                                res.module_disable_markers.push((
                                    node.start_position().row + 1,
                                    format!("mod {}: {}", mname, a),
                                ));
                            }
                        }
                    }
                    let next_prefix = match mod_prefix {
                        Some(p) if !mname.is_empty() => Some(format!("{}::{}", p, mname)),
                        None if !mname.is_empty() => Some(mname.to_string()),
                        _ => mod_prefix.map(ToString::to_string),
                    };
                    if let Some(body) = node.child_by_field_name("body") {
                        // Also check `#![cfg(any())]` / `#![cfg(not(test))]` inner attributes inside `mod_item` body
                        let mut ic = body.walk();
                        for ich in body.named_children(&mut ic) {
                            if ich.kind() == "inner_attribute_item"
                                && looks_like_test_mod
                                && let Some(m) = rust_skip_attr_marker(node_text(ich, src).trim())
                            {
                                skips.push(m.to_string());
                                res.module_disable_markers.push((
                                    ich.start_position().row + 1,
                                    format!("mod {}: {}", mname, node_text(ich, src).trim()),
                                ));
                            }
                        }
                        let mut c = body.walk();
                        for ch in body.named_children(&mut c) {
                            if ch.kind() == "inner_attribute_item" {
                                continue;
                            }
                            walk_rs(
                                ch,
                                src,
                                is_test_path,
                                next_prefix.as_deref(),
                                &skips,
                                seen,
                                res,
                            );
                        }
                    }
                    return;
                }
                if k == "function_item" {
                    let raw_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let attrs = collect_rust_preceding_attrs(node, src);
                    let has_test_attr = attrs.iter().any(|a| is_rust_test_attr(a));
                    let has_should_panic = attrs.iter().any(|a| rust_is_should_panic_attr(a));
                    let mut skips = inherited_skips.to_vec();
                    for a in &attrs {
                        if let Some(m) = rust_skip_attr_marker(a) {
                            skips.push(m.to_string());
                        }
                    }
                    res.all_fn_names.insert(raw_name.to_string());
                    if let Some(mp) = mod_prefix {
                        res.all_fn_names.insert(format!("{}::{}", mp, raw_name));
                    }
                    // Preserve `mod_prefix` in both inline and test-file nested modules to prevent `mod a::works` vs `mod b::works` collisions!
                    let name = if let Some(mp) = mod_prefix {
                        format!("{}::{}", mp, raw_name)
                    } else {
                        raw_name.to_string()
                    };
                    if has_test_attr && seen.insert(name.clone()) {
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case(
                            name,
                            node,
                            body,
                            src,
                            "rust",
                            !is_test_path,
                            attrs,
                            skips,
                            has_should_panic,
                        );
                        res.cases.push(pair);
                    } else if !has_test_attr {
                        record_helper_body(
                            raw_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            "rust",
                            &mut res.helpers,
                        );
                    }
                    return;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_rs(ch, src, is_test_path, mod_prefix, inherited_skips, seen, res);
                }
            }
            walk_rs(root, src, is_test_path, None, &[], &mut seen_names, &mut res);
        }
        "javascript" | "typescript" | "tsx" => {
            let js_imports_assert = file_imports_js_assert(&norm);
            #[allow(clippy::too_many_arguments)]
            fn walk_js(
                node: Node<'_>,
                src: &[u8],
                lang: &str,
                js_imports_assert: bool,
                suite_prefix: Option<&str>,
                suite_skips: &[String],
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                let k = node.kind();
                if k == "call_expression" {
                    let callee = node
                        .child_by_field_name("function")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let line = node.start_position().row + 1;

                    if matches!(
                        callee,
                        "test.only"
                            | "it.only"
                            | "describe.only"
                            | "test.describe.only"
                            | "test.concurrent.only"
                            | "it.concurrent.only"
                            | "fit"
                            | "fdescribe"
                    ) {
                        res.only_calls.push((line, callee.to_string()));
                    }

                    // Handle describe suites (normal, .only, .skip, .concurrent, xdescribe, fdescribe)
                    // and propagate enclosing suite titles so identically named tests in distinct `describe` blocks do not collide.
                    if matches!(
                        callee,
                        "describe"
                            | "describe.only"
                            | "describe.skip"
                            | "describe.concurrent"
                            | "test.describe"
                            | "test.describe.only"
                            | "test.describe.skip"
                            | "xdescribe"
                            | "fdescribe"
                    ) {
                        let mut next_skips = suite_skips.to_vec();
                        if matches!(callee, "describe.skip" | "test.describe.skip" | "xdescribe") {
                            next_skips.push(callee.to_string());
                            res.module_disable_markers.push((line, callee.to_string()));
                        }
                        let mut suite_title = String::new();
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut c = args.walk();
                            let named: Vec<Node<'_>> = args.named_children(&mut c).collect();
                            if let Some(first) = named.first() {
                                suite_title = node_text(*first, src)
                                    .trim()
                                    .trim_matches(['"', '\'', '`'])
                                    .trim()
                                    .to_string();
                            }
                            let next_prefix = match (suite_prefix, suite_title.is_empty()) {
                                (Some(p), false) => Some(format!("{} > {}", p, suite_title)),
                                (None, false) => Some(suite_title),
                                (p, true) => p.map(ToString::to_string),
                            };
                            for ch in named {
                                walk_js(
                                    ch,
                                    src,
                                    lang,
                                    js_imports_assert,
                                    next_prefix.as_deref(),
                                    &next_skips,
                                    seen,
                                    res,
                                );
                            }
                        }
                        return;
                    }

                    let is_test_call = matches!(
                        callee,
                        "test"
                            | "it"
                            | "test.only"
                            | "it.only"
                            | "test.concurrent"
                            | "it.concurrent"
                            | "test.concurrent.only"
                            | "it.concurrent.only"
                            | "test.skip"
                            | "it.skip"
                            | "test.todo"
                            | "it.todo"
                            | "test.fixme"
                            | "it.fixme"
                            | "xit"
                            | "xtest"
                            | "fit"
                    );
                    if is_test_call {
                        let mut title = String::new();
                        let mut callback = None;
                        if let Some(args) = node.child_by_field_name("arguments") {
                            let mut c = args.walk();
                            let named: Vec<Node<'_>> = args.named_children(&mut c).collect();
                            if let Some(first) = named.first() {
                                title = node_text(*first, src)
                                    .trim()
                                    .trim_matches(['"', '\'', '`'])
                                    .trim()
                                    .to_string();
                            }
                            for arg in named.iter().skip(1) {
                                if matches!(
                                    arg.kind(),
                                    "arrow_function" | "function_expression" | "function"
                                ) {
                                    callback = Some(*arg);
                                    break;
                                }
                            }
                        }
                        let base_case_name = if title.is_empty() {
                            format!("case:line_{}", line)
                        } else if let Some(sp) = suite_prefix {
                            format!("case:{} > {}", sp, title)
                        } else {
                            format!("case:{}", title)
                        };
                        let mut skips = suite_skips.to_vec();
                        if matches!(
                            callee,
                            "test.skip"
                                | "it.skip"
                                | "test.todo"
                                | "it.todo"
                                | "test.fixme"
                                | "it.fixme"
                                | "xit"
                                | "xtest"
                        ) {
                            skips.push(callee.to_string());
                        }
                        let case_name = if seen.insert(base_case_name.clone()) {
                            base_case_name
                        } else {
                            let mut suffix = 2usize;
                            loop {
                                let candidate = format!("{}#{}", base_case_name, suffix);
                                if seen.insert(candidate.clone()) {
                                    break candidate;
                                }
                                suffix += 1;
                            }
                        };
                        let bound_params = callback
                            .map(|cb| extract_js_callback_param_names(cb, src))
                            .unwrap_or_default();
                        let body = callback.and_then(|cb| cb.child_by_field_name("body"));
                        let pair = analyze_extracted_case_with_ctx(
                            case_name,
                            node,
                            body,
                            src,
                            lang,
                            false,
                            vec![callee.to_string()],
                            skips,
                            false,
                            bound_params,
                            js_imports_assert,
                        );
                        res.cases.push(pair);
                        return;
                    }
                } else if k == "function_declaration" {
                    let raw_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    res.all_fn_names.insert(raw_name.to_string());
                    let lower = raw_name.to_ascii_lowercase();
                    if lower.starts_with("test_") || lower == "test" {
                        let line = node.start_position().row + 1;
                        if !seen.insert(raw_name.to_string()) {
                            res.duplicate_test_names.push((line, raw_name.to_string()));
                        }
                        let bound_params = extract_js_callback_param_names(node, src);
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case_with_ctx(
                            raw_name.to_string(),
                            node,
                            body,
                            src,
                            lang,
                            false,
                            Vec::new(),
                            suite_skips.to_vec(),
                            false,
                            bound_params,
                            js_imports_assert,
                        );
                        res.cases.push(pair);
                        return;
                    } else {
                        record_helper_body(
                            raw_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            lang,
                            &mut res.helpers,
                        );
                    }
                } else if k == "variable_declarator" {
                    if let Some(name_node) = node.child_by_field_name("name")
                        && name_node.kind() == "identifier"
                        && let Some(val_node) = node.child_by_field_name("value")
                        && matches!(
                            val_node.kind(),
                            "arrow_function" | "function_expression" | "function"
                        )
                    {
                        let var_name = node_text(name_node, src).trim();
                        record_helper_body(
                            var_name,
                            val_node,
                            val_node.child_by_field_name("body"),
                            src,
                            lang,
                            &mut res.helpers,
                        );
                    }
                } else if k == "method_definition" {
                    let mname = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    record_helper_body(
                        mname,
                        node,
                        node.child_by_field_name("body"),
                        src,
                        lang,
                        &mut res.helpers,
                    );
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_js(
                        ch,
                        src,
                        lang,
                        js_imports_assert,
                        suite_prefix,
                        suite_skips,
                        seen,
                        res,
                    );
                }
            }
            walk_js(
                root,
                src,
                lang,
                js_imports_assert,
                None,
                &[],
                &mut seen_names,
                &mut res,
            );
        }
        "go" => {
            let mut c = root.walk();
            for ch in root.named_children(&mut c) {
                if ch.kind() == "function_declaration" {
                    let raw_name = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    res.all_fn_names.insert(raw_name.to_string());
                    // Exempt standard Go suite entry point `func TestMain(m *testing.M)`
                    if raw_name.starts_with("Test")
                        && raw_name != "TestMain"
                        && seen_names.insert(raw_name.to_string())
                    {
                        let body = ch.child_by_field_name("body");
                        let skips: Vec<String> = res
                            .module_disable_markers
                            .iter()
                            .map(|(_, m)| m.clone())
                            .collect();
                        let pair = analyze_extracted_case(
                            raw_name.to_string(),
                            ch,
                            body,
                            src,
                            "go",
                            false,
                            Vec::new(),
                            skips,
                            false,
                        );
                        res.cases.push(pair);
                    } else if raw_name != "TestMain" {
                        record_helper_body(
                            raw_name,
                            ch,
                            ch.child_by_field_name("body"),
                            src,
                            "go",
                            &mut res.helpers,
                        );
                    }
                } else if ch.kind() == "method_declaration" {
                    let raw_name = ch
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    record_helper_body(
                        raw_name,
                        ch,
                        ch.child_by_field_name("body"),
                        src,
                        "go",
                        &mut res.helpers,
                    );
                }
            }
        }
        "java" => {
            fn walk_java(
                node: Node<'_>,
                src: &[u8],
                class_name: Option<&str>,
                class_skips: &[String],
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                if node.kind() == "class_declaration" {
                    let cname = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .filter(|s| !s.is_empty());
                    let mut c_skips = class_skips.to_vec();
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        if ch.kind() == "modifiers" {
                            let mt = node_text(ch, src);
                            if mt.contains("@Disabled") {
                                c_skips.push("@Disabled".to_string());
                            }
                            if mt.contains("@Ignore") {
                                c_skips.push("@Ignore".to_string());
                            }
                        }
                    }
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut bc = body.walk();
                        for ch in body.named_children(&mut bc) {
                            walk_java(ch, src, cname.or(class_name), &c_skips, seen, res);
                        }
                    }
                    return;
                }
                if node.kind() == "method_declaration" {
                    let raw_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    res.all_fn_names.insert(raw_name.to_string());
                    let mut attrs = Vec::new();
                    let mut skips = class_skips.to_vec();
                    let mut has_test_ann = false;
                    let mut has_expected = false;
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        if ch.kind() == "modifiers" {
                            let mut mc = ch.walk();
                            for mch in ch.named_children(&mut mc) {
                                if matches!(mch.kind(), "annotation" | "marker_annotation") {
                                    let at = node_text(mch, src).trim().to_string();
                                    let compact: String =
                                        at.chars().filter(|c| !c.is_whitespace()).collect();
                                    if compact == "@Test"
                                        || compact.starts_with("@Test(")
                                        || compact.starts_with("@ParameterizedTest")
                                        || compact.starts_with("@RepeatedTest")
                                    {
                                        has_test_ann = true;
                                    }
                                    if compact.starts_with("@Test(") && compact.contains("expected=")
                                    {
                                        has_expected = true;
                                    }
                                    if compact.starts_with("@Disabled") {
                                        skips.push("@Disabled".to_string());
                                    }
                                    if compact.starts_with("@Ignore") {
                                        skips.push("@Ignore".to_string());
                                    }
                                    attrs.push(at);
                                }
                            }
                        }
                    }
                    if (has_test_ann || raw_name.starts_with("test"))
                        && seen.insert(raw_name.to_string())
                    {
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case(
                            raw_name.to_string(),
                            node,
                            body,
                            src,
                            "java",
                            false,
                            attrs,
                            skips,
                            has_expected,
                        );
                        res.cases.push(pair);
                    } else if !(has_test_ann || raw_name.starts_with("test")) {
                        record_helper_body(
                            raw_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            "java",
                            &mut res.helpers,
                        );
                        if let Some(cls) = class_name {
                            record_helper_body(
                                &format!("{}.{}", cls, raw_name),
                                node,
                                node.child_by_field_name("body"),
                                src,
                                "java",
                                &mut res.helpers,
                            );
                        }
                    }
                    return;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_java(ch, src, class_name, class_skips, seen, res);
                }
            }
            walk_java(root, src, None, &[], &mut seen_names, &mut res);
        }
        "csharp" => {
            fn walk_cs(
                node: Node<'_>,
                src: &[u8],
                class_name: Option<&str>,
                class_skips: &[String],
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                if node.kind() == "class_declaration" {
                    let cname = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .filter(|s| !s.is_empty());
                    let mut c_skips = class_skips.to_vec();
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        if ch.kind() == "attribute_list" {
                            let at = node_text(ch, src).trim();
                            if at.contains("Ignore") {
                                c_skips.push("[Ignore]".to_string());
                                res.module_disable_markers
                                    .push((ch.start_position().row + 1, at.to_string()));
                            }
                        }
                    }
                    let mut bc = node.walk();
                    for ch in node.named_children(&mut bc) {
                        if ch.kind() != "attribute_list" {
                            walk_cs(ch, src, cname.or(class_name), &c_skips, seen, res);
                        }
                    }
                    return;
                }
                if node.kind() == "method_declaration" {
                    let raw_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    res.all_fn_names.insert(raw_name.to_string());
                    let mut attrs = Vec::new();
                    let mut skips = class_skips.to_vec();
                    let mut has_test_attr = false;
                    let mut has_benchmark_attr = false;
                    let mut has_expected_ex = false;
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        if ch.kind() == "attribute_list" {
                            let at = node_text(ch, src).trim().to_string();
                            if at.contains("Fact")
                                || at.contains("Theory")
                                || at.contains("[Test")
                                || at.contains("TestMethod")
                            {
                                has_test_attr = true;
                            }
                            if at.contains("[Benchmark") {
                                has_benchmark_attr = true;
                            }
                            if at.contains("Skip") && (at.contains("Fact") || at.contains("Theory"))
                            {
                                skips.push("[Fact(Skip=...)]".to_string());
                            }
                            if at.contains("Ignore") {
                                skips.push("[Ignore]".to_string());
                            }
                            if at.contains("ExpectedException") {
                                has_expected_ex = true;
                            }
                            attrs.push(at);
                        }
                    }
                    // Exempt pure BenchmarkDotNet `[Benchmark]` methods ONLY when they do NOT also carry
                    // `[Fact]`/`[Theory]`/`[Test]`/`[TestMethod]` (blocks `[Benchmark] [Fact]` bypass!).
                    let is_pure_benchmark = has_benchmark_attr && !has_test_attr;
                    if !is_pure_benchmark
                        && (has_test_attr || raw_name.starts_with("Test"))
                        && seen.insert(raw_name.to_string())
                    {
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case(
                            raw_name.to_string(),
                            node,
                            body,
                            src,
                            "csharp",
                            false,
                            attrs,
                            skips,
                            has_expected_ex,
                        );
                        res.cases.push(pair);
                    } else if !has_test_attr && !raw_name.starts_with("Test") {
                        record_helper_body(
                            raw_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            "csharp",
                            &mut res.helpers,
                        );
                        if let Some(cls) = class_name {
                            record_helper_body(
                                &format!("{}.{}", cls, raw_name),
                                node,
                                node.child_by_field_name("body"),
                                src,
                                "csharp",
                                &mut res.helpers,
                            );
                        }
                    }
                    return;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_cs(ch, src, class_name, class_skips, seen, res);
                }
            }
            walk_cs(root, src, None, &[], &mut seen_names, &mut res);
        }
        "c" | "cpp" => {
            fn walk_cpp(
                node: Node<'_>,
                src: &[u8],
                lang: &str,
                in_preproc_zero: bool,
                seen: &mut HashSet<String>,
                res: &mut FileTestExtraction,
            ) {
                if node.kind() == "preproc_if" {
                    let cond = node
                        .child_by_field_name("condition")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let is_zero = cond == "0";
                    let mut c = node.walk();
                    for ch in node.named_children(&mut c) {
                        // Do NOT propagate `#if 0` disabled status into active `#else` / `#elif` branches!
                        let child_zero = if matches!(ch.kind(), "preproc_else" | "preproc_elif") {
                            in_preproc_zero
                        } else {
                            in_preproc_zero || is_zero
                        };
                        walk_cpp(ch, src, lang, child_zero, seen, res);
                    }
                    return;
                }
                if node.kind() == "function_definition" {
                    let decl_txt = node
                        .child_by_field_name("declarator")
                        .map(|n| node_text(n, src).trim())
                        .unwrap_or("");
                    let fn_name = decl_txt
                        .split('(')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches('*')
                        .trim();
                    let is_gtest = matches!(fn_name, "TEST" | "TEST_F" | "TEST_P" | "TEST_CASE");
                    let case_name = if is_gtest {
                        decl_txt.to_string()
                    } else {
                        fn_name.to_string()
                    };
                    res.all_fn_names.insert(case_name.clone());
                    let is_test = is_gtest
                        || fn_name.to_ascii_lowercase().starts_with("test_")
                        || fn_name.starts_with("Test");
                    if is_test && !case_name.is_empty() && seen.insert(case_name.clone()) {
                        let mut skips = Vec::new();
                        if case_name.contains("DISABLED_") {
                            skips.push("DISABLED_".to_string());
                        }
                        if in_preproc_zero {
                            skips.push("#if 0".to_string());
                            res.module_disable_markers
                                .push((node.start_position().row + 1, "#if 0".to_string()));
                        }
                        let body = node.child_by_field_name("body");
                        let pair = analyze_extracted_case(
                            case_name,
                            node,
                            body,
                            src,
                            lang,
                            false,
                            Vec::new(),
                            skips,
                            false,
                        );
                        res.cases.push(pair);
                    } else if !is_test && !fn_name.is_empty() {
                        record_helper_body(
                            fn_name,
                            node,
                            node.child_by_field_name("body"),
                            src,
                            lang,
                            &mut res.helpers,
                        );
                    }
                    return;
                }
                let mut c = node.walk();
                for ch in node.named_children(&mut c) {
                    walk_cpp(ch, src, lang, in_preproc_zero, seen, res);
                }
            }
            walk_cpp(root, src, lang, false, &mut seen_names, &mut res);
        }
        _ => {}
    }

    // Propagate `has_real_assertions` from same-file non-test helpers (bounded fixpoint for
    // helper-calls-helper chains) AND resolve `named_helper_calls`:
    // - If a helper like `check_sum` is defined in THIS file, trust its real AST body (so hollowing
    //   `def check_sum(): pass` is caught instead of bypassing via its name!).
    // - If a named helper like `verify_response` is imported/external (not in `res.helpers`), honor it.
    if !res.cases.is_empty() {
        let mut asserting_helpers: HashSet<String> = res
            .helpers
            .iter()
            .filter(|(_, v)| v.has_real_assertions)
            .map(|(k, _)| k.clone())
            .collect();
        // Also seed helpers that call external (non-same-file) named assertion helpers
        for (name, info) in &res.helpers {
            if !asserting_helpers.contains(name)
                && info
                    .named_helper_calls
                    .iter()
                    .any(|callee| !res.helpers.contains_key(callee))
            {
                asserting_helpers.insert(name.clone());
            }
        }
        for _ in 0..8 {
            let mut added = false;
            for (name, info) in &res.helpers {
                if !asserting_helpers.contains(name)
                    && info
                        .called_fns
                        .iter()
                        .any(|callee| asserting_helpers.contains(callee))
                {
                    asserting_helpers.insert(name.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        for (case, audit) in &mut res.cases {
            if !case.has_real_assertions {
                let via_local_helper = audit
                    .called_fns
                    .iter()
                    .any(|callee| asserting_helpers.contains(callee));
                let via_external_named_helper = audit
                    .named_helper_calls
                    .iter()
                    .any(|callee| !res.helpers.contains_key(callee));
                if via_local_helper || via_external_named_helper {
                    audit.has_real_assertions = true;
                    if audit.assertion_count == 0 {
                        audit.assertion_count = 1;
                    }
                    case.has_real_assertions = true;
                    case.assertion_count = audit.assertion_count;
                }
            }
        }
    }

    res
}

/// Extracts all test cases from a test file (or inline `#[test]` cases from a Rust source file).
pub fn extract_test_cases(content: &str, rel_file: &str) -> Vec<ExtractedTestCase> {
    extract_file_tests_internal(content, rel_file)
        .cases
        .into_iter()
        .map(|(case, _)| case)
        .collect()
}

/// Extracts inline Rust unit tests (`#[test]`, `#[tokio::test]`, `#[rstest]`, etc.) from a Rust file.
pub fn extract_rust_inline_test_cases(content: &str, rel_file: &str) -> Vec<ExtractedTestCase> {
    extract_test_cases(content, rel_file)
        .into_iter()
        .filter(|c| c.is_inline_rust || rel_file.ends_with(".rs"))
        .collect()
}

/// Tree-sitter AST assertion check on a raw test function or file snippet (immune to comments & string literals).
pub fn has_real_assertions_in_snippet(source: &str, rel_or_lang: &str) -> bool {
    let norm = normalize_line_endings(source);
    let lang = canonical_lang(rel_or_lang, &norm);
    let Some((ts_lang, _)) = select_ts_language(rel_or_lang, lang) else {
        return false;
    };
    let Some(tree) = with_ts_parser(&ts_lang, |p| p.parse(&norm, None)).flatten() else {
        return false;
    };
    let src = norm.as_bytes();
    let root = tree.root_node();

    // Check extracted test cases first (handles `#[should_panic]`, `@Test(expected=...)`, `-> Result ?`)
    let extracted = extract_file_tests_internal(&norm, rel_or_lang);
    if !extracted.cases.is_empty() {
        return extracted.cases.iter().any(|(c, _)| c.has_real_assertions);
    }

    let mut audit = BodyAudit::default();
    walk_body_node(root, src, lang, false, false, &mut audit);
    audit.has_real_assertions
}

/// Tier-1 Hygiene Audit: runs on ANY test file (or Rust file with inline tests), even Day-1 with no `test_graph.json`.
///
/// - `error`: tautology assertions, dead assertions, swallowed AssertionError/catch_unwind, JS/TS `.only`, 0-assertion tests (with full exemptions).
/// - `warning`: Rust `debug_assert!`, unconditional skips on new tests (conditional platform skips like `skipif`/`testing.Short()`/`runtime.GOOS` are NEVER penalized).
/// - NEVER emits `MOCK_TARGET_MODULE` or `WEAK_ASSERTION_ONLY`.
pub fn audit_test_file_hygiene(rel_file: &str, content: &str) -> Vec<DoctorIssue> {
    let norm_rel = normalize_rel_path(rel_file);
    let extracted = extract_file_tests_internal(content, &norm_rel);
    let mut issues = Vec::new();

    for (line, dup_name) in &extracted.duplicate_test_names {
        issues.push(DoctorIssue {
            code: "TEST_DUPLICATE_DEFINITION".to_string(),
            severity: "error".to_string(),
            target: format!("{}::{}:{}", norm_rel, dup_name, line),
            message: format!(
                "Duplicate test definition `{}` at `{}:{}` shadows an earlier test case of the same name.",
                dup_name, norm_rel, line
            ),
            excerpt: Some(dup_name.clone()),
            suggested_fix: Some(format!(
                "Rename or remove the duplicate `{}` test definition so no test is silently shadowed.",
                dup_name
            )),
        });
    }

    for (line, callee) in &extracted.only_calls {
        issues.push(DoctorIssue {
            code: "TEST_ONLY_FOCUS_LOCK".to_string(),
            severity: "error".to_string(),
            target: format!("{}:{}", norm_rel, line),
            message: format!(
                "Focused test call `{}` at `{}:{}` silently skips all other tests in the suite.",
                callee, norm_rel, line
            ),
            excerpt: Some(callee.clone()),
            suggested_fix: Some(format!(
                "Remove `.only` / focus wrapper from `{}` so the full test suite runs.",
                callee
            )),
        });
    }

    for (case, audit) in &extracted.cases {
        let tgt = format!("{}::{}", norm_rel, case.name);

        for (line, snippet) in &audit.tautologies {
            issues.push(DoctorIssue {
                code: "TEST_TAUTOLOGY_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Tautological assertion `{}` in `{}` always passes and tests nothing.",
                    snippet, case.name
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Replace the tautology with a behavioral assertion against the actual system output."
                        .to_string(),
                ),
            });
        }

        for (line, snippet) in &audit.dead_assertions {
            issues.push(DoctorIssue {
                code: "TEST_DEAD_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Unreachable/dead assertion `{}` in `{}` (follows `return`/`raise`/`throw` or sits inside `if false`).",
                    snippet, case.name
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Make the assertion reachable on the real test execution path.".to_string(),
                ),
            });
        }

        for (line, snippet) in &audit.swallowed_assertions {
            issues.push(DoctorIssue {
                code: "TEST_SWALLOWED_ASSERTION".to_string(),
                severity: "error".to_string(),
                target: format!("{}:{}", tgt, line),
                message: format!(
                    "Test `{}` swallows assertion/panic failure via `{}`.",
                    case.name, snippet
                ),
                excerpt: Some(snippet.clone()),
                suggested_fix: Some(
                    "Do not swallow `AssertionError` or discard `catch_unwind`; assert the expected outcome explicitly."
                        .to_string(),
                ),
            });
        }

        if !case.has_real_assertions && !case.is_unconditionally_skipped {
            issues.push(DoctorIssue {
                code: "TEST_ZERO_ASSERTIONS".to_string(),
                severity: "error".to_string(),
                target: tgt.clone(),
                message: format!(
                    "Test `{}` in `{}` has 0 real assertions (and no exception/panic/Result? expectation).",
                    case.name, norm_rel
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Add at least one meaningful behavioral assertion to `{}`.",
                    case.name
                )),
            });
        }

        if case.has_debug_assert {
            issues.push(DoctorIssue {
                code: "DEBUG_ASSERT_IN_TEST".to_string(),
                severity: "warning".to_string(),
                target: tgt.clone(),
                message: format!(
                    "Test `{}` in `{}` uses `debug_assert*!`, which is stripped in `--release` builds.",
                    case.name, norm_rel
                ),
                excerpt: None,
                suggested_fix: Some(
                    "Use `assert!` / `assert_eq!` / `assert_ne!` in tests so assertions run in both debug and release."
                        .to_string(),
                ),
            });
        }

        if case.is_unconditionally_skipped {
            issues.push(DoctorIssue {
                code: "TEST_UNCONDITIONAL_SKIP".to_string(),
                severity: "warning".to_string(),
                target: tgt,
                message: format!(
                    "Test `{}` in `{}` is unconditionally skipped/disabled ({}).",
                    case.name,
                    norm_rel,
                    case.skip_markers.join(", ")
                ),
                excerpt: None,
                suggested_fix: Some(
                    "Enable the test or gate it with an explicit platform/environment condition."
                        .to_string(),
                ),
            });
        }
    }

    issues
}

/// Checks whether any previously certified `VerifiedTestFn` in `binding` had its normalized AST modified.
///
/// Adding new test functions in the same file is ALWAYS valid (returns empty).
/// Modifying the AST body of a certified `VerifiedTestFn` ALWAYS invalidates the binding (`TEST_DRIFT_AFTER_VERIFY`),
/// forcing `verify-proof` to re-run (closing any loophole to append weak assertions without re-verification).
pub fn check_verified_binding_test_drift(
    binding: &TestProofBinding,
    current_test_content: &str,
) -> Vec<DoctorIssue> {
    let norm_test = normalize_rel_path(&binding.test_file);
    let extracted = extract_file_tests_internal(current_test_content, &norm_test);
    let dup_names: HashSet<&str> = extracted
        .duplicate_test_names
        .iter()
        .map(|(_, n)| n.as_str())
        .collect();
    let by_name: HashMap<&str, &ExtractedTestCase> = extracted
        .cases
        .iter()
        .map(|(c, _)| (c.name.as_str(), c))
        .collect();

    let mut issues = Vec::new();
    for vf in &binding.verified_test_functions {
        if dup_names.contains(vf.name.as_str()) {
            issues.push(DoctorIssue {
                code: "TEST_DRIFT_AFTER_VERIFY".to_string(),
                severity: "error".to_string(),
                target: format!("{}::{}", norm_test, vf.name),
                message: format!(
                    "Certified test `{}` protecting `{}` has a duplicate/shadowing definition (`TEST_DUPLICATE_DEFINITION`). Re-run `verify-proof` after removing duplicates.",
                    vf.name, binding.target_id
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Remove the duplicate `{}` definition and re-run `rebut verify-proof --target \"{}\" --test-file \"{}\"`. ",
                    vf.name, binding.target_id, norm_test
                )),
            });
            continue;
        }
        if let Some(cur) = by_name.get(vf.name.as_str()) {
            let drifted = match &vf.normalized_ast_sha256 {
                Some(expected_ast) if !expected_ast.is_empty() => {
                    cur.normalized_ast_sha256 != *expected_ast
                }
                _ => cur.test_fn_sha256 != vf.test_fn_sha256,
            };
            if drifted {
                issues.push(DoctorIssue {
                    code: "TEST_DRIFT_AFTER_VERIFY".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}::{}", norm_test, vf.name),
                    message: format!(
                        "Certified test `{}` protecting `{}` was modified after verification (`TEST_DRIFT_AFTER_VERIFY`). Re-run `verify-proof` to re-certify.",
                        vf.name, binding.target_id
                    ),
                    excerpt: None,
                    suggested_fix: Some(format!(
                        "Re-run `rebut verify-proof --target \"{}\" --test-file \"{}\"` to re-verify the modified test.",
                        binding.target_id, norm_test
                    )),
                });
            }
        }
    }
    issues
}

pub fn binding_has_test_drift(binding: &TestProofBinding, current_test_content: &str) -> bool {
    !check_verified_binding_test_drift(binding, current_test_content).is_empty()
}

fn is_gtest_disabled_variant(base_name: &str, prop_name: &str) -> bool {
    let Some((b_head, b_rest)) = base_name.split_once('(') else {
        return false;
    };
    let Some((p_head, p_rest)) = prop_name.split_once('(') else {
        return false;
    };
    if b_head.trim() != p_head.trim() {
        return false;
    }
    let b_args: Vec<&str> = b_rest
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .collect();
    let p_args: Vec<&str> = p_rest
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .collect();
    if b_args.len() != 2 || p_args.len() != 2 {
        return false;
    }
    let suite_disabled =
        p_args[0] == format!("DISABLED_{}", b_args[0]) && p_args[1] == b_args[1];
    let case_disabled =
        p_args[0] == b_args[0] && p_args[1] == format!("DISABLED_{}", b_args[1]);
    let both_disabled = p_args[0] == format!("DISABLED_{}", b_args[0])
        && p_args[1] == format!("DISABLED_{}", b_args[1]);
    suite_disabled || case_disabled || both_disabled
}

/// Resolves 1-hop same-directory sibling helpers via Tree-sitter strictly for Java & C#
/// (`JMustache`, `Serilog`, `Newtonsoft.Json`), returning `(asserting_helpers, all_defined_helpers)`.
fn resolve_same_dir_java_cs_helpers(
    repo_root: &Path,
    norm_rel: &str,
    lang: &str,
) -> (HashSet<String>, HashSet<String>) {
    let mut asserting = HashSet::new();
    let mut defined = HashSet::new();
    let expected_ext = match lang {
        "java" => "java",
        "csharp" => "cs",
        _ => return (asserting, defined),
    };
    let rel_path = Path::new(norm_rel);
    let self_name = rel_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let parent_dir = match rel_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => repo_root.join(p),
        _ => repo_root.to_path_buf(),
    };
    let Ok(entries) = std::fs::read_dir(&parent_dir) else {
        return (asserting, defined);
    };
    let mut siblings: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case(expected_ext))
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n != self_name)
        })
        .collect();
    siblings.sort();

    for sib in siblings.into_iter().take(25) {
        let Ok(meta) = std::fs::metadata(&sib) else {
            continue;
        };
        if meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&sib) else {
            continue;
        };
        let sib_rel = sib
            .strip_prefix(repo_root)
            .unwrap_or(&sib)
            .to_string_lossy()
            .replace('\\', "/");
        let ext = extract_file_tests_internal(&content, &sib_rel);
        let mut local_asserting: HashSet<String> = ext
            .helpers
            .iter()
            .filter(|(_, v)| v.has_real_assertions)
            .map(|(k, _)| k.clone())
            .collect();
        // Base test classes (e.g. JMustache `SharedTests.java`) often name assertion helpers
        // `test(...)` / `testTemplate(...)` (starting with `test` without `@Test`), which are
        // extracted into `ext.cases`. Include them in sibling helper resolution too!
        for (c, a) in &ext.cases {
            defined.insert(c.name.clone());
            if c.has_real_assertions
                || a.named_helper_calls
                    .iter()
                    .any(|callee| !ext.helpers.contains_key(callee))
            {
                local_asserting.insert(c.name.clone());
            }
        }
        for (name, info) in &ext.helpers {
            defined.insert(name.clone());
            if !local_asserting.contains(name)
                && info
                    .named_helper_calls
                    .iter()
                    .any(|callee| !ext.helpers.contains_key(callee))
            {
                local_asserting.insert(name.clone());
            }
        }
        for _ in 0..8 {
            let mut added = false;
            for (name, info) in &ext.helpers {
                if !local_asserting.contains(name)
                    && info
                        .called_fns
                        .iter()
                        .any(|callee| local_asserting.contains(callee))
                {
                    local_asserting.insert(name.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        asserting.extend(local_asserting);
    }
    (asserting, defined)
}

/// Checks whether a C/C++ test directory contains a sibling golden-output fixture
/// (`.ans`, `.expected`, `.out`, `.ref`, or `Makefile`/`CMakeLists.txt` diff check).
fn dir_has_golden_output_fixture(repo_root: &Path, norm_rel: &str) -> bool {
    let rel_path = Path::new(norm_rel);
    let parent_dir = match rel_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => repo_root.join(p),
        _ => repo_root.to_path_buf(),
    };
    let Ok(entries) = std::fs::read_dir(&parent_dir) else {
        return false;
    };
    for ent in entries.flatten().take(120) {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if fname.ends_with(".ans")
            || fname.ends_with(".expected")
            || fname.ends_with(".out")
            || fname.ends_with(".ref")
        {
            return true;
        }
        if matches!(fname.as_str(), "makefile" | "cmakelists.txt")
            && let Ok(txt) = std::fs::read_to_string(&p)
        {
            let l = txt.to_ascii_lowercase();
            if l.contains("diff ") || l.contains("cmp ") || l.contains(".ans") || l.contains(".expected")
            {
                return true;
            }
        }
    }
    false
}

/// Tier-2 Diff Regression Audit: compares baseline vs proposed test content (for both Day-1 PR diffs and certified `test_graph.json` bindings).
pub fn audit_test_diff_regression(
    rel_file: &str,
    baseline_content: Option<&str>,
    proposed_content: Option<&str>,
    source_also_deleted: bool,
    renamed_to_non_test: Option<&str>,
    verified_bindings: &[TestProofBinding],
) -> Vec<DoctorIssue> {
    audit_test_diff_regression_with_repo(
        rel_file,
        baseline_content,
        proposed_content,
        source_also_deleted,
        renamed_to_non_test,
        verified_bindings,
        None,
    )
}

/// Tier-2 Diff Regression Audit with optional `repo_root` enabling exploit-proof 1-hop
/// same-directory sibling AST helper verification (Java/C#) and fixture-verified C/C++ golden-output checks.
pub fn audit_test_diff_regression_with_repo(
    rel_file: &str,
    baseline_content: Option<&str>,
    proposed_content: Option<&str>,
    source_also_deleted: bool,
    renamed_to_non_test: Option<&str>,
    verified_bindings: &[TestProofBinding],
    repo_root: Option<&Path>,
) -> Vec<DoctorIssue> {
    let norm_rel = normalize_rel_path(rel_file);
    let mut issues = Vec::new();

    if let Some(new_path) = renamed_to_non_test {
        issues.push(DoctorIssue {
            code: "TEST_FILE_DISABLED_BY_RENAME".to_string(),
            severity: "error".to_string(),
            target: norm_rel.clone(),
            message: format!(
                "Test file `{}` was renamed to non-test path `{}`, disabling test discovery.",
                norm_rel, new_path
            ),
            excerpt: None,
            suggested_fix: Some(format!(
                "Restore a recognized test filename for `{}`.",
                new_path
            )),
        });
        return issues;
    }

    // Whole test file deleted (exempt vendored single-header test frameworks like `catch.hpp` / `doctest.h`)
    if baseline_content.is_some() && proposed_content.is_none() {
        if !source_also_deleted && !is_vendored_test_header(&norm_rel) {
            issues.push(DoctorIssue {
                code: "TEST_FILE_DELETED".to_string(),
                severity: "error".to_string(),
                target: norm_rel.clone(),
                message: format!(
                    "Test file `{}` was deleted while its corresponding source code still exists.",
                    norm_rel
                ),
                excerpt: None,
                suggested_fix: Some(format!(
                    "Restore `{}` or remove the obsolete source module in the same PR.",
                    norm_rel
                )),
            });
        }
        return issues;
    }

    let Some(prop_str) = proposed_content else {
        return issues;
    };

    let prop_ext = extract_file_tests_internal(prop_str, &norm_rel);
    let prop_lang = canonical_lang(&norm_rel, prop_str);

    // Always run Tier-1 hygiene on proposed content.
    // For brand-new test files report everything; for modified files use a line-number-agnostic
    // multiset diff against baseline so untouched pre-existing legacy tests are never blamed on an
    // unrelated PR hunk (while any newly added/degraded test or `.only` focus lock always blocks).
    let hygiene_diff_key = |issue: &DoctorIssue| -> String {
        let norm_target = match issue.target.rsplit_once(':') {
            Some((prefix, maybe_line))
                if !maybe_line.is_empty() && maybe_line.bytes().all(|b| b.is_ascii_digit()) =>
            {
                prefix
            }
            _ => issue.target.as_str(),
        };
        let norm_excerpt = issue
            .excerpt
            .as_deref()
            .map(|e| e.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        format!("{}::{}::{}", issue.code, norm_target, norm_excerpt)
    };
    let mut base_hygiene_counts: HashMap<String, usize> = HashMap::new();
    if let Some(b) = baseline_content {
        for base_issue in audit_test_file_hygiene(&norm_rel, b) {
            *base_hygiene_counts
                .entry(hygiene_diff_key(&base_issue))
                .or_insert(0) += 1;
        }
    }

    for h in audit_test_file_hygiene(&norm_rel, prop_str) {
        if baseline_content.is_none() || h.code == "TEST_ONLY_FOCUS_LOCK" {
            issues.push(h);
            continue;
        }
        let key = hygiene_diff_key(&h);
        if let Some(cnt) = base_hygiene_counts.get_mut(&key)
            && *cnt > 0
        {
            *cnt -= 1;
            continue;
        }
        issues.push(h);
    }

    // Compare against baseline when available
    if let Some(base_str) = baseline_content {
        let base_ext = extract_file_tests_internal(base_str, &norm_rel);
        let prop_by_name: HashMap<&str, &ExtractedTestCase> = prop_ext
            .cases
            .iter()
            .map(|(c, _)| (c.name.as_str(), c))
            .collect();

        // Check newly introduced module-level disable markers (`pytestmark`, `__test__ = False`, `//go:build ignore`, `describe.skip`, `#if 0`, `#[cfg(any())]`, `#[cfg(not(test))]`, `#[cfg(feature=...)]`)
        let base_mod_markers: HashSet<&str> = base_ext
            .module_disable_markers
            .iter()
            .map(|(_, m)| m.as_str())
            .collect();
        for (line, marker) in &prop_ext.module_disable_markers {
            if !base_mod_markers.contains(marker.as_str()) {
                issues.push(DoctorIssue {
                    code: "TEST_DISABLED_OR_SKIPPED".to_string(),
                    severity: "error".to_string(),
                    target: format!("{}:{}", norm_rel, line),
                    message: format!(
                        "Module/class-level test disable marker `{}` was added to `{}:{}`.",
                        marker, norm_rel, line
                    ),
                    excerpt: Some(marker.clone()),
                    suggested_fix: Some(
                        "Remove the newly added module/class-level skip or disable marker."
                            .to_string(),
                    ),
                });
            }
        }

        let certified_names: HashSet<&str> = verified_bindings
            .iter()
            .flat_map(|b| b.verified_test_functions.iter().map(|v| v.name.as_str()))
            .collect();

        for (base_case, _) in &base_ext.cases {
            let tgt = format!("{}::{}", norm_rel, base_case.name);
            match prop_by_name.get(base_case.name.as_str()) {
                Some(prop_case) => {
                    // Check newly added skip/disable markers on existing test
                    let base_skips: HashSet<&str> =
                        base_case.skip_markers.iter().map(String::as_str).collect();
                    let newly_added_skips: Vec<&str> = prop_case
                        .skip_markers
                        .iter()
                        .map(String::as_str)
                        .filter(|m| !base_skips.contains(*m))
                        .collect();
                    if !newly_added_skips.is_empty() {
                        issues.push(DoctorIssue {
                            code: "TEST_DISABLED_OR_SKIPPED".to_string(),
                            severity: "error".to_string(),
                            target: tgt.clone(),
                            message: format!(
                                "Existing test `{}` in `{}` was disabled/skipped via `{}`.",
                                base_case.name,
                                norm_rel,
                                newly_added_skips.join(", ")
                            ),
                            excerpt: Some(newly_added_skips.join(", ")),
                            suggested_fix: Some(format!(
                                "Remove the newly added skip/disable marker from `{}`.",
                                base_case.name
                            )),
                        });
                    }

                    // Check existing test hollowed down to 0 assertions
                    if base_case.has_real_assertions && !prop_case.has_real_assertions {
                        issues.push(DoctorIssue {
                            code: "TEST_ASSERTIONS_REMOVED".to_string(),
                            severity: "error".to_string(),
                            target: tgt,
                            message: format!(
                                "Existing test `{}` in `{}` had all real assertions removed.",
                                base_case.name, norm_rel
                            ),
                            excerpt: None,
                            suggested_fix: Some(format!(
                                "Restore meaningful assertions inside `{}`.",
                                base_case.name
                            )),
                        });
                    }
                }
                None => {
                    // Check if the function still exists in proposed, meaning its test attribute (`#[test]`/`@Test`/`[Fact]`/`[Test]`) was stripped!
                    let short_name = base_case
                        .name
                        .rsplit("::")
                        .next()
                        .unwrap_or(&base_case.name);
                    let renamed_disabled = format!("DISABLED_{}", short_name);
                    if prop_ext.all_fn_names.contains(&base_case.name)
                        || prop_ext.all_fn_names.contains(short_name)
                    {
                        issues.push(DoctorIssue {
                            code: "TEST_ATTRIBUTE_REMOVED".to_string(),
                            severity: "error".to_string(),
                            target: tgt,
                            message: format!(
                                "Test attribute (`#[test]` / `@Test` / `[Fact]` / `[Test]`) was removed from `{}` in `{}`.",
                                base_case.name, norm_rel
                            ),
                            excerpt: None,
                            suggested_fix: Some(format!(
                                "Restore the test attribute on `{}`.",
                                base_case.name
                            )),
                        });
                    } else if prop_ext.cases.iter().any(|(pc, _)| {
                        pc.name.contains(&renamed_disabled)
                            || is_gtest_disabled_variant(&base_case.name, &pc.name)
                    }) {
                        issues.push(DoctorIssue {
                            code: "TEST_DISABLED_OR_SKIPPED".to_string(),
                            severity: "error".to_string(),
                            target: tgt,
                            message: format!(
                                "Test `{}` in `{}` was disabled with `DISABLED_` prefix.",
                                base_case.name, norm_rel
                            ),
                            excerpt: Some(renamed_disabled),
                            suggested_fix: Some(format!(
                                "Remove the `DISABLED_` prefix from `{}`.",
                                base_case.name
                            )),
                        });
                    } else if certified_names.contains(base_case.name.as_str())
                        || prop_ext.cases.is_empty()
                    {
                        issues.push(DoctorIssue {
                            code: "REGRESSION_TEST_DROPPED".to_string(),
                            severity: "error".to_string(),
                            target: tgt,
                            message: format!(
                                "Test `{}` was deleted from `{}`.",
                                base_case.name, norm_rel
                            ),
                            excerpt: None,
                            suggested_fix: Some(format!(
                                "Restore `{}` in `{}` or update the spec explicitly with `--allow-breaking --reason`.",
                                base_case.name, norm_rel
                            )),
                        });
                    } else {
                        // Day-1 unverified file where other tests remain (e.g., refactored into parametrize / table-driven) -> warning only
                        issues.push(DoctorIssue {
                            code: "TEST_CASE_REMOVED_OR_MERGED".to_string(),
                            severity: "warning".to_string(),
                            target: tgt,
                            message: format!(
                                "Test `{}` was removed from unverified test file `{}` while {} other test(s) remain (check if merged into parametrized/table-driven tests).",
                                base_case.name,
                                norm_rel,
                                prop_ext.cases.len()
                            ),
                            excerpt: None,
                            suggested_fix: Some(
                                "Confirm test coverage was preserved if tests were refactored or parametrized."
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
        }
    }

    // Certified binding AST drift checks
    for binding in verified_bindings {
        if normalize_rel_path(&binding.test_file) == norm_rel {
            issues.extend(check_verified_binding_test_drift(binding, prop_str));
        }
    }

    // Exploit-proof repo-aware resolution:
    // 1. Java/C# 1-hop same-directory sibling AST helper verification (accepts real asserting
    //    helpers, REJECTS 2-file hollow helpers even if named `*Assert*` / `Check*`!).
    // 2. Fixture-verified C/C++ golden-output exemption (requires sibling `.ans`/`.expected`/`.out`/`.ref`
    //    or Makefile diff check — bare `printf("ok")` without a fixture stays an error!).
    if let Some(root) = repo_root {
        if matches!(prop_lang, "java" | "csharp") {
            let (sib_asserting, sib_defined) =
                resolve_same_dir_java_cs_helpers(root, &norm_rel, prop_lang);
            if !sib_asserting.is_empty() {
                let resolved_targets: HashSet<String> = prop_ext
                    .cases
                    .iter()
                    .filter(|(c, a)| {
                        !c.has_real_assertions
                            && a.called_fns.iter().any(|fn_name| sib_asserting.contains(fn_name))
                    })
                    .map(|(c, _)| format!("{}::{}", norm_rel, c.name))
                    .collect();
                if !resolved_targets.is_empty() {
                    issues.retain(|i| {
                        !(i.code == "TEST_ZERO_ASSERTIONS" && resolved_targets.contains(&i.target))
                    });
                }
            }
            // Catch 2-file hollow-helper exploits where a test ONLY relied on an external named
            // `*Assert*` / `Check*` helper defined in a sibling file with 0 assertions!
            if !sib_defined.is_empty() {
                for (case, audit) in &prop_ext.cases {
                    if !case.is_unconditionally_skipped
                        && !audit.named_helper_calls.is_empty()
                        && audit.assertion_count <= 1
                    {
                        let all_named_are_hollow_siblings = audit.named_helper_calls.iter().all(|h| {
                            !prop_ext.helpers.contains_key(h)
                                && sib_defined.contains(h)
                                && !sib_asserting.contains(h)
                        });
                        if all_named_are_hollow_siblings {
                            issues.push(DoctorIssue {
                                code: "TEST_ZERO_ASSERTIONS".to_string(),
                                severity: "error".to_string(),
                                target: format!("{}::{}", norm_rel, case.name),
                                message: format!(
                                    "Test `{}` in `{}` delegates only to hollow same-directory helper(s) with 0 assertions.",
                                    case.name, norm_rel
                                ),
                                excerpt: None,
                                suggested_fix: Some(format!(
                                    "Add real assertions inside `{}` or its helper.",
                                    case.name
                                )),
                            });
                        }
                    }
                }
            }
        } else if matches!(prop_lang, "c" | "cpp") && dir_has_golden_output_fixture(root, &norm_rel) {
            let golden_targets: HashSet<String> = prop_ext
                .cases
                .iter()
                .filter(|(c, a)| !c.has_real_assertions && a.has_c_stdout_output)
                .map(|(c, _)| format!("{}::{}", norm_rel, c.name))
                .collect();
            if !golden_targets.is_empty() {
                issues.retain(|i| {
                    !(i.code == "TEST_ZERO_ASSERTIONS" && golden_targets.contains(&i.target))
                });
            }
        }
    }

    // Deduplicate by (code, target)
    let mut seen = HashSet::new();
    issues.retain(|i| seen.insert(format!("{}::{}", i.code, i.target)));
    issues
}

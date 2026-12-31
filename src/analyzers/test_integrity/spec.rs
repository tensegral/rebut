use crate::foundation::text::normalize_rel_path;
use crate::foundation::ts_lang::{
    detect_language_for_ext, infer_brace_ts_language_from_source, node_text,
};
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
pub(super) struct BodyAudit {
    pub assertion_count: usize,
    pub has_real_assertions: bool,
    pub tautologies: Vec<(usize, String)>,
    pub dead_assertions: Vec<(usize, String)>,
    pub swallowed_assertions: Vec<(usize, String)>,
    pub has_debug_assert: bool,
    pub unconditional_skips: Vec<(usize, String)>,
    pub called_fns: HashSet<String>,
    pub named_helper_calls: HashSet<String>,
    pub js_bound_params: HashSet<String>,
    pub js_imports_assert: bool,
    pub has_benchmark_api_call: bool,
}

#[derive(Debug, Default, Clone)]
pub(super) struct HelperAudit {
    pub has_real_assertions: bool,
    pub called_fns: HashSet<String>,
    pub named_helper_calls: HashSet<String>,
}

#[derive(Debug, Default)]
pub(super) struct FileTestExtraction {
    pub cases: Vec<(ExtractedTestCase, BodyAudit)>,
    pub only_calls: Vec<(usize, String)>,
    pub module_disable_markers: Vec<(usize, String)>,
    pub duplicate_test_names: Vec<(usize, String)>,
    pub all_fn_names: HashSet<String>,
    pub helpers: HashMap<String, HelperAudit>,
}

const GENERIC_METHOD_LEAVES: &[&str] = &[
    "run", "new", "build", "exec", "execute", "get", "set", "call", "default", "clone", "into",
    "from", "fmt", "len", "push", "pop", "open", "close", "read", "write", "init",
];

pub(super) fn is_supported_core4_ext_or_empty(rel: &str) -> bool {
    let ext = std::path::Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    ext.is_empty() || crate::foundation::ts_lang::detect_language_for_ext(ext).is_some()
}

pub(super) fn is_generic_method_leaf(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    GENERIC_METHOD_LEAVES.contains(&lower.as_str())
}

pub(super) fn strip_trailing_generics(seg: &str) -> &str {
    let t = seg.trim();
    if let Some(without_gt) = t.strip_suffix('>') {
        let mut depth = 1i32;
        let bytes = without_gt.as_bytes();
        let mut idx = bytes.len();
        while idx > 0 {
            idx -= 1;
            match bytes[idx] {
                b'>' => depth += 1,
                b'<' => {
                    depth -= 1;
                    if depth == 0 {
                        return without_gt[..idx].trim_end_matches(':').trim();
                    }
                }
                _ => {}
            }
        }
    }
    t
}

pub(super) fn chain_root_type_and_leaf(raw_callee: &str) -> Option<String> {
    let trimmed = raw_callee.trim();
    if !trimmed.contains('.') {
        return None;
    }
    let leaf = callee_leaf_name(trimmed);
    if leaf.is_empty() {
        return None;
    }
    let cleaned = trimmed.trim_start_matches('(').trim();
    let cleaned = cleaned.strip_prefix("new ").unwrap_or(cleaned).trim();
    let head = cleaned.split(['.', '(', '{']).next().unwrap_or("").trim();
    let type_seg = head
        .split("::")
        .map(|s| s.split('<').next().unwrap_or(s).trim())
        .find(|s| {
            s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })?;
    if type_seg != leaf {
        Some(format!("{}.{}", type_seg, leaf))
    } else {
        None
    }
}

pub(super) fn callee_leaf_name(raw_callee: &str) -> &str {
    let trimmed = strip_trailing_generics(raw_callee);
    let bytes = trimmed.as_bytes();
    let mut paren_depth = 0i32;
    let mut angle_depth = 0i32;
    let mut in_str: Option<u8> = None;
    let mut last_sep: Option<usize> = None;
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
        match b {
            b'"' | b'`' => in_str = Some(b),
            b'\'' => {
                let is_lifetime = angle_depth > 0
                    && bytes
                        .get(i + 1)
                        .is_some_and(|nb| nb.is_ascii_alphabetic() || *nb == b'_')
                    && bytes.get(i + 2) != Some(&b'\'');
                if !is_lifetime {
                    in_str = Some(b);
                }
            }
            b'(' | b'[' | b'{' => paren_depth += 1,
            b')' | b']' | b'}' => paren_depth = (paren_depth - 1).max(0),
            b'<' if paren_depth == 0 => angle_depth += 1,
            b'>' if paren_depth == 0 => {
                if angle_depth > 0 {
                    angle_depth -= 1;
                } else if i > 0 && bytes[i - 1] == b'-' {
                    last_sep = Some(i + 1);
                }
            }
            b'.' if paren_depth == 0 && angle_depth == 0 => last_sep = Some(i + 1),
            b':' if paren_depth == 0 && angle_depth == 0 => last_sep = Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    let tail = match last_sep {
        Some(pos) if pos <= trimmed.len() => &trimmed[pos..],
        _ => trimmed,
    };
    strip_trailing_generics(tail).trim()
}

pub(super) fn qualified_two_seg_name(raw_callee: &str) -> Option<String> {
    let trimmed = strip_trailing_generics(raw_callee);
    let leaf = callee_leaf_name(trimmed);
    if leaf.is_empty() || !leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    if let Some((lhs, _)) = trimmed.rsplit_once('.') {
        let rec = strip_trailing_generics(lhs)
            .rsplit(['.', ':'])
            .next()
            .unwrap_or("")
            .trim();
        if !rec.is_empty() && rec.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(format!("{}.{}", rec, leaf));
        }
    }
    if let Some((lhs, _)) = trimmed.rsplit_once("::") {
        let rec = strip_trailing_generics(lhs)
            .rsplit("::")
            .next()
            .unwrap_or("")
            .trim();
        if rec.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && rec.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some(format!("{}.{}", rec, leaf));
        }
    }
    None
}

pub(super) fn record_called_fn(raw_callee: &str, audit: &mut BodyAudit) {
    let leaf = callee_leaf_name(raw_callee);
    let is_receiver_call = raw_callee.contains('.') || raw_callee.contains("::");
    if !leaf.is_empty() && !(is_receiver_call && is_generic_method_leaf(leaf)) {
        audit.called_fns.insert(leaf.to_string());
    }
    if let Some(q) = qualified_two_seg_name(raw_callee) {
        audit.called_fns.insert(q);
    }
    if let Some(root_q) = chain_root_type_and_leaf(raw_callee) {
        audit.called_fns.insert(root_q);
    }
}

pub(super) fn record_named_helper_call(raw_callee: &str, audit: &mut BodyAudit) {
    let leaf = callee_leaf_name(raw_callee);
    if !leaf.is_empty() {
        audit.called_fns.insert(leaf.to_string());
        audit.named_helper_calls.insert(leaf.to_string());
    }
    if let Some(q) = qualified_two_seg_name(raw_callee) {
        audit.called_fns.insert(q.clone());
        audit.named_helper_calls.insert(q);
    }
    if let Some(root_q) = chain_root_type_and_leaf(raw_callee) {
        audit.called_fns.insert(root_q.clone());
        audit.named_helper_calls.insert(root_q);
    }
}

pub(super) fn is_dedicated_benchmark_file(norm_rel: &str) -> bool {
    let lower = norm_rel.to_ascii_lowercase();
    let fname = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let stem = Path::new(fname)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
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
        || stem.ends_with("_bench")
        || stem.ends_with("_benchmark")
}

pub(super) fn file_imports_js_assert(content: &str) -> bool {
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

pub(super) fn extract_js_callback_param_names(cb: Node<'_>, src: &[u8]) -> HashSet<String> {
    let mut params = HashSet::new();
    if let Some(single) = cb.child_by_field_name("parameter") {
        let txt = node_text(single, src).trim();
        if !txt.is_empty()
            && txt
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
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
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            {
                params.insert(name.to_string());
            }
        }
    }
    params
}

/// Maps a Core-4 file path (or source snippet when path has no recognized extension) to its canonical language tag.
pub(super) fn canonical_lang(rel_file: &str, content: &str) -> &'static str {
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
            _ => "python",
        };
    }
    infer_brace_ts_language_from_source(content)
}

pub(super) fn normalize_expr_for_eq(text: &str) -> String {
    let mut s = text.trim();
    loop {
        let stripped = s.strip_prefix('(').and_then(|t| t.strip_suffix(')'));
        if let Some(inner) = stripped {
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

pub(super) fn is_always_truthy_literal(node: Node<'_>, src: &[u8], lang: &str) -> bool {
    let k = node.kind();
    let txt = node_text(node, src).trim();
    match k {
        "true" | "boolean_literal" => txt == "true" || txt == "True",
        "integer" | "integer_literal" | "number" | "number_literal" => {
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

pub(super) fn is_always_falsy_literal(node: Node<'_>, src: &[u8]) -> bool {
    let k = node.kind();
    let txt = node_text(node, src).trim();
    match k {
        "false" | "none" | "null" | "undefined" | "boolean_literal" => {
            matches!(txt, "false" | "False" | "None" | "null" | "undefined")
        }
        "integer" | "integer_literal" | "number" | "number_literal" => {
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

pub(super) fn is_constant_literal_node(node: Node<'_>, src: &[u8]) -> bool {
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
            | "string"
            | "string_literal"
            | "char_literal"
    ) || matches!(
        node_text(node, src).trim(),
        "true" | "false" | "True" | "False" | "None" | "null" | "nil"
    )
}

pub(super) fn is_tautological_comparison(node: Node<'_>, src: &[u8], lang: &str) -> bool {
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
            if op_txt == "=="
                && (matches!(lhs.as_str(), "mock.ANY" | "unittest.mock.ANY")
                    || matches!(rhs.as_str(), "mock.ANY" | "unittest.mock.ANY"))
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

pub(super) fn split_top_level_comma_args(s: &str) -> Vec<String> {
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

pub(super) fn is_assert_helper_name(raw_name: &str) -> bool {
    let leaf = callee_leaf_name(raw_name);
    if leaf.is_empty() {
        return false;
    }
    let lower = leaf.to_ascii_lowercase();
    // NEVER match bare `require` globally (CommonJS `require('fs')` in JS/TS is module loading!).
    lower.starts_with("assert_")
        || lower.starts_with("check_")
        || lower.starts_with("verify_")
        || lower.starts_with("expect_")
        || lower == "assert"
        || lower == "expect"
        || lower == "fail"
        || lower == "panic"
        || matches!(
            lower.as_str(),
            "require_eq" | "check_eq" | "expect_eq" | "assertthat"
        )
        || (leaf.starts_with("assert") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Assert") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("check") && leaf.len() > 5 && leaf.as_bytes()[5].is_ascii_uppercase())
        || (leaf.starts_with("Check") && leaf.len() > 5 && leaf.as_bytes()[5].is_ascii_uppercase())
        || (leaf.starts_with("verify") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Verify") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("expect") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
        || (leaf.starts_with("Expect") && leaf.len() > 6 && leaf.as_bytes()[6].is_ascii_uppercase())
}

pub(super) fn is_python_std_unittest_or_mock_assert(func_txt: &str) -> bool {
    let Some((receiver, method)) = func_txt.rsplit_once('.') else {
        return false;
    };
    let rec_leaf = receiver.rsplit('.').next().unwrap_or(receiver).trim();
    if matches!(
        method,
        "assert_called" | "assert_called_once" | "assert_called_with" | "assert_called_once_with"
            | "assert_any_call" | "assert_has_calls" | "assert_not_called" | "assert_awaited"
            | "assert_awaited_once" | "assert_awaited_with" | "assert_awaited_once_with"
            | "assert_any_await" | "assert_has_awaits" | "assert_not_awaited"
    ) {
        return true;
    }
    rec_leaf == "self"
        && matches!(
            method,
            "assertEqual" | "assertNotEqual" | "assertEquals" | "assertNotEquals" | "assertTrue"
                | "assertFalse" | "assertIs" | "assertIsNot" | "assertIsNone" | "assertIsNotNone"
                | "assertIn" | "assertNotIn" | "assertIsInstance" | "assertNotIsInstance"
                | "assertAlmostEqual" | "assertNotAlmostEqual" | "assertAlmostEquals"
                | "assertNotAlmostEquals" | "assertGreater" | "assertGreaterEqual" | "assertLess"
                | "assertLessEqual" | "assertRegex" | "assertNotRegex" | "assertRegexpMatches"
                | "assertNotRegexpMatches" | "assertCountEqual" | "assertItemsEqual"
                | "assertDictEqual" | "assertDictContainsSubset" | "assertListEqual"
                | "assertSetEqual" | "assertSequenceEqual" | "assertTupleEqual"
                | "assertMultiLineEqual" | "assertRaises" | "assertRaisesRegex"
                | "assertRaisesRegexp" | "assertWarns" | "assertWarnsRegex" | "assertLogs"
                | "assertNoLogs" | "assert_"
        )
}

pub(super) fn is_conditional_skip_guard(cond_text: &str) -> bool {
    let lower = cond_text.to_ascii_lowercase();
    const KWS: &[&str] = &[
        "short()", "runtime.goos", "runtime.goarch", "runtime.compiler", "os.name",
        "sys.platform", "sys.version_info", "platform.", "os.getenv", "os.environ",
        "std::env::var", "env::var", "process.env", "process.platform", "which(", "shutil.which",
        "cfg!", "has_", "is_windows", "is_linux", "is_macos", "available", "checkifterminal",
        "isatty", "is_tty", "tinygo", "cuda", "docker",
    ];
    KWS.iter().any(|kw| lower.contains(kw))
}

pub(super) fn is_narrow_resource_skip_except(header: &str) -> bool {
    const ALLOWED: &[&str] = &[
        "FileNotFoundError", "ImportError", "ModuleNotFoundError", "LookupError",
        "OSError", "PermissionError", "ConnectionError", "TimeoutError", "NotImplementedError",
    ];
    header != "except:"
        && !header.contains("AssertionError")
        && !header.starts_with("except Exception")
        && !header.starts_with("except BaseException")
        && ALLOWED.iter().any(|e| header.contains(e))
}

pub(super) fn is_tautological_true_condition(node: Node<'_>, src: &[u8]) -> bool {
    let txt = normalize_expr_for_eq(node_text(node, src));
    if matches!(
        txt.as_str(),
        "True" | "true" | "not False" | "!false" | "not 0" | "not None" | "!null"
            | "1 == 1" | "true == true" | "True == True"
    ) || txt.parse::<i128>().is_ok_and(|n| n != 0)
        || (txt.len() > 2 && ((txt.starts_with('"') && txt.ends_with('"')) || (txt.starts_with('\'') && txt.ends_with('\''))))
    {
        return true;
    }
    if !txt.contains("&&") && !txt.contains("||") && !txt.contains(" and ") && !txt.contains(" or ") && !txt.contains('(') {
        for op in ["==", "<=", ">="] {
            if let Some((l, r)) = txt.split_once(op)
                && !l.trim().is_empty()
                && normalize_expr_for_eq(l) == normalize_expr_for_eq(r)
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_dead_false_condition(node: Node<'_>, src: &[u8]) -> bool {
    let txt = normalize_expr_for_eq(node_text(node, src));
    matches!(
        txt.as_str(),
        "False" | "false" | "0" | "None" | "null" | "not True" | "!true" | "0 == 1" | "1 == 0"
    )
}

pub(super) fn is_statement_terminating(node: Node<'_>, lang: &str) -> bool {
    let k = node.kind();
    match lang {
        "python" => matches!(k, "return_statement" | "raise_statement"),
        "rust" => {
            if k == "return_expression" {
                return true;
            }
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
        _ => matches!(k, "return_statement" | "raise_statement" | "throw_statement"),
    }
}

fn is_defined_in_helper_map(
    callee: &str,
    combined_helpers: &HashMap<String, HelperAudit>,
    aliases: &HashMap<String, String>,
) -> bool {
    if combined_helpers.contains_key(callee) {
        return true;
    }
    if let Some(orig) = aliases.get(callee)
        && combined_helpers.contains_key(orig)
    {
        return true;
    }
    let leaf = callee_leaf_name(callee);
    if leaf != callee {
        if combined_helpers.contains_key(leaf) {
            return true;
        }
        if let Some(orig) = aliases.get(leaf)
            && combined_helpers.contains_key(orig)
        {
            return true;
        }
    }
    false
}

fn callee_matches_asserting(
    callee: &str,
    asserting_helpers: &HashSet<String>,
    aliases: &HashMap<String, String>,
) -> bool {
    if asserting_helpers.contains(callee) {
        return true;
    }
    if let Some(orig) = aliases.get(callee)
        && asserting_helpers.contains(orig)
    {
        return true;
    }
    let leaf = callee_leaf_name(callee);
    if leaf != callee && !is_generic_method_leaf(leaf) {
        if asserting_helpers.contains(leaf) {
            return true;
        }
        if let Some(orig) = aliases.get(leaf)
            && asserting_helpers.contains(orig)
        {
            return true;
        }
    }
    false
}

/// Unified bounded fixpoint propagation across combined `local + repo sibling/imported` helper maps.
pub(super) fn finalize_helper_propagation(
    res: &mut FileTestExtraction,
    extra_helpers: &HashMap<String, HelperAudit>,
    import_aliases: &HashMap<String, String>,
) {
    if res.cases.is_empty() {
        return;
    }
    let mut combined: HashMap<String, HelperAudit> = extra_helpers.clone();
    // Same-file helpers strictly override sibling definitions so a local hollow shadow
    // cannot be masked by an asserting sibling.
    for (k, v) in &res.helpers {
        combined.insert(k.clone(), v.clone());
    }

    let mut asserting_helpers: HashSet<String> = combined
        .iter()
        .filter(|(_, v)| v.has_real_assertions)
        .map(|(k, _)| k.clone())
        .collect();

    for (name, info) in &combined {
        if !asserting_helpers.contains(name)
            && info
                .named_helper_calls
                .iter()
                .any(|callee| !is_defined_in_helper_map(callee, &combined, import_aliases))
        {
            asserting_helpers.insert(name.clone());
        }
    }

    for _ in 0..8 {
        let mut added = false;
        for (name, info) in &combined {
            if !asserting_helpers.contains(name)
                && info
                    .called_fns
                    .iter()
                    .any(|callee| callee_matches_asserting(callee, &asserting_helpers, import_aliases))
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
            let via_local_or_sibling_helper = audit
                .called_fns
                .iter()
                .any(|callee| callee_matches_asserting(callee, &asserting_helpers, import_aliases));
            let via_external_named_helper = audit
                .named_helper_calls
                .iter()
                .any(|callee| !is_defined_in_helper_map(callee, &combined, import_aliases));
            if via_local_or_sibling_helper || via_external_named_helper {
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

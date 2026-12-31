use super::extract_case::{
    analyze_extracted_case, audit_snippet_has_assertions, record_helper_body,
};
use super::extract_js_go::{walk_go_tests, walk_js_ts_tests};
use super::spec::{
    ExtractedTestCase, FileTestExtraction, canonical_lang, file_imports_js_assert,
    finalize_helper_propagation, is_dedicated_benchmark_file, is_generic_method_leaf,
    normalize_expr_for_eq, split_top_level_comma_args,
};
use crate::foundation::text::{is_test_file_path, normalize_line_endings, normalize_rel_path};
use crate::foundation::ts_lang::{node_text, select_ts_language, with_ts_parser};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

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
    if let Some(rest) = norm.strip_prefix("cfg_attr(")
        && let Some((pred, _)) = rest.split_once(",ignore")
    {
        // Only exempt specialized non-default analyzer/sanitizer guards (never true in normal
        // `cargo test`); block `test`, `all()`, `unix`, `linux`, `not(...)`, `feature=...`, etc.
        let is_non_default_analyzer = matches!(
            pred,
            "miri" | "loom" | "fuzzing" | "kani" | "tarpaulin" | "tsan" | "asan" | "msan"
                | "lsan" | "shuttle" | "coverage" | "docsrs"
        );
        if !is_non_default_analyzer {
            return Some("#[cfg_attr(..., ignore)]");
        }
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
        return None;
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

fn walk_python_tests(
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
        if (txt.starts_with("pytestmark") && (txt.contains("skip") || txt.contains("xfail")))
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
                walk_python_tests(ch, src, Some(cname), c_disabled, &c_skips, seen, res);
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
            walk_python_tests(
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
                res.cases.push(analyze_extracted_case(
                    full_name, node, body, src, "python", false, decs, skips, false,
                ));
            } else {
                if let Some(cp) = class_prefix {
                    record_helper_body(
                        &format!("{}.{}", cp, raw_name),
                        fn_node,
                        fn_node.child_by_field_name("body"),
                        src,
                        "python",
                        &mut res.helpers,
                    );
                }
                if class_prefix.is_none() || !is_generic_method_leaf(raw_name) {
                    record_helper_body(
                        raw_name,
                        fn_node,
                        fn_node.child_by_field_name("body"),
                        src,
                        "python",
                        &mut res.helpers,
                    );
                }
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
        if lower.starts_with("test_") || lower == "test" {
            let line = node.start_position().row + 1;
            if !seen.insert(full_name.clone()) {
                res.duplicate_test_names.push((line, full_name.clone()));
            }
            res.cases.push(analyze_extracted_case(
                full_name,
                node,
                node.child_by_field_name("body"),
                src,
                "python",
                false,
                Vec::new(),
                class_skip_markers.to_vec(),
                false,
            ));
        } else {
            if let Some(cp) = class_prefix {
                record_helper_body(
                    &format!("{}.{}", cp, raw_name),
                    node,
                    node.child_by_field_name("body"),
                    src,
                    "python",
                    &mut res.helpers,
                );
            }
            if class_prefix.is_none() || !is_generic_method_leaf(raw_name) {
                record_helper_body(
                    raw_name,
                    node,
                    node.child_by_field_name("body"),
                    src,
                    "python",
                    &mut res.helpers,
                );
            }
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_python_tests(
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

#[allow(clippy::too_many_arguments)]
#[derive(Clone, Copy)]
struct RustWalkScope<'a> {
    is_test_path: bool,
    in_test_scope: bool,
    mod_prefix: Option<&'a str>,
    impl_type: Option<&'a str>,
}

fn walk_rust_tests(
    node: Node<'_>,
    src: &[u8],
    scope: RustWalkScope<'_>,
    inherited_skips: &[String],
    seen: &mut HashSet<String>,
    res: &mut FileTestExtraction,
) {
    let k = node.kind();
    if k == "impl_item" {
        let next_impl = node
            .child_by_field_name("type")
            .map(|n| {
                let t = node_text(n, src).trim();
                let no_gen = t.split('<').next().unwrap_or(t).trim();
                no_gen.rsplit("::").next().unwrap_or(no_gen).trim()
            })
            .filter(|s| !s.is_empty());
        if let Some(body) = node.child_by_field_name("body") {
            let next_scope = RustWalkScope { impl_type: next_impl.or(scope.impl_type), ..scope };
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                walk_rust_tests(ch, src, next_scope, inherited_skips, seen, res);
            }
        }
        return;
    }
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
        let looks_like_test_mod = scope.is_test_path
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
        let next_prefix = match scope.mod_prefix {
            Some(p) if !mname.is_empty() => Some(format!("{}::{}", p, mname)),
            None if !mname.is_empty() => Some(mname.to_string()),
            _ => scope.mod_prefix.map(ToString::to_string),
        };
        if let Some(body) = node.child_by_field_name("body") {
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
            let next_scope = RustWalkScope {
                is_test_path: scope.is_test_path,
                in_test_scope: scope.in_test_scope || looks_like_test_mod,
                mod_prefix: next_prefix.as_deref(),
                impl_type: None,
            };
            let mut c = body.walk();
            for ch in body.named_children(&mut c) {
                if ch.kind() == "inner_attribute_item" {
                    continue;
                }
                walk_rust_tests(ch, src, next_scope, &skips, seen, res);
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
        if let Some(mp) = scope.mod_prefix {
            res.all_fn_names.insert(format!("{}::{}", mp, raw_name));
        }
        let name = if let Some(mp) = scope.mod_prefix {
            format!("{}::{}", mp, raw_name)
        } else {
            raw_name.to_string()
        };
        let is_cfg_test_fn = attrs
            .iter()
            .any(|a| a.contains("cfg(test)") || a.contains("cfg(all(test"));
        if has_test_attr && seen.insert(name.clone()) {
            res.cases.push(analyze_extracted_case(
                name,
                node,
                node.child_by_field_name("body"),
                src,
                "rust",
                !scope.is_test_path,
                attrs,
                skips,
                has_should_panic,
            ));
        } else if !has_test_attr && (scope.in_test_scope || is_cfg_test_fn) {
            if let Some(ty) = scope.impl_type {
                record_helper_body(
                    &format!("{}.{}", ty, raw_name),
                    node,
                    node.child_by_field_name("body"),
                    src,
                    "rust",
                    &mut res.helpers,
                );
                if !is_generic_method_leaf(raw_name) {
                    record_helper_body(
                        raw_name,
                        node,
                        node.child_by_field_name("body"),
                        src,
                        "rust",
                        &mut res.helpers,
                    );
                }
            } else {
                record_helper_body(
                    raw_name,
                    node,
                    node.child_by_field_name("body"),
                    src,
                    "rust",
                    &mut res.helpers,
                );
            }
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_rust_tests(ch, src, scope, inherited_skips, seen, res);
    }
}

pub(super) fn extract_file_tests_raw(content: &str, rel_file: &str) -> FileTestExtraction {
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
        "python" => walk_python_tests(root, src, None, false, &[], &mut seen_names, &mut res),
        "rust" => walk_rust_tests(
            root,
            src,
            RustWalkScope {
                is_test_path,
                in_test_scope: is_test_path,
                mod_prefix: None,
                impl_type: None,
            },
            &[],
            &mut seen_names,
            &mut res,
        ),
        "javascript" | "typescript" | "tsx" => {
            let js_imports_assert = file_imports_js_assert(&norm);
            walk_js_ts_tests(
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
        "go" => walk_go_tests(root, src, &mut seen_names, &mut res),
        _ => {}
    }

    res
}

pub(super) fn extract_file_tests_internal(content: &str, rel_file: &str) -> FileTestExtraction {
    let mut raw = extract_file_tests_raw(content, rel_file);
    finalize_helper_propagation(&mut raw, &HashMap::new(), &HashMap::new());
    raw
}

/// Extracts all test cases from a single Core-4 test file (or inline Rust `#[test]` cases).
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

/// Tree-sitter AST assertion check on a raw test function or file snippet (immune to comments & strings).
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

    let extracted = extract_file_tests_internal(&norm, rel_or_lang);
    if !extracted.cases.is_empty() {
        return extracted.cases.iter().any(|(c, _)| c.has_real_assertions);
    }

    audit_snippet_has_assertions(root, src, lang)
}

pub(crate) fn body_contains_assertions(fn_source: &str) -> bool {
    has_real_assertions_in_snippet(fn_source, "")
}

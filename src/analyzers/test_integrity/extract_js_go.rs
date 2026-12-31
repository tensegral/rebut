use super::extract_case::{
    analyze_extracted_case, analyze_extracted_case_with_ctx, record_helper_body,
};
use super::spec::{
    FileTestExtraction, extract_js_callback_param_names, is_generic_method_leaf,
};
use crate::foundation::ts_lang::node_text;
use std::collections::HashSet;
use tree_sitter::Node;

#[allow(clippy::too_many_arguments)]
fn handle_js_describe_call(
    node: Node<'_>,
    callee: &str,
    line: usize,
    src: &[u8],
    lang: &str,
    js_imports_assert: bool,
    suite_prefix: Option<&str>,
    suite_skips: &[String],
    seen: &mut HashSet<String>,
    res: &mut FileTestExtraction,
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
            walk_js_ts_tests(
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
}

#[allow(clippy::too_many_arguments)]
fn handle_js_test_call(
    node: Node<'_>,
    callee: &str,
    line: usize,
    src: &[u8],
    lang: &str,
    js_imports_assert: bool,
    suite_prefix: Option<&str>,
    suite_skips: &[String],
    seen: &mut HashSet<String>,
    res: &mut FileTestExtraction,
) {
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
    res.cases.push(analyze_extracted_case_with_ctx(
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
    ));
}

#[allow(clippy::too_many_arguments)]
pub(super) fn walk_js_ts_tests(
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
            handle_js_describe_call(
                node,
                callee,
                line,
                src,
                lang,
                js_imports_assert,
                suite_prefix,
                suite_skips,
                seen,
                res,
            );
            return;
        }

        if matches!(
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
        ) {
            handle_js_test_call(
                node,
                callee,
                line,
                src,
                lang,
                js_imports_assert,
                suite_prefix,
                suite_skips,
                seen,
                res,
            );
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
            res.cases.push(analyze_extracted_case_with_ctx(
                raw_name.to_string(),
                node,
                node.child_by_field_name("body"),
                src,
                lang,
                false,
                Vec::new(),
                suite_skips.to_vec(),
                false,
                bound_params,
                js_imports_assert,
            ));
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
                    ) {
                        record_helper_body(
                            node_text(name_node, src).trim(),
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
        if !is_generic_method_leaf(mname) {
            record_helper_body(
                mname,
                node,
                node.child_by_field_name("body"),
                src,
                lang,
                &mut res.helpers,
            );
        }
    }
    let mut c = node.walk();
    for ch in node.named_children(&mut c) {
        walk_js_ts_tests(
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

pub(super) fn walk_go_tests(
    root: Node<'_>,
    src: &[u8],
    seen: &mut HashSet<String>,
    res: &mut FileTestExtraction,
) {
    let mut c = root.walk();
    for ch in root.named_children(&mut c) {
        if ch.kind() == "function_declaration" {
            let raw_name = ch
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            res.all_fn_names.insert(raw_name.to_string());
            if raw_name.starts_with("Test")
                && raw_name != "TestMain"
                && seen.insert(raw_name.to_string())
            {
                let skips: Vec<String> = res
                    .module_disable_markers
                    .iter()
                    .map(|(_, m)| m.clone())
                    .collect();
                res.cases.push(analyze_extracted_case(
                    raw_name.to_string(),
                    ch,
                    ch.child_by_field_name("body"),
                    src,
                    "go",
                    false,
                    Vec::new(),
                    skips,
                    false,
                ));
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
            if !is_generic_method_leaf(raw_name) {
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
}

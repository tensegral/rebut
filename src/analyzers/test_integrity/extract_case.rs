use super::body_audit::walk_body_node;
use super::spec::{BodyAudit, ExtractedTestCase, HelperAudit};
use crate::foundation::text::{normalize_line_endings, normalized_ast_sha256, sha256_hex};
use crate::foundation::ts_lang::node_text;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub(super) fn rust_fn_has_result_try(fn_node: Node<'_>, src: &[u8]) -> bool {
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
    fn_node.child_by_field_name("body").is_some_and(contains_try)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn analyze_extracted_case_with_ctx(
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
pub(super) fn analyze_extracted_case(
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

pub(super) fn record_helper_body(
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

pub(super) fn audit_snippet_has_assertions(root: Node<'_>, src: &[u8], lang: &str) -> bool {
    let mut audit = BodyAudit::default();
    walk_body_node(root, src, lang, false, false, &mut audit);
    audit.has_real_assertions || !audit.named_helper_calls.is_empty()
}

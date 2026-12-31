use super::spec::{
    BodyAudit, is_assert_helper_name, is_conditional_skip_guard, is_dead_false_condition,
    is_narrow_resource_skip_except, is_python_std_unittest_or_mock_assert,
    is_statement_terminating, is_tautological_comparison, is_tautological_true_condition,
    normalize_expr_for_eq, record_called_fn, record_named_helper_call, split_top_level_comma_args,
};

#[derive(Clone, Copy, Default)]
struct WalkFlags {
    dead: bool,
    platform_guard: bool,
    cond_skip: bool,
    in_loop: bool,
}
use crate::foundation::ts_lang::node_text;
use tree_sitter::Node;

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
        if let Some(after) = obj_txt.strip_prefix("expect(") {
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
                    && !args[0].contains('(')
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
        if ch.kind() == "block" && node_text(ch, src).contains("assert") {
            try_has_assert = true;
        }
        if ch.kind() == "except_clause" {
            let clause_txt = node_text(ch, src);
            let is_assertion_handler = clause_txt.contains("AssertionError");
            let header_line = clause_txt.lines().next().unwrap_or("").trim();
            let is_broad_handler = header_line == "except:"
                || header_line.starts_with("except Exception")
                || header_line.starts_with("except BaseException");
            if is_assertion_handler || (is_broad_handler && try_has_assert) {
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
                            audit
                                .swallowed_assertions
                                .push((ch.start_position().row + 1, header_line.to_string()));
                        }
                    }
                }
            }
        }
    }
}

fn audit_python_node(
    node: Node<'_>,
    src: &[u8],
    f: WalkFlags,
    audit: &mut BodyAudit,
) -> bool {
    let k = node.kind();
    if k == "try_statement" {
        check_python_try_swallows_assertion(node, src, audit);
        return false;
    }
    if k == "assert_statement" {
        let line = node.start_position().row + 1;
        let raw = node_text(node, src).trim();
        if f.dead {
            audit.dead_assertions.push((line, raw.to_string()));
            return true;
        }
        let mut cursor = node.walk();
        let first_expr = node.named_children(&mut cursor).next();
        if first_expr.is_some_and(|e| is_tautological_comparison(e, src, "python")) {
            audit.tautologies.push((line, raw.to_string()));
        } else {
            audit.assertion_count += 1;
            audit.has_real_assertions = true;
        }
        return true;
    }
    if k != "call" {
        return false;
    }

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

    let is_python_warning_error_assert =
        if func_txt == "warnings.catch_warnings" || func_txt == "catch_warnings" {
            let compact_args: String = args_txt.chars().filter(|c| !c.is_whitespace()).collect();
            compact_args.contains("action=\"error\"") || compact_args.contains("action='error'")
        } else if matches!(
            func_txt,
            "warnings.simplefilter"
                | "simplefilter"
                | "warnings.filterwarnings"
                | "filterwarnings"
        ) {
            split_top_level_comma_args(args_txt)
                .first()
                .is_some_and(|a| a.trim().trim_matches(['"', '\'']) == "error")
        } else {
            false
        };

    let is_forced_exit0 = (func_txt == "os._exit" || func_txt == "pytest.exit")
        && !f.platform_guard
        && !f.dead
        && split_top_level_comma_args(args_txt).iter().any(|a| {
            let t = a.trim();
            t == "0" || t.ends_with("=0") || t.ends_with("= 0")
        });
    if is_forced_exit0 {
        audit
            .swallowed_assertions
            .push((line, node_text(node, src).trim().to_string()));
        return false;
    }

    if (func_txt == "pytest.skip"
        || func_txt == "pytest.xfail"
        || func_txt == "unittest.SkipTest"
        || func_txt.ends_with(".skipTest"))
        && !f.cond_skip
        && !f.dead
    {
        audit
            .unconditional_skips
            .push((line, node_text(node, src).trim().to_string()));
        return false;
    }

    if is_python_warning_error_assert
        || func_txt.ends_with(".raises")
        || func_txt == "pytest.raises"
        || func_txt == "pytest.fail"
        || func_txt == "pytest.warns"
        || func_txt.ends_with(".assertRaises")
        || func_txt.ends_with(".assertWarns")
        || func_txt.ends_with(".assertLogs")
        || is_python_std_unittest_or_mock_assert(func_txt)
    {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            let args = split_top_level_comma_args(args_txt);
            let leaf = func_txt.rsplit('.').next().unwrap_or(func_txt);
            let is_taut = match leaf {
                "assertTrue" => args
                    .first()
                    .is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "True" | "1")),
                "assertEqual" | "assertEquals" => {
                    args.len() >= 2
                        && !args[0].is_empty()
                        && !args[0].contains('(')
                        && normalize_expr_for_eq(&args[0]) == normalize_expr_for_eq(&args[1])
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
        return true;
    }

    if is_assert_helper_name(func_txt) {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            record_named_helper_call(func_txt, audit);
        }
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            walk_body_node_flags(arg_node, src, "python", f, audit);
        }
        return true;
    }

    if !f.dead {
        if func_txt == "benchmark" || func_txt == "benchmark.pedantic" {
            audit.has_benchmark_api_call = true;
        }
        record_called_fn(func_txt, audit);
    }
    false
}

fn audit_rust_node(
    node: Node<'_>,
    src: &[u8],
    f: WalkFlags,
    audit: &mut BodyAudit,
) -> bool {
    let k = node.kind();
    if k == "macro_invocation" {
        check_rust_macro_invocation(node, src, f.dead, audit);
        return true;
    }
    if k != "call_expression" {
        return false;
    }
    let func_txt = node
        .child_by_field_name("function")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let line = node.start_position().row + 1;
    if (func_txt == "std::process::exit" || func_txt == "process::exit")
        && !f.platform_guard
        && !f.dead
        && node
            .child_by_field_name("arguments")
            .map(|a| node_text(a, src).trim().trim_matches(['(', ')']).trim())
            == Some("0")
    {
        audit
            .swallowed_assertions
            .push((line, node_text(node, src).trim().to_string()));
        return true;
    }
    if func_txt.ends_with("catch_unwind") {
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
        if parent_kind == "expression_statement" || is_underscore_let || is_ok_discard || is_drop_call
        {
            audit
                .swallowed_assertions
                .push((line, parent_txt.to_string()));
        }
        return false;
    }
    if is_assert_helper_name(func_txt) {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            record_named_helper_call(func_txt, audit);
        }
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            walk_body_node_flags(arg_node, src, "rust", f, audit);
        }
        return true;
    }
    if !f.dead {
        if matches!(
            func_txt,
            "b.iter" | "b.iter_custom" | "bencher.iter" | "bencher.iter_custom"
        ) {
            audit.has_benchmark_api_call = true;
        }
        record_called_fn(func_txt, audit);
    }
    false
}

fn audit_js_ts_node(
    node: Node<'_>,
    src: &[u8],
    lang: &str,
    f: WalkFlags,
    audit: &mut BodyAudit,
) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    if check_js_ts_expect_chain(node, src, f.dead, audit) {
        return true;
    }
    let func_txt = node
        .child_by_field_name("function")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let line = node.start_position().row + 1;
    if func_txt == "process.exit"
        && !f.platform_guard
        && !f.dead
        && matches!(
            node.child_by_field_name("arguments")
                .map(|a| node_text(a, src).trim().trim_matches(['(', ')']).trim()),
            Some("0" | "")
        )
    {
        audit
            .swallowed_assertions
            .push((line, node_text(node, src).trim().to_string()));
        return true;
    }
    if matches!(func_txt, "test.skip" | "it.skip" | "test.fixme" | "it.fixme")
        && !f.cond_skip
        && !f.dead
    {
        audit
            .unconditional_skips
            .push((line, node_text(node, src).trim().to_string()));
        return true;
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

    if let Some((recv, prop)) = func_txt.split_once('.')
        && !prop.contains('.')
        && audit.js_bound_params.contains(recv)
    {
        if prop == "pass" {
            let txt = node_text(node, src).trim().to_string();
            if f.dead { audit.dead_assertions.push((line, txt)); } else { audit.tautologies.push((line, txt)); }
            return true;
        }
        if matches!(
            prop,
            "true" | "false" | "is" | "not" | "deepEqual" | "notDeepEqual" | "throws"
                | "throwsAsync" | "notThrows" | "notThrowsAsync" | "truthy" | "falsy"
                | "regex" | "notRegex" | "assert" | "fail" | "like" | "snapshot" | "equal"
                | "strictEqual" | "ok" | "notOk" | "same" | "notSame"
        ) {
            if f.dead {
                audit.dead_assertions.push((line, node_text(node, src).trim().to_string()));
            } else {
                let is_taut = match prop {
                    "true" | "truthy" | "assert" | "ok" => args.first().is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")),
                    "false" | "falsy" | "notOk" => args.first().is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "false" | "0")),
                    "is" | "deepEqual" | "equal" | "strictEqual" | "same" => {
                        args.len() >= 2 && !args[0].is_empty() && !args[0].contains('(') && normalize_expr_for_eq(&args[0]) == normalize_expr_for_eq(&args[1])
                    }
                    _ => false,
                };
                if is_taut { audit.tautologies.push((line, node_text(node, src).trim().to_string())); }
                else { audit.assertion_count += 1; audit.has_real_assertions = true; }
            }
            return true;
        }
    }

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
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            let is_taut = match func_txt {
                "assert" | "ok" => args
                    .first()
                    .is_some_and(|a| matches!(normalize_expr_for_eq(a).as_str(), "true" | "1")),
                "equal" | "strictEqual" | "deepEqual" | "deepStrictEqual" => {
                    args.len() >= 2
                        && !args[0].is_empty()
                        && !args[0].contains('(')
                        && normalize_expr_for_eq(&args[0]) == normalize_expr_for_eq(&args[1])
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
        return true;
    }

    if is_assert_helper_name(func_txt) {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            record_named_helper_call(func_txt, audit);
        }
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            walk_body_node_flags(arg_node, src, lang, f, audit);
        }
        return true;
    }

    if !f.dead {
        record_called_fn(func_txt, audit);
    }
    false
}

fn audit_go_node(
    node: Node<'_>,
    src: &[u8],
    f: WalkFlags,
    audit: &mut BodyAudit,
) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let func_txt = node
        .child_by_field_name("function")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let line = node.start_position().row + 1;
    let leaf = func_txt.rsplit('.').next().unwrap_or(func_txt);
    if func_txt == "os.Exit"
        && !f.platform_guard
        && !f.dead
        && node
            .child_by_field_name("arguments")
            .map(|a| node_text(a, src).trim().trim_matches(['(', ')']).trim())
            == Some("0")
    {
        audit
            .swallowed_assertions
            .push((line, node_text(node, src).trim().to_string()));
        return true;
    }
    if matches!(leaf, "Skip" | "Skipf" | "SkipNow") && !f.cond_skip && !f.dead {
        audit
            .unconditional_skips
            .push((line, node_text(node, src).trim().to_string()));
        return true;
    }
    let is_testify_call = (func_txt.starts_with("assert.") || func_txt.starts_with("require."))
        && leaf != "New"
        && leaf.starts_with(|c: char| c.is_ascii_uppercase());
    let is_testing_t_assert = (func_txt.starts_with("t.") || func_txt.starts_with("tb."))
        && matches!(
            leaf,
            "Fatal" | "Fatalf" | "Fail" | "FailNow" | "Error" | "Errorf"
        );
    let is_go_builtin_assert = is_testify_call
        || is_testing_t_assert
        || func_txt == "poll.WaitOn"
        || (func_txt.starts_with("cmp.") && matches!(leaf, "Diff" | "Equal"));
    if is_go_builtin_assert {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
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
        return true;
    }
    if is_assert_helper_name(func_txt) {
        if f.dead {
            audit
                .dead_assertions
                .push((line, node_text(node, src).trim().to_string()));
        } else {
            record_named_helper_call(func_txt, audit);
        }
        if let Some(arg_node) = node.child_by_field_name("arguments") {
            walk_body_node_flags(arg_node, src, "go", f, audit);
        }
        return true;
    }
    if !f.dead {
        record_called_fn(func_txt, audit);
    }
    false
}

pub(super) fn walk_body_node(
    node: Node<'_>,
    src: &[u8],
    lang: &str,
    in_dead_branch: bool,
    in_conditional_if: bool,
    audit: &mut BodyAudit,
) {
    let f = WalkFlags {
        dead: in_dead_branch,
        platform_guard: in_conditional_if,
        cond_skip: in_conditional_if,
        in_loop: false,
    };
    walk_body_node_flags(node, src, lang, f, audit);
}

fn walk_body_node_flags(node: Node<'_>, src: &[u8], lang: &str, f: WalkFlags, audit: &mut BodyAudit) {
    let k = node.kind();
    if matches!(
        k,
        "comment" | "line_comment" | "block_comment" | "string" | "string_literal"
            | "raw_string_literal" | "interpreted_string_literal"
    ) {
        return;
    }

    if matches!(k, "block" | "statement_block" | "statement_list") {
        let mut cursor = node.walk();
        let mut terminated = false;
        let block_has_goto = lang == "go" && node_text(node, src).contains("goto ");
        for ch in node.named_children(&mut cursor) {
            if matches!(ch.kind(), "comment" | "line_comment" | "block_comment") {
                continue;
            }
            if ch.kind() == "labeled_statement" && block_has_goto {
                terminated = false;
            }
            walk_body_node_flags(ch, src, lang, WalkFlags { dead: f.dead || terminated, ..f }, audit);
            if is_statement_terminating(ch, lang) {
                terminated = true;
            }
        }
        return;
    }

    if matches!(
        k,
        "for_statement" | "for_in_statement" | "for_expression" | "while_statement" | "while_expression" | "loop_expression"
    ) {
        let lf = WalkFlags { in_loop: true, ..f };
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            walk_body_node_flags(ch, src, lang, lf, audit);
        }
        return;
    }

    if matches!(k, "if_statement" | "if_expression" | "elif_clause") {
        let cond_node = node.child_by_field_name("condition");
        let cond_dead = cond_node.is_some_and(|c| is_dead_false_condition(c, src));
        let cond_taut_true = cond_node.is_some_and(|c| is_tautological_true_condition(c, src));
        let cond_is_platform = cond_node.is_some_and(|c| is_conditional_skip_guard(node_text(c, src)));
        let cond_is_runtime = !cond_dead && !cond_taut_true;
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            let is_consequence = node.child_by_field_name("consequence").is_some_and(|c| c.id() == ch.id());
            let is_elif = ch.kind() == "elif_clause";
            let is_else = ch.kind() == "else_clause"
                || node.child_by_field_name("alternative").is_some_and(|a| a.id() == ch.id());
            let cf = if (cond_dead && is_consequence) || (cond_taut_true && is_else) {
                WalkFlags { dead: true, ..f }
            } else if is_elif || !(is_consequence || is_else) {
                f
            } else {
                WalkFlags {
                    dead: f.dead,
                    platform_guard: f.platform_guard || (cond_is_runtime && cond_is_platform),
                    cond_skip: f.cond_skip || (cond_is_runtime && (cond_is_platform || f.in_loop)),
                    in_loop: f.in_loop,
                }
            };
            walk_body_node_flags(ch, src, lang, cf, audit);
        }
        return;
    }

    if lang == "python" && k == "except_clause" {
        let header = node_text(node, src).lines().next().unwrap_or("").trim();
        let cf = WalkFlags { cond_skip: f.cond_skip || is_narrow_resource_skip_except(header), ..f };
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            walk_body_node_flags(ch, src, lang, cf, audit);
        }
        return;
    }

    let handled = match lang {
        "python" => audit_python_node(node, src, f, audit),
        "rust" => audit_rust_node(node, src, f, audit),
        "javascript" | "typescript" | "tsx" => audit_js_ts_node(node, src, lang, f, audit),
        "go" => audit_go_node(node, src, f, audit),
        _ => false,
    };
    if !handled {
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            walk_body_node_flags(ch, src, lang, f, audit);
        }
    }
}

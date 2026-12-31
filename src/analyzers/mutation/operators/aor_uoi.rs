//! Group 5 (AOR — Arithmetic, Bitwise & Self-Assign), Group 6 (UOI — Unary, Boolean & Loop-Safe
//! Control), and the recursive Core-4 AST mutant candidate walker.

use super::guards::{
    find_operator_token_child, is_finite_for_loop, is_labeled_or_valued_jump, is_numeric_val,
    is_python_path_div, is_stream_shift_expr, is_string_literal_node, nearest_breakable_ancestor,
};
use super::ror_lcr::{emit_group1_ror, emit_group2_lcr};
use super::stmt_return::{emit_group3_sbr, emit_group4_return_and_chain};
use super::types::{AstCandidate, GoScopeStats};
use crate::foundation::ts_lang::node_text_str as node_text;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

fn emit_group5_aor(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    if matches!(kind, "binary_expression" | "binary_operator") {
        let is_standalone_py_stmt =
            tag == "python" && node.parent().is_some_and(|p| p.kind() == "expression_statement");
        if !is_standalone_py_stmt
            && let Some(op_node) = find_operator_token_child(
                node,
                src,
                &["+", "-", "*", "/", "//", "**", "%", "&", "|", "^", "<<", ">>"],
            )
        {
            let op = node_text(op_node, src).trim();
            let left = node.child_by_field_name("left").or_else(|| node.named_child(0));
            let right = node
                .child_by_field_name("right")
                .or_else(|| node.named_child(1));
            let has_str = left.is_some_and(is_string_literal_node)
                || right.is_some_and(is_string_literal_node);

            let mut emit_aor = |rep: &str, desc: &str| {
                out.push(AstCandidate {
                    group_priority: 5,
                    line: op_node.start_position().row + 1,
                    start_byte: op_node.start_byte(),
                    end_byte: op_node.end_byte(),
                    replacement: rep.to_string(),
                    desc: desc.to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            };

            match op {
                "+" if !has_str && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                    // KEEP `x + 1`!
                    emit_aor("-", "Add -> Sub");
                }
                "-" if !has_str && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                    // KEEP `x - 1`!
                    emit_aor("+", "Sub -> Add");
                }
                "*" if !has_str
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) =>
                {
                    if tag == "python" {
                        emit_aor("//", "Mult -> FloorDiv");
                    } else {
                        emit_aor("/", "Mult -> Div");
                    }
                }
                "/" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                    if tag == "python" {
                        if !has_str && !is_python_path_div(node, src) {
                            emit_aor("//", "AOR (py_div_swap)");
                            emit_aor("*", "Div -> Mult");
                        }
                    } else {
                        emit_aor("*", "Div -> Mult");
                    }
                }
                "//" if tag == "python"
                    && !has_str
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) =>
                {
                    emit_aor("/", "AOR (py_div_swap)");
                    emit_aor("*", "FloorDiv -> Mult");
                }
                "**" if tag == "python"
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["1"])) =>
                {
                    emit_aor("*", "Pow -> Mult");
                }
                "%" if !has_str
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1"])) =>
                {
                    emit_aor("*", "Mod -> Mult");
                }
                "&" => emit_aor("|", "BitAnd -> BitOr"),
                "|" => emit_aor("&", "BitOr -> BitAnd"),
                "^" => emit_aor("&", "BitXor -> BitAnd"),
                "<<" if !is_stream_shift_expr(node, src)
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
                {
                    emit_aor(">>", "Shl -> Shr");
                }
                ">>" if !is_stream_shift_expr(node, src)
                    && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
                {
                    emit_aor("<<", "Shr -> Shl");
                }
                _ => {}
            }
        }
    }

    // Compound / Self-Assignments (`+=`, `-=`, `*=`, `/=`, `//=`, `|=`, `&=`, `<<=`, `>>=`)
    if matches!(
        kind,
        "augmented_assignment"
            | "augmented_assignment_expression"
            | "compound_assignment_expr"
            | "assignment_expression"
            | "assignment_statement"
    ) && let Some(op_node) = find_operator_token_child(
        node,
        src,
        &["+=", "-=", "*=", "/=", "//=", "|=", "&=", "<<=", ">>="],
    ) {
        let op = node_text(op_node, src).trim();
        let right = node
            .child_by_field_name("right")
            .or_else(|| node.named_child(1));
        let rhs_is_str = right.is_some_and(is_string_literal_node);
        let rust_str_append = tag == "rust"
            && op == "+="
            && (rhs_is_str
                || right.is_some_and(|r| node_text(r, src).trim_start().starts_with('&')));

        let mut emit_aug = |rep: &str, desc: &str| {
            out.push(AstCandidate {
                group_priority: 5,
                line: op_node.start_position().row + 1,
                start_byte: op_node.start_byte(),
                end_byte: op_node.end_byte(),
                replacement: rep.to_string(),
                desc: desc.to_string(),
                persona: "Red2_SideEffectNullifier",
            });
        };

        match op {
            "+=" if !rhs_is_str
                && !rust_str_append
                && !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) =>
            {
                emit_aug("-=", "AugAdd -> AugSub");
                emit_aug("=", "AugAdd -> Assign");
            }
            "-=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                emit_aug("+=", "AugSub -> AugAdd");
                emit_aug("=", "AugSub -> Assign");
            }
            "*=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                if tag == "python" {
                    emit_aug("//=", "AugMult -> AugFloorDiv");
                } else {
                    emit_aug("/=", "AugMult -> AugDiv");
                }
                emit_aug("=", "AugMult -> Assign");
            }
            "/=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                emit_aug("*=", "AugDiv -> AugMult");
            }
            "//=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0", "1", "-1"])) => {
                emit_aug("*=", "AugFloorDiv -> AugMult");
            }
            "|=" => {
                emit_aug("&=", "AugBitOr -> AugBitAnd");
                emit_aug("=", "AugBitOr -> Assign");
            }
            "&=" => {
                emit_aug("|=", "AugBitAnd -> AugBitOr");
                emit_aug("=", "AugBitAnd -> Assign");
            }
            "<<=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                emit_aug(">>=", "AugShl -> AugShr");
            }
            ">>=" if !right.is_some_and(|r| is_numeric_val(r, src, &["0"])) => {
                emit_aug("<<=", "AugShr -> AugShl");
            }
            _ => {}
        }
    }

}

fn emit_group6_uoi(
    node: Node<'_>,
    kind: &str,
    src: &str,
    tag: &str,
    out: &mut Vec<AstCandidate>,
) {
    // 6a. Remove `!` / `not` anywhere; `-x` -> `x` (skip numeric literals)
    if matches!(
        kind,
        "not_operator" | "unary_operator" | "unary_expression" | "prefix_unary_expression"
    ) && let Some(op_node) = find_operator_token_child(node, src, &["!", "not", "-"])
    {
        let op = node_text(op_node, src).trim();
        let operand = node
            .child_by_field_name("argument")
            .or_else(|| node.child_by_field_name("operand"))
            .or_else(|| node.named_child(0));
        if let Some(inner) = operand {
            let inner_txt = node_text(inner, src).trim();
            if matches!(op, "!" | "not") && !inner_txt.is_empty() {
                out.push(AstCandidate {
                    group_priority: 6,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: inner_txt.to_string(),
                    desc: "UOI -> RemoveNot".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            } else if op == "-"
                && !matches!(
                    inner.kind(),
                    "integer"
                        | "float"
                        | "number"
                        | "integer_literal"
                        | "float_literal"
                        | "int_literal"
                        | "number_literal"
                        | "decimal_integer_literal"
                        | "real_literal"
                )
                && !inner_txt.is_empty()
            {
                out.push(AstCandidate {
                    group_priority: 6,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: inner_txt.to_string(),
                    desc: "UOI -> DropNegate".to_string(),
                    persona: "Red1_BoundaryHunter",
                });
            }
        }
    }

    // 6b. Standalone boolean literals `true` <-> `false` (`True` <-> `False`)
    if matches!(kind, "true" | "false" | "boolean_literal") {
        let txt = node_text(node, src).trim();
        let swapped = match txt {
            "True" => Some(("False", "bool: True -> False")),
            "False" => Some(("True", "bool: False -> True")),
            "true" => Some(("false", "bool: true -> false")),
            "false" => Some(("true", "bool: false -> true")),
            _ => None,
        };
        if let Some((rep, desc)) = swapped {
            out.push(AstCandidate {
                group_priority: 6,
                line: node.start_position().row + 1,
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                replacement: rep.to_string(),
                desc: desc.to_string(),
                persona: "Red2_SideEffectNullifier",
            });
        }
    }

    // 6c. Ternary / conditional expression (`c ? a : b` or Python `a if c else b`) -> `a` / `b`
    if matches!(kind, "ternary_expression" | "conditional_expression") {
        let (branch_a, branch_b) = if tag == "python" {
            (node.named_child(0), node.named_child(2))
        } else {
            (
                node.child_by_field_name("consequence")
                    .or_else(|| node.named_child(1)),
                node.child_by_field_name("alternative")
                    .or_else(|| node.named_child(2)),
            )
        };
        if let Some(a) = branch_a {
            let at = node_text(a, src).trim();
            if !at.is_empty() {
                out.push(AstCandidate {
                    group_priority: 6,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: at.to_string(),
                    desc: "Ternary -> ThenBranch".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }
        if let Some(b) = branch_b {
            let bt = node_text(b, src).trim();
            if !bt.is_empty() {
                out.push(AstCandidate {
                    group_priority: 6,
                    line: node.start_position().row + 1,
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement: bt.to_string(),
                    desc: "Ternary -> ElseBranch".to_string(),
                    persona: "Red3_ChaosPoisoner",
                });
            }
        }
    }

    // 6d. Loop-safe `continue` -> `break` and `break` -> `continue` (promoted to priority 3)
    if matches!(kind, "continue_statement" | "continue_expression")
        && !is_labeled_or_valued_jump(node, src, tag)
        && nearest_breakable_ancestor(node).is_some()
    {
        let full = node_text(node, src);
        if let Some(rel) = full.find("continue") {
            out.push(AstCandidate {
                group_priority: 3,
                line: node.start_position().row + 1,
                start_byte: node.start_byte() + rel,
                end_byte: node.start_byte() + rel + "continue".len(),
                replacement: "break".to_string(),
                desc: "Continue -> Break".to_string(),
                persona: "Red3_ChaosPoisoner",
            });
        }
    }
    if matches!(kind, "break_statement" | "break_expression")
        && !is_labeled_or_valued_jump(node, src, tag)
        && let Some(anc) = nearest_breakable_ancestor(node)
        && is_finite_for_loop(anc, src, tag)
    {
        let full = node_text(node, src);
        if let Some(rel) = full.find("break") {
            out.push(AstCandidate {
                group_priority: 3,
                line: node.start_position().row + 1,
                start_byte: node.start_byte() + rel,
                end_byte: node.start_byte() + rel + "break".len(),
                replacement: "continue".to_string(),
                desc: "Break -> Continue".to_string(),
                persona: "Red3_ChaosPoisoner",
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_candidates_from_ast(
    node: Node<'_>,
    root: Node<'_>,
    src: &str,
    tag: &str,
    start_line: usize,
    end_line: usize,
    arid: &HashSet<usize>,
    go_stats_cache: &mut HashMap<usize, GoScopeStats>,
    out: &mut Vec<AstCandidate>,
) {
    if arid.contains(&node.id()) {
        return;
    }

    let node_start_line = node.start_position().row + 1;
    let node_end_line = node.end_position().row + 1;
    if node_end_line < start_line || node_start_line > end_line {
        return;
    }

    let in_range = node_start_line >= start_line && node_start_line <= end_line;
    let kind = node.kind();

    if in_range {
        emit_group1_ror(node, kind, src, tag, out);
        emit_group2_lcr(node, kind, src, tag, out);
        emit_group3_sbr(
            node,
            root,
            kind,
            src,
            tag,
            start_line,
            end_line,
            arid,
            go_stats_cache,
            out,
        );
        emit_group4_return_and_chain(node, root, kind, src, tag, go_stats_cache, out);
        emit_group5_aor(node, kind, src, tag, out);
        emit_group6_uoi(node, kind, src, tag, out);
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        collect_candidates_from_ast(
            ch,
            root,
            src,
            tag,
            start_line,
            end_line,
            arid,
            go_stats_cache,
            out,
        );
    }
}

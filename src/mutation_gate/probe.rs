use super::classify::is_probe_syntax_or_compile_error;
use super::runners::{RunnerPhase, run_test_runner_with_phase};
use super::sandbox::{FileRestoreGuard, MutationSandbox, write_file_replacing};
use crate::config::RunnersConfig;
use crate::models::FunctionSpan;
use std::path::Path;

fn find_fn_ast_node<'a>(
    node: tree_sitter::Node<'a>,
    target_start_1based: usize,
    target_end_1based: usize,
    best: &mut Option<(u8, usize, tree_sitter::Node<'a>)>,
) {
    let kind = node.kind();
    let is_fn_kind = matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "constructor_declaration"
            | "local_function_statement"
            | "arrow_function"
            | "function_expression"
    );
    if is_fn_kind && node.child_by_field_name("body").is_some() {
        let s = node.start_position().row + 1;
        let e = node.end_position().row + 1;
        let span_len = e.saturating_sub(s);
        let rank = if s == target_start_1based && e == target_end_1based {
            Some(0u8)
        } else if s == target_start_1based {
            Some(1u8)
        } else if s <= target_start_1based && e >= target_start_1based {
            Some(2u8)
        } else {
            None
        };
        if let Some(r) = rank {
            let replace = match best {
                None => true,
                Some((br, b_len, _)) => r < *br || (r == *br && span_len < *b_len),
            };
            if replace {
                *best = Some((r, span_len, node));
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_fn_ast_node(child, target_start_1based, target_end_1based, best);
    }
}

fn line_indent_at_byte(src: &str, byte_idx: usize) -> &str {
    let clamped = byte_idx.min(src.len());
    let line_start = src[..clamped].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_tail = &src[line_start..];
    let ws_len = line_tail
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    &line_tail[..ws_len]
}

fn is_python_docstring_stmt(node: tree_sitter::Node<'_>, src: &str) -> bool {
    if node.kind() != "expression_statement" {
        return false;
    }
    if let Some(child) = node.named_child(0)
        && child.kind() == "string"
    {
        return true;
    }
    let txt = src
        .get(node.start_byte()..node.end_byte())
        .unwrap_or("")
        .trim_start();
    txt.starts_with("\"\"\"")
        || txt.starts_with("'''")
        || txt.starts_with('"')
        || txt.starts_with('\'')
}

pub(crate) fn build_entry_trap_source(
    src_content: &str,
    rel_path: &str,
    lang: &str,
    fn_span: &FunctionSpan,
) -> Option<(String, &'static str)> {
    let (ts_lang, grammar_tag) = crate::ts_parser::select_ts_language(rel_path, lang)?;
    let tree = crate::ts_parser::with_ts_parser(&ts_lang, |parser| {
        parser.parse(src_content, None)
    })??;

    let mut best = None;
    find_fn_ast_node(tree.root_node(), fn_span.start, fn_span.end, &mut best);
    let (_, _, fn_node) = best?;
    let body = fn_node.child_by_field_name("body")?;

    let mut out = src_content.to_string();
    if grammar_tag == "python" {
        if body.start_position().row == fn_node.start_position().row {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_s = body.start_byte().min(src_content.len());
            let body_e = body.end_byte().min(src_content.len());
            let orig_body = src_content.get(body_s..body_e)?.trim_start();
            let replacement = format!(
                "\n{}    raise RuntimeError(\"__REBUT_PROBE__\")\n{}    {}",
                def_indent, def_indent, orig_body
            );
            out.replace_range(body_s..body_e, &replacement);
            return Some((out, grammar_tag));
        }

        let mut cursor = body.walk();
        let named: Vec<tree_sitter::Node<'_>> = body.named_children(&mut cursor).collect();
        let mut first_non_doc = None;
        let mut last_doc = None;
        for child in named {
            if first_non_doc.is_none() && is_python_docstring_stmt(child, src_content) {
                last_doc = Some(child);
                continue;
            }
            if first_non_doc.is_none() {
                first_non_doc = Some(child);
                break;
            }
        }

        if let Some(stmt) = first_non_doc {
            let ins_byte = stmt.start_byte().min(src_content.len());
            let line_start = src_content[..ins_byte]
                .rfind('\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            let prefix_on_line = &src_content[line_start..ins_byte];
            if prefix_on_line.bytes().all(|b| b == b' ' || b == b'\t') {
                let insertion = format!(
                    "raise RuntimeError(\"__REBUT_PROBE__\")\n{}",
                    prefix_on_line
                );
                out.insert_str(ins_byte, &insertion);
            } else {
                let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
                let body_indent = format!("{}    ", def_indent);
                let insertion = format!(
                    "\n{}raise RuntimeError(\"__REBUT_PROBE__\")\n{}",
                    body_indent, body_indent
                );
                out.insert_str(ins_byte, &insertion);
            }
            return Some((out, grammar_tag));
        } else if let Some(doc) = last_doc {
            let doc_end = doc.end_byte().min(src_content.len());
            let indent = line_indent_at_byte(src_content, doc.start_byte());
            out.insert_str(
                doc_end,
                &format!("\n{}raise RuntimeError(\"__REBUT_PROBE__\")", indent),
            );
            return Some((out, grammar_tag));
        } else {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_end = body.end_byte().min(src_content.len());
            out.insert_str(
                body_end,
                &format!("\n{}    raise RuntimeError(\"__REBUT_PROBE__\")", def_indent),
            );
            return Some((out, grammar_tag));
        }
    }

    if matches!(grammar_tag, "javascript" | "typescript" | "tsx")
        && body.kind() != "statement_block"
    {
        let bs = body.start_byte().min(src_content.len());
        let be = body.end_byte().min(src_content.len());
        out.replace_range(bs..be, "{ throw new Error(\"__REBUT_PROBE__\"); }");
        return Some((out, grammar_tag));
    }

    let body_text = src_content.get(body.start_byte()..body.end_byte())?;
    if !body_text.starts_with('{') {
        return None;
    }

    let mut ins_byte = (body.start_byte() + 1).min(src_content.len());
    if grammar_tag == "java" && fn_node.kind() == "constructor_declaration" {
        let mut cursor = body.walk();
        if let Some(first_child) = body.named_children(&mut cursor).next()
            && first_child.kind() == "explicit_constructor_invocation"
        {
            ins_byte = first_child.end_byte().min(src_content.len());
        }
    }

    let probe_stmt = match grammar_tag {
        "javascript" | "typescript" | "tsx" => " if (true) { throw new Error(\"__REBUT_PROBE__\"); }",
        "rust" => " if true { panic!(\"__REBUT_PROBE__\"); }",
        "go" => " if true { panic(\"__REBUT_PROBE__\") }",
        "java" => " if (true) { throw new RuntimeException(\"__REBUT_PROBE__\"); }",
        "csharp" => " if (true) { throw new System.Exception(\"__REBUT_PROBE__\"); }",
        "c" | "cpp" => " if (1) { abort(); }",
        _ => return None,
    };

    out.insert_str(ins_byte, probe_stmt);

    if grammar_tag == "c"
        && !src_content.contains("<stdlib.h>")
        && !src_content.contains("<cstdlib>")
    {
        out.insert_str(0, "#include <stdlib.h>\n");
    } else if grammar_tag == "cpp"
        && !src_content.contains("<cstdlib>")
        && !src_content.contains("<stdlib.h>")
    {
        out.insert_str(0, "#include <cstdlib>\n");
    }

    Some((out, grammar_tag))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_runtime_entry_trap_probe_with_sandbox(
    sandbox: Option<&MutationSandbox>,
    repo_path: &Path,
    resolved_source: &str,
    lang: &str,
    src_content: &str,
    fn_span: &FunctionSpan,
    test_target: &str,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    baseline_ms: u64,
) -> Result<bool, String> {
    let Some((probe_source, grammar_tag)) =
        build_entry_trap_source(src_content, resolved_source, lang, fn_span)
    else {
        return Ok(false);
    };

    let probe_timeout_ms = baseline_ms
        .saturating_mul(runners_cfg.timeout_multiplier)
        .clamp(runners_cfg.min_timeout_ms, runners_cfg.max_timeout_ms);

    let (probe_passed, _probe_code, probe_output) = if let Some(sb) = sandbox {
        sb.overwrite_rel(resolved_source, &probe_source)?;
        let res = run_test_runner_with_phase(
            sb.path(),
            repo_path,
            test_target,
            pytest_args,
            runners_cfg,
            Some(probe_timeout_ms),
            RunnerPhase::Probe,
            Some(sb),
        );
        sb.restore_rel(resolved_source, src_content)?;
        res
    } else {
        let abs_src = repo_path.join(resolved_source);
        let _restore_guard = FileRestoreGuard::new(abs_src.clone(), src_content.to_string());
        write_file_replacing(&abs_src, &probe_source)?;
        run_test_runner_with_phase(
            repo_path,
            repo_path,
            test_target,
            pytest_args,
            runners_cfg,
            Some(probe_timeout_ms),
            RunnerPhase::Probe,
            None,
        )
    };

    Ok(!probe_passed && !is_probe_syntax_or_compile_error(grammar_tag, &probe_output))
}

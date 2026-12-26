use super::classify::is_probe_syntax_or_compile_error;
use super::runners::{RunnerPhase, run_test_runner_with_phase};
use super::sandbox::{FileRestoreGuard, MutationSandbox, write_file_replacing};
use crate::config::RunnersConfig;
use crate::models::FunctionSpan;
use std::path::Path;

const PYTHON_PROBE_STMT: &str = "__import__(\"sys\").stderr.write(\"__REBUT_PROBE__\\n\"); __import__(\"sys\").stderr.flush(); raise RuntimeError(\"__REBUT_PROBE__\")";
const TS_BLOCK_PROBE_STMT: &str = " if (Date.now() >= 0) { (globalThis as any)?.console?.error?.(\"__REBUT_PROBE__\"); throw new Error(\"__REBUT_PROBE__\"); }";
const TS_ARROW_PROBE_BLOCK: &str = "{ (globalThis as any)?.console?.error?.(\"__REBUT_PROBE__\"); throw new Error(\"__REBUT_PROBE__\"); }";
const JS_BLOCK_PROBE_STMT: &str = " if (Date.now() >= 0) { globalThis?.console?.error?.(\"__REBUT_PROBE__\"); throw new Error(\"__REBUT_PROBE__\"); }";
const JS_ARROW_PROBE_BLOCK: &str = "{ globalThis?.console?.error?.(\"__REBUT_PROBE__\"); throw new Error(\"__REBUT_PROBE__\"); }";
const RUST_STD_PROBE_STMT: &str =
    " if true { eprintln!(\"__REBUT_PROBE__\"); panic!(\"__REBUT_PROBE__\"); }";
const RUST_NO_STD_PROBE_STMT: &str = " if true { panic!(\"__REBUT_PROBE__\"); }";
const GO_PROBE_STMT: &str = " if true { println(\"__REBUT_PROBE__\"); panic(\"__REBUT_PROBE__\") }";
const JAVA_PROBE_STMT: &str = " if (true) { System.err.println(\"__REBUT_PROBE__\"); throw new RuntimeException(\"__REBUT_PROBE__\"); }";
const CSHARP_BLOCK_PROBE_STMT: &str = " if (System.String.Empty.Length == 0) { System.Console.Error.WriteLine(\"__REBUT_PROBE__\"); throw new System.Exception(\"__REBUT_PROBE__\"); }";
const CSHARP_ARROW_PROBE_BLOCK: &str = " { System.Console.Error.WriteLine(\"__REBUT_PROBE__\"); throw new System.Exception(\"__REBUT_PROBE__\"); }";
const C_CPP_PROBE_STMT: &str =
    " if (1) { fputs(\"__REBUT_PROBE__\\n\", stderr); fflush(stderr); abort(); }";

fn find_arrow_expression_clause<'a>(
    node: tree_sitter::Node<'a>,
) -> Option<tree_sitter::Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .find(|c| c.kind() == "arrow_expression_clause")
}

fn node_has_probeable_body(node: tree_sitter::Node<'_>) -> bool {
    node.child_by_field_name("body").is_some() || find_arrow_expression_clause(node).is_some()
}

pub(crate) fn find_fn_ast_node<'a>(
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
    if is_fn_kind && node_has_probeable_body(node) {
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

pub(crate) fn is_rust_const_fn(fn_node: tree_sitter::Node<'_>, src_content: &str) -> bool {
    if fn_node.kind() != "function_item" {
        return false;
    }
    let mut cursor = fn_node.walk();
    for child in fn_node.children(&mut cursor) {
        if child.kind() == "function_modifiers" {
            let mods = src_content
                .get(child.start_byte()..child.end_byte())
                .unwrap_or("");
            if mods.split_whitespace().any(|tok| tok == "const") {
                return true;
            }
        }
    }
    if let Some(body) = fn_node.child_by_field_name("body") {
        let header = src_content
            .get(fn_node.start_byte()..body.start_byte())
            .unwrap_or("");
        if let Some(fn_pos) = header.find("fn ") {
            let before_fn = &header[..fn_pos];
            if before_fn.split_whitespace().any(|tok| tok == "const") {
                return true;
            }
        }
    }
    false
}

pub(crate) fn is_rust_no_std(src_content: &str) -> bool {
    src_content.contains("#![no_std]")
        || (src_content.contains("#![cfg_attr(") && src_content.contains("no_std"))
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

/// Finds a safe byte offset to inject C/C++ `#include <stdio.h>` / `#include <stdlib.h>`
/// strictly AFTER `#pragma once`, include-guard `#ifndef ... #define ...`, and precompiled
/// headers (`"pch.h"` / `"stdafx.h"`).
pub fn find_c_cpp_include_insert_offset(src: &str) -> usize {
    let mut offset = 0usize;
    let mut insert_at = 0usize;
    let mut in_block_comment = false;
    let mut pending_ifndef_guard = false;

    for raw_line in src.split_inclusive('\n') {
        let line_end = offset + raw_line.len();
        let trimmed = raw_line.trim();

        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            offset = line_end;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            offset = line_end;
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            offset = line_end;
            continue;
        }
        if pending_ifndef_guard {
            if trimmed.starts_with("#define ") || trimmed.starts_with("#define\t") {
                insert_at = line_end;
                pending_ifndef_guard = false;
                offset = line_end;
                continue;
            } else {
                pending_ifndef_guard = false;
            }
        }
        if trimmed == "#pragma once" || trimmed.starts_with("#pragma once ") {
            insert_at = line_end;
            offset = line_end;
            continue;
        }
        if trimmed.starts_with("#ifndef ") || trimmed.starts_with("#if !defined") {
            pending_ifndef_guard = true;
            offset = line_end;
            continue;
        }
        if trimmed.starts_with("#include ") {
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("\"pch.h\"")
                || lower.contains("\"stdafx.h\"")
                || lower.contains("/pch.h\"")
                || lower.contains("/stdafx.h\"")
            {
                insert_at = line_end;
                offset = line_end;
                continue;
            }
        }
        break;
    }

    insert_at.min(src.len())
}

/// Evaluates whether a runtime entry-trap probe confirmed target execution.
///
/// Passes iff the test run failed (not passed), did NOT time out (`code != 124`),
/// AND either emitted the `__REBUT_PROBE__` sentinel or failed with a non-compile,
/// non-`E0080` runtime error.
pub fn evaluate_entry_trap_verdict(
    grammar_tag: &str,
    probe_passed: bool,
    probe_code: i32,
    probe_output: &str,
) -> bool {
    !probe_passed
        && probe_code != 124
        && (probe_output.contains("__REBUT_PROBE__")
            || (!is_probe_syntax_or_compile_error(grammar_tag, probe_output)
                && !probe_output.contains("E0080")))
}

/// Builds a compile-safe entry-trap probe source for `fn_span` across all 9 languages.
/// Returns `None` for static-fallback targets (Rust `const fn`, bodyless traits/interfaces,
/// or unsupported grammars).
pub fn build_entry_trap_source(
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

    // Rust `const fn` cannot panic with eprintln!/runtime probes reliably at const-eval -> static fallback.
    if grammar_tag == "rust" && is_rust_const_fn(fn_node, src_content) {
        return None;
    }

    // C# expression-bodied method (`public int Foo(int x) => x + 1;`)
    if grammar_tag == "csharp" {
        let arrow_opt = fn_node
            .child_by_field_name("body")
            .filter(|b| b.kind() == "arrow_expression_clause")
            .or_else(|| find_arrow_expression_clause(fn_node));
        if let Some(arrow) = arrow_opt {
            let start = arrow.start_byte().min(src_content.len());
            let mut end = arrow.end_byte().min(src_content.len());
            // Consume the trailing semicolon of the expression-bodied method declaration if present.
            if let Some(tail) = src_content.get(end..) {
                let trimmed_ws = tail.len() - tail.trim_start().len();
                if tail[trimmed_ws..].starts_with(';') {
                    end = (end + trimmed_ws + 1).min(src_content.len());
                }
            }
            let mut out = src_content.to_string();
            out.replace_range(start..end, CSHARP_ARROW_PROBE_BLOCK);
            return Some((out, grammar_tag));
        }
    }

    let body = fn_node.child_by_field_name("body")?;
    let mut out = src_content.to_string();

    if grammar_tag == "python" {
        if body.start_position().row == fn_node.start_position().row {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_s = body.start_byte().min(src_content.len());
            let body_e = body.end_byte().min(src_content.len());
            let orig_body = src_content.get(body_s..body_e)?.trim_start();
            let replacement = format!(
                "\n{}    {}\n{}    {}",
                def_indent, PYTHON_PROBE_STMT, def_indent, orig_body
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
                let insertion = format!("{}\n{}", PYTHON_PROBE_STMT, prefix_on_line);
                out.insert_str(ins_byte, &insertion);
            } else {
                let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
                let body_indent = format!("{}    ", def_indent);
                let insertion = format!("\n{}{}\n{}", body_indent, PYTHON_PROBE_STMT, body_indent);
                out.insert_str(ins_byte, &insertion);
            }
            return Some((out, grammar_tag));
        } else if let Some(doc) = last_doc {
            let doc_end = doc.end_byte().min(src_content.len());
            let indent = line_indent_at_byte(src_content, doc.start_byte());
            out.insert_str(doc_end, &format!("\n{}{}", indent, PYTHON_PROBE_STMT));
            return Some((out, grammar_tag));
        } else {
            let def_indent = line_indent_at_byte(src_content, fn_node.start_byte());
            let body_end = body.end_byte().min(src_content.len());
            out.insert_str(
                body_end,
                &format!("\n{}    {}", def_indent, PYTHON_PROBE_STMT),
            );
            return Some((out, grammar_tag));
        }
    }

    // JS/TS expression-bodied arrow function (`const f = (x) => x * 2`)
    if matches!(grammar_tag, "javascript" | "typescript" | "tsx")
        && body.kind() != "statement_block"
    {
        let bs = body.start_byte().min(src_content.len());
        let be = body.end_byte().min(src_content.len());
        let arrow_probe = if grammar_tag == "javascript" {
            JS_ARROW_PROBE_BLOCK
        } else {
            TS_ARROW_PROBE_BLOCK
        };
        out.replace_range(bs..be, arrow_probe);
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
        "javascript" => JS_BLOCK_PROBE_STMT,
        "typescript" | "tsx" => TS_BLOCK_PROBE_STMT,
        "rust" => {
            if is_rust_no_std(src_content) {
                RUST_NO_STD_PROBE_STMT
            } else {
                RUST_STD_PROBE_STMT
            }
        }
        "go" => GO_PROBE_STMT,
        "java" => JAVA_PROBE_STMT,
        "csharp" => CSHARP_BLOCK_PROBE_STMT,
        "c" | "cpp" => C_CPP_PROBE_STMT,
        _ => return None,
    };

    out.insert_str(ins_byte, probe_stmt);

    if matches!(grammar_tag, "c" | "cpp") {
        let mut includes = String::new();
        if !src_content.contains("<stdio.h>") && !src_content.contains("<cstdio>") {
            includes.push_str("#include <stdio.h>\n");
        }
        if !src_content.contains("<stdlib.h>") && !src_content.contains("<cstdlib>") {
            includes.push_str("#include <stdlib.h>\n");
        }
        if !includes.is_empty() {
            let inc_off = find_c_cpp_include_insert_offset(src_content);
            out.insert_str(inc_off, &includes);
        }
    }

    Some((out, grammar_tag))
}

pub(crate) fn effective_min_timeout_for_lang(lang: &str, runners_cfg: &RunnersConfig) -> u64 {
    let compiled_floor = match lang {
        "rust" => 45_000,
        "go" | "java" | "csharp" | "c" | "cpp" => 25_000,
        _ => 0,
    };
    runners_cfg
        .min_timeout_ms
        .max(compiled_floor)
        .min(runners_cfg.max_timeout_ms)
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

    let min_timeout_ms = effective_min_timeout_for_lang(lang, runners_cfg);
    let probe_timeout_ms = baseline_ms
        .saturating_mul(runners_cfg.timeout_multiplier)
        .clamp(min_timeout_ms, runners_cfg.max_timeout_ms);

    struct SandboxRestoreGuard<'a> {
        sb: &'a MutationSandbox,
        rel: &'a str,
        orig: &'a str,
        armed: bool,
    }
    impl Drop for SandboxRestoreGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = self.sb.restore_rel(self.rel, self.orig);
            }
        }
    }

    let (probe_passed, probe_code, probe_output) = if let Some(sb) = sandbox {
        sb.overwrite_rel(resolved_source, &probe_source)?;
        let mut restore_guard = SandboxRestoreGuard {
            sb,
            rel: resolved_source,
            orig: src_content,
            armed: true,
        };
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
        restore_guard.armed = false;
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

    if probe_code == 124 {
        return Err(format!(
            "ENTRY_TRAP_TIMEOUT: Entry-trap probe exceeded {}ms (increase [runners].max_timeout_ms in rebut.toml if incremental compilation or test execution is slow).",
            probe_timeout_ms
        ));
    }

    Ok(evaluate_entry_trap_verdict(
        grammar_tag,
        probe_passed,
        probe_code,
        &probe_output,
    ))
}

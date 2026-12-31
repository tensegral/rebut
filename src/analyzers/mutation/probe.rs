//! Core-4 Runtime Entry-Trap Probe builder & structured executor (`ROADMAP.md` §1.1 step 4d).
//!
//! Zero Tier-2 built-in probes (`java`/`csharp`/`c`/`cpp` return `None` cleanly).

pub(crate) use super::ast_util::{find_fn_ast_node, is_rust_const_fn, is_rust_no_std};
use super::ast_util::parse_core4_tree;
use super::classify::is_probe_syntax_or_compile_error;
use super::runners::{
    ProtocolStatus, RUNNER_SPAWN_ERROR_EXIT_CODE, RunnerPhase, run_test_runner_structured,
};
use super::sandbox::{FileRestoreGuard, MutationSandbox, write_file_replacing};
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::FunctionSpan;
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

/// Evaluates whether a native Core-4 runtime entry-trap probe confirmed target execution.
pub fn evaluate_entry_trap_verdict(
    grammar_tag: &str,
    probe_passed: bool,
    probe_code: i32,
    probe_output: &str,
) -> bool {
    !probe_passed
        && probe_code != 124
        && probe_code != RUNNER_SPAWN_ERROR_EXIT_CODE
        && (probe_output.contains("__REBUT_PROBE__")
            || (!is_probe_syntax_or_compile_error(grammar_tag, probe_output)
                && !probe_output.contains("E0080")))
}

/// Builds a compile-safe entry-trap probe source for `fn_span` across Core-4 languages
/// (`python`, `javascript`, `typescript`, `tsx`, `rust`, `go`).
/// Returns `None` for Rust `const fn`, bodyless traits/interfaces, or non-Core-4 languages.
pub fn build_entry_trap_source(
    src_content: &str,
    rel_path: &str,
    lang: &str,
    fn_span: &FunctionSpan,
) -> Option<(String, &'static str)> {
    let (tree, grammar_tag) = parse_core4_tree(src_content, rel_path, lang)?;
    let mut best = None;
    find_fn_ast_node(tree.root_node(), fn_span.start, fn_span.end, &mut best);
    let (_, _, fn_node) = best?;

    if grammar_tag == "rust" && is_rust_const_fn(fn_node, src_content) {
        return None;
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

    let ins_byte = (body.start_byte() + 1).min(src_content.len());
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
        _ => return None,
    };

    out.insert_str(ins_byte, probe_stmt);
    Some((out, grammar_tag))
}

pub(crate) fn effective_min_timeout_for_lang(lang: &str, runners_cfg: &RunnersConfig) -> u64 {
    let compiled_floor = match lang {
        "rust" => 45_000,
        "go" => 25_000,
        _ => 0,
    };
    runners_cfg
        .min_timeout_ms
        .max(compiled_floor)
        .min(runners_cfg.max_timeout_ms)
}

/// Runs the entry-trap probe inside `sandbox` (zero bytes modified in `repo_path`),
/// failing closed on Protocol v1 `InfraError` / `CompileError` and native spawn/timeout errors.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_runtime_entry_trap_probe_with_sandbox(
    sandbox: Option<&MutationSandbox>,
    repo_path: &Path,
    safe_source_rel: &str,
    lang: &str,
    src_content: &str,
    fn_span: &FunctionSpan,
    test_target: &str,
    pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    baseline_ms: u64,
) -> Result<bool, String> {
    let Some((probe_source, grammar_tag)) =
        build_entry_trap_source(src_content, safe_source_rel, lang, fn_span)
    else {
        return Ok(false);
    };
    let effective_min_ms = effective_min_timeout_for_lang(lang, runners_cfg);
    let probe_timeout_ms = baseline_ms
        .saturating_mul(runners_cfg.timeout_multiplier)
        .clamp(effective_min_ms, runners_cfg.max_timeout_ms);

    let res = if let Some(sb) = sandbox {
        sb.overwrite_rel(safe_source_rel, &probe_source)?;
        let out = run_test_runner_structured(
            sb.path(),
            repo_path,
            test_target,
            Some(safe_source_rel),
            Some(&fn_span.name),
            None,
            pytest_args,
            runners_cfg,
            Some(probe_timeout_ms),
            RunnerPhase::Probe,
            Some(sb),
        );
        sb.restore_rel(safe_source_rel, src_content)?;
        out
    } else {
        let abs_src = repo_path.join(safe_source_rel);
        let _guard = FileRestoreGuard::new(abs_src.clone(), src_content.to_string());
        write_file_replacing(&abs_src, &probe_source)?;
        run_test_runner_structured(
            repo_path,
            repo_path,
            test_target,
            Some(safe_source_rel),
            Some(&fn_span.name),
            None,
            pytest_args,
            runners_cfg,
            Some(probe_timeout_ms),
            RunnerPhase::Probe,
            None,
        )
    };

    match res.protocol_status {
        Some(ProtocolStatus::InfraError) => {
            Err(format!("PROTOCOL_PROBE_INFRA_ERROR: {}", res.output))
        }
        Some(ProtocolStatus::CompileError) => {
            Err(format!("PROTOCOL_PROBE_COMPILE_ERROR: {}", res.output))
        }
        Some(ProtocolStatus::Passed) => Ok(false),
        Some(ProtocolStatus::Failed) => Ok(true),
        None => {
            if res.exit_code == RUNNER_SPAWN_ERROR_EXIT_CODE {
                return Err(format!("PROBE_SPAWN_ERROR: {}", res.output));
            }
            if res.exit_code == 124 {
                return Err(format!(
                    "ENTRY_TRAP_TIMEOUT: Entry-trap probe timed out after {}ms",
                    probe_timeout_ms
                ));
            }
            Ok(evaluate_entry_trap_verdict(
                grammar_tag,
                res.passed,
                res.exit_code,
                &res.output,
            ))
        }
    }
}

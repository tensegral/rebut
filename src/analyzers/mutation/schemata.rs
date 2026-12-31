//! Compile-once Rust function-body mutant schemata (`REBUT_MUTANT_ID` `OnceLock`).

use super::ast_util::{find_fn_ast_node, is_rust_const_fn, is_rust_no_std, parse_core4_tree};
use crate::foundation::types::{FunctionSpan, MutantSpec};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub(crate) struct RustSchemataArm {
    pub mutant_id: usize,
    pub spec_idx: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct RustSchemataPlan {
    pub schemata_source: String,
    pub arms: Vec<RustSchemataArm>,
    pub includes_probe: bool,
}

fn has_rpit_return_type(fn_node: tree_sitter::Node<'_>) -> bool {
    fn contains_abstract_type(node: tree_sitter::Node<'_>) -> bool {
        if node.kind() == "abstract_type" {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if contains_abstract_type(child) {
                return true;
            }
        }
        false
    }

    fn_node
        .child_by_field_name("return_type")
        .is_some_and(contains_abstract_type)
}

fn body_has_disqualifying_rust_nodes(body: tree_sitter::Node<'_>, src: &str) -> bool {
    fn walk(node: tree_sitter::Node<'_>, src: &str) -> bool {
        match node.kind() {
            "inner_attribute_item" | "macro_definition" => return true,
            "attribute_item" => {
                let text = src.get(node.start_byte()..node.end_byte()).unwrap_or("");
                if text.contains("no_mangle") || text.contains("export_name") {
                    return true;
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if walk(child, src) {
                return true;
            }
        }
        false
    }

    walk(body, src)
}

fn crate_is_no_std(original_code: &str, sandbox_root: &Path, safe_source_rel: &str) -> bool {
    if is_rust_no_std(original_code) {
        return true;
    }
    let file_abs = sandbox_root.join(safe_source_rel);
    let mut cur = file_abs.parent();
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() {
            for entry in ["src/lib.rs", "src/main.rs"] {
                if let Ok(root_src) = fs::read_to_string(dir.join(entry))
                    && is_rust_no_std(&root_src)
                {
                    return true;
                }
            }
            break;
        }
        if dir == sandbox_root || !dir.starts_with(sandbox_root) {
            break;
        }
        cur = dir.parent();
    }
    false
}

/// Builds a compile-once Rust function-body mutant schemata guarded by `OnceLock<usize>`
/// reading `REBUT_MUTANT_ID`.
pub(crate) fn build_rust_function_schemata(
    original_code: &str,
    safe_source_rel: &str,
    sandbox_root: &Path,
    matched_fn: &FunctionSpan,
    specs: &[MutantSpec],
    include_probe: bool,
) -> Option<RustSchemataPlan> {
    if specs.is_empty() {
        return None;
    }
    if std::env::var("REBUT_DISABLE_RUST_SCHEMATA")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return None;
    }
    if crate_is_no_std(original_code, sandbox_root, safe_source_rel) {
        return None;
    }

    let (tree, _) = parse_core4_tree(original_code, safe_source_rel, "rust")?;
    let mut best = None;
    find_fn_ast_node(tree.root_node(), matched_fn.start, matched_fn.end, &mut best);
    let (_, _, fn_node) = best?;
    if fn_node.kind() != "function_item" {
        return None;
    }
    if is_rust_const_fn(fn_node, original_code) || has_rpit_return_type(fn_node) {
        return None;
    }
    let body = fn_node.child_by_field_name("body")?;
    if body.kind() != "block" || body_has_disqualifying_rust_nodes(body, original_code) {
        return None;
    }

    let body_start = body.start_byte();
    let body_end = body.end_byte();
    if body_end < body_start + 2
        || original_code.as_bytes().get(body_start) != Some(&b'{')
        || original_code.as_bytes().get(body_end - 1) != Some(&b'}')
        || !original_code.is_char_boundary(body_start + 1)
        || !original_code.is_char_boundary(body_end - 1)
    {
        return None;
    }

    let prefix = &original_code[..body_start + 1];
    let suffix = &original_code[body_end - 1..];
    let orig_inner = &original_code[body_start + 1..body_end - 1];

    let mut arms = Vec::with_capacity(specs.len());
    let mut arm_bodies: Vec<(usize, &str)> = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.iter().enumerate() {
        let mut_inner = spec
            .mutated_source
            .strip_prefix(prefix)?
            .strip_suffix(suffix)?;
        let mutant_id = idx + 1;
        arms.push(RustSchemataArm {
            mutant_id,
            spec_idx: idx,
        });
        arm_bodies.push((mutant_id, mut_inner));
    }

    let mut out = String::with_capacity(original_code.len() + orig_inner.len() * (arms.len() + 2));
    out.push_str(prefix);
    out.push_str(
        "\n    static __REBUT_MID_CELL: ::std::sync::OnceLock<usize> = ::std::sync::OnceLock::new();\n\
         \x20   let __rebut_mid: usize = *__REBUT_MID_CELL.get_or_init(|| {\n\
         \x20       ::std::env::var(\"REBUT_MUTANT_ID\")\n\
         \x20           .ok()\n\
         \x20           .and_then(|s| {\n\
         \x20               if s == \"probe\" {\n\
         \x20                   ::std::option::Option::Some(usize::MAX)\n\
         \x20               } else {\n\
         \x20                   s.parse::<usize>().ok()\n\
         \x20               }\n\
         \x20           })\n\
         \x20           .unwrap_or(0)\n\
         \x20   });\n\
         \x20   match __rebut_mid {\n\
         \x20       0 => {\n",
    );
    out.push_str(orig_inner);
    out.push_str("\n        }\n");
    if include_probe {
        out.push_str(
            "        usize::MAX => { ::std::eprintln!(\"__REBUT_PROBE__\"); ::std::panic!(\"__REBUT_PROBE__\") }\n",
        );
    }
    for (mid, mut_inner) in arm_bodies {
        out.push_str(&format!("        {} => {{\n", mid));
        out.push_str(mut_inner);
        out.push_str("\n        }\n");
    }
    out.push_str("        _ => ::std::unreachable!(\"invalid REBUT_MUTANT_ID\"),\n    }\n");
    out.push_str(suffix);

    Some(RustSchemataPlan {
        schemata_source: out,
        arms,
        includes_probe: include_probe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::ast_index::parse_source_content;
    use crate::analyzers::mutation::operators::collect_mutants_for_target_with_context;
    use tempfile::tempdir;

    fn make_plan(src: &str, fn_name: &str, include_probe: bool) -> Option<RustSchemataPlan> {
        let tmp = tempdir().unwrap();
        let parsed = parse_source_content(src, "src/lib.rs", "rust");
        let f = parsed
            .functions
            .iter()
            .find(|f| f.name == fn_name)
            .cloned()
            .expect("function span");
        let specs = collect_mutants_for_target_with_context(
            src,
            Some("src/lib.rs"),
            Some("rust"),
            f.start,
            f.end,
            8,
        );
        build_rust_function_schemata(src, "src/lib.rs", tmp.path(), &f, &specs, include_probe)
    }

    #[test]
    fn test_schemata_builds_normal_and_async_fn_with_comment_isolation() {
        let src = "pub fn compute(a: i32, b: i32) -> i32 {\n    a + b // trailing comment\n}\n";
        let plan = make_plan(src, "compute", true).expect("schemata plan");
        assert!(!plan.arms.is_empty());
        assert!(plan.includes_probe);
        assert!(plan.schemata_source.contains("OnceLock<usize>"));
        assert!(plan.schemata_source.contains("0 => {\n"));
        assert!(plan.schemata_source.contains("usize::MAX =>"));
        assert!(!plan.schemata_source.contains("#[allow("));
    }
}

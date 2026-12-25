use super::probe::{find_fn_ast_node, is_rust_const_fn, is_rust_no_std};
use crate::models::{FunctionSpan, MutantSpec};
use crate::ts_parser::{select_ts_language, with_ts_parser};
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
///
/// Returns `None` whenever the target function is ineligible (`const fn`, `#![no_std]`,
/// RPIT `-> impl Trait`, inner `#![...]` attributes, `macro_rules!`, or any candidate mutant
/// editing outside the target function body), allowing callers to fall back seamlessly to the
/// sequential per-mutant compiler path with zero regression risk.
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

    let (ts_lang, _) = select_ts_language(safe_source_rel, "rust")?;
    let tree = with_ts_parser(&ts_lang, |parser| parser.parse(original_code, None))??;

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
    use crate::ast_graph::parse_source_content;
    use crate::mutation_gate::MicroMutationGate;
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
        let specs = MicroMutationGate::collect_mutants_for_target_with_context(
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
        assert!(
            !plan.schemata_source.contains("// trailing comment}"),
            "Trailing line comment must be newline-isolated from closing brace"
        );
        assert!(plan.schemata_source.contains("// trailing comment\n"));

        let async_src = "pub async fn fetch_sum(a: i32, b: i32) -> i32 {\n    if a > b { a + b } else { a - b }\n}\n";
        let async_plan = make_plan(async_src, "fetch_sum", false).expect("async schemata");
        assert!(!async_plan.includes_probe);
        assert!(!async_plan.schemata_source.contains("usize::MAX =>"));
    }

    #[test]
    fn test_schemata_rejects_const_rpit_no_std_and_inner_attr() {
        let const_src = "pub const fn add_c(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
        assert!(make_plan(const_src, "add_c", true).is_none());

        let rpit_src = "pub fn iter_vals(n: i32) -> Result<impl Iterator<Item = i32>, ()> {\n    if n > 0 { Ok(0..n) } else { Err(()) }\n}\n";
        assert!(make_plan(rpit_src, "iter_vals", true).is_none());

        let inner_attr_src = "pub fn with_attr(a: i32, b: i32) -> i32 {\n    #![allow(dead_code)]\n    a + b\n}\n";
        assert!(make_plan(inner_attr_src, "with_attr", true).is_none());

        // Submodule inside a `#![no_std]` crate (root `src/lib.rs` declares `#![no_std]`)
        let tmp = tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"nostd_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        fs::write(tmp.path().join("src/lib.rs"), "#![no_std]\npub mod math;\n").unwrap();
        let sub_src = "pub fn add_sub(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
        fs::write(tmp.path().join("src/math.rs"), sub_src).unwrap();
        let parsed = parse_source_content(sub_src, "src/math.rs", "rust");
        let f = parsed.functions.first().cloned().unwrap();
        let specs = MicroMutationGate::collect_mutants_for_target_with_context(
            sub_src,
            Some("src/math.rs"),
            Some("rust"),
            f.start,
            f.end,
            4,
        );
        assert!(
            build_rust_function_schemata(sub_src, "src/math.rs", tmp.path(), &f, &specs, true)
                .is_none(),
            "Submodule of a #![no_std] crate must be disqualified"
        );

        // macro_rules!, #[no_mangle], and out-of-body edit must all return None
        let macro_src = "pub fn with_mac(a: i32, b: i32) -> i32 {\n    macro_rules! m { () => { 1 }; }\n    a + b + m!()\n}\n";
        assert!(make_plan(macro_src, "with_mac", true).is_none());

        let nomangle_src = "pub fn with_nm(a: i32, b: i32) -> i32 {\n    #[no_mangle]\n    fn inner() {}\n    a + b\n}\n";
        assert!(make_plan(nomangle_src, "with_nm", true).is_none());

        let normal_src = "pub fn ok_fn(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
        let p_norm = parse_source_content(normal_src, "src/lib.rs", "rust");
        let f_norm = p_norm.functions.first().cloned().unwrap();
        let bad_spec = vec![MutantSpec {
            mutant_id: 1,
            persona: "test".to_string(),
            line: 1,
            mutation: "outside".to_string(),
            original_line: "pub fn ok_fn".to_string(),
            mutated_line: "fn ok_fn".to_string(),
            mutated_source: "fn ok_fn(a: i32, b: i32) -> i32 {\n    a + b\n}\n".to_string(),
        }];
        assert!(
            build_rust_function_schemata(normal_src, "src/lib.rs", tmp.path(), &f_norm, &bad_spec, false)
                .is_none(),
            "Out-of-body spec edit must return None"
        );
    }
}

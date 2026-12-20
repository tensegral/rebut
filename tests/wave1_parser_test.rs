use rebut::ts_parser::{
    build_ast_masked_byte_flags, extract_brace_docstring, parse_file_with_treesitter,
    select_ts_language, with_ts_parser,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tree_sitter::{Point, Range};

#[test]
fn test_extension_recognition_for_cjs_mts_cts_cxx() {
    // Path-based detection (case-insensitive)
    for (path, expected_tag) in [
        ("src/config.cjs", "javascript"),
        ("src/CONFIG.CJS", "javascript"),
        ("src/esm_mod.mts", "typescript"),
        ("src/ESM_MOD.MTS", "typescript"),
        ("src/cjs_mod.cts", "typescript"),
        ("src/CJS_MOD.CTS", "typescript"),
        ("native/engine.cxx", "cpp"),
        ("native/ENGINE.CXX", "cpp"),
    ] {
        let (_, tag) = select_ts_language(path, "")
            .unwrap_or_else(|| panic!("expected language match for path {path}"));
        assert_eq!(tag, expected_tag, "wrong tag for path {path}");
    }

    // Hint-based detection when path has no recognized extension
    for (hint, expected_tag) in [
        ("cjs", "javascript"),
        ("mts", "typescript"),
        ("cts", "typescript"),
        ("cxx", "cpp"),
    ] {
        let (_, tag) = select_ts_language("virtual_snippet", hint)
            .unwrap_or_else(|| panic!("expected language match for hint {hint}"));
        assert_eq!(tag, expected_tag, "wrong tag for hint {hint}");
    }
}

#[test]
fn test_parse_cjs_mts_cts_cxx_sources() {
    let cjs_src = r#"const helper = require("./helper");

/**
 * Computes discounted total.
 */
function calcDiscount(price) {
    return helper.round(price * 0.9);
}

module.exports = { calcDiscount };
"#;
    let parsed_cjs =
        parse_file_with_treesitter(cjs_src, "pkg/pricing.cjs", "javascript").expect("parse .cjs");
    let cjs_fn = parsed_cjs
        .functions
        .iter()
        .find(|f| f.name == "calcDiscount")
        .expect("calcDiscount in .cjs");
    assert_eq!(cjs_fn.docstring, "Computes discounted total.");
    assert!(
        cjs_fn.calls.iter().any(|c| c.contains("round")),
        "expected helper.round call, got {:?}",
        cjs_fn.calls
    );

    let mts_src = r#"export interface Metric {
    name: string;
    value: number;
}

/// Formats an ESM metric.
export function formatMetric(metric: Metric): string {
    return renderLabel(metric.name);
}
"#;
    let parsed_mts =
        parse_file_with_treesitter(mts_src, "pkg/metrics.mts", "typescript").expect("parse .mts");
    assert!(parsed_mts.classes.contains(&"Metric".to_string()));
    let mts_fn = parsed_mts
        .functions
        .iter()
        .find(|f| f.name == "formatMetric")
        .expect("formatMetric in .mts");
    assert_eq!(mts_fn.docstring, "Formats an ESM metric.");
    assert!(mts_fn.calls.contains(&"renderLabel".to_string()));

    let cts_src = r#"export class TokenStore {
    /** Reads a cached token. */
    readToken(key: string): string {
        return lookup(key);
    }
}
"#;
    let parsed_cts =
        parse_file_with_treesitter(cts_src, "pkg/tokens.cts", "typescript").expect("parse .cts");
    assert!(parsed_cts.classes.contains(&"TokenStore".to_string()));
    let cts_fn = parsed_cts
        .functions
        .iter()
        .find(|f| f.name == "TokenStore.readToken")
        .expect("TokenStore.readToken in .cts");
    assert_eq!(cts_fn.docstring, "Reads a cached token.");
    assert!(cts_fn.calls.contains(&"lookup".to_string()));

    let cxx_src = r#"#include <vector>

class Engine {
public:
    /// Runs a simulation tick.
    [[nodiscard]]
    int step(int dt) {
        return integrate(dt);
    }
};
"#;
    let parsed_cxx =
        parse_file_with_treesitter(cxx_src, "native/engine.cxx", "cpp").expect("parse .cxx");
    assert!(parsed_cxx.classes.contains(&"Engine".to_string()));
    let cxx_fn = parsed_cxx
        .functions
        .iter()
        .find(|f| f.name == "Engine.step")
        .expect("Engine.step in .cxx");
    assert_eq!(cxx_fn.docstring, "Runs a simulation tick.");
    assert!(cxx_fn.calls.contains(&"integrate".to_string()));

    // Verify AST byte masking works on all four extensions as well
    for (src, path, needle) in [
        (cjs_src, "pkg/pricing.cjs", "price * 0.9"),
        (mts_src, "pkg/metrics.mts", "renderLabel"),
        (cts_src, "pkg/tokens.cts", "lookup(key)"),
        (cxx_src, "native/engine.cxx", "integrate(dt)"),
    ] {
        let flags = build_ast_masked_byte_flags(src, Some(path), None)
            .unwrap_or_else(|| panic!("mask flags for {path}"));
        assert_eq!(flags.len(), src.len());
        let idx = src.find(needle).expect("needle present");
        assert!(
            !flags[idx],
            "executable token `{needle}` in {path} should not be masked"
        );
    }
}

#[test]
fn test_with_ts_parser_reuses_cleanly_across_languages_on_same_thread() {
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "a.py",
            "python",
            "def add(a, b):\n    return a + b\n",
            "module",
        ),
        (
            "a.rs",
            "rust",
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
            "source_file",
        ),
        (
            "a.go",
            "go",
            "package math\nfunc Add(a int, b int) int { return a + b }\n",
            "source_file",
        ),
        (
            "a.mts",
            "typescript",
            "export function add(a: number, b: number): number { return a + b; }\n",
            "program",
        ),
        (
            "a.tsx",
            "tsx",
            "export const View = () => <div>ok</div>;\n",
            "program",
        ),
        (
            "a.cjs",
            "javascript",
            "function add(a, b) { return a + b; }\n",
            "program",
        ),
        (
            "a.c",
            "c",
            "int add(int a, int b) { return a + b; }\n",
            "translation_unit",
        ),
        (
            "a.cxx",
            "cpp",
            "int add(int a, int b) { return a + b; }\n",
            "translation_unit",
        ),
        (
            "A.java",
            "java",
            "class A { int add(int a, int b) { return a + b; } }\n",
            "program",
        ),
        (
            "A.cs",
            "csharp",
            "class A { int Add(int a, int b) { return a + b; } }\n",
            "compilation_unit",
        ),
    ];

    // Run 3 full interleaved passes on the same thread to guarantee no stale language/parser state
    for pass in 0..3 {
        for &(path, hint, src, expected_root) in cases {
            let (lang, _) = select_ts_language(path, hint).expect("language");
            let tree = with_ts_parser(&lang, |parser| parser.parse(src, None))
                .flatten()
                .unwrap_or_else(|| panic!("parse failed on pass {pass} for {path}"));
            let root = tree.root_node();
            assert_eq!(
                root.kind(),
                expected_root,
                "unexpected root kind on pass {pass} for {path}"
            );
            assert!(
                !root.has_error(),
                "unexpected syntax error on pass {pass} for {path}: {}",
                root.to_sexp()
            );
        }
    }
}

#[test]
fn test_with_ts_parser_resets_included_ranges_after_normal_and_panic_exits() {
    let (py_lang, _) = select_ts_language("a.py", "python").expect("python");
    let (rs_lang, _) = select_ts_language("a.rs", "rust").expect("rust");

    // 1. Mutate parser included ranges in one call, then confirm next call parses full source
    let py_src = "x = 1\ndef second_fn():\n    return 42\n";
    let restricted = Range {
        start_byte: 0,
        end_byte: 5,
        start_point: Point { row: 0, column: 0 },
        end_point: Point { row: 0, column: 5 },
    };
    let clipped_tree = with_ts_parser(&py_lang, |parser| {
        parser
            .set_included_ranges(&[restricted])
            .expect("set restricted range");
        parser.parse(py_src, None)
    })
    .flatten()
    .expect("clipped parse");
    assert_eq!(clipped_tree.root_node().end_byte(), 5);

    let full_rs = "pub fn alpha() -> i32 { 1 }\npub fn beta() -> i32 { 2 }\n";
    let full_tree = with_ts_parser(&rs_lang, |parser| parser.parse(full_rs, None))
        .flatten()
        .expect("full rust parse after restricted python parse");
    assert!(!full_tree.root_node().has_error());
    assert_eq!(full_tree.root_node().named_child_count(), 2);

    // 2. Panic inside closure after setting restricted range; next call must still start clean
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _ = with_ts_parser(&py_lang, |parser| {
            parser
                .set_included_ranges(&[restricted])
                .expect("set restricted range before panic");
            panic!("simulated closure panic");
        });
    }));
    assert!(panicked.is_err());

    let recovered = with_ts_parser(&rs_lang, |parser| parser.parse(full_rs, None))
        .flatten()
        .expect("parse after panic recovery");
    assert!(!recovered.root_node().has_error());
    assert_eq!(recovered.root_node().named_child_count(), 2);
}

#[test]
fn test_with_ts_parser_handles_reentrancy_and_parallel_threads() {
    let (rs_lang, _) = select_ts_language("outer.rs", "rust").expect("rust");
    let (py_lang, _) = select_ts_language("inner.py", "python").expect("python");

    // Re-entrant call on the same thread must not panic on RefCell borrow
    let (outer_ok, inner_ok) = with_ts_parser(&rs_lang, |outer_parser| {
        let inner = with_ts_parser(&py_lang, |inner_parser| {
            inner_parser
                .parse("def inner():\n    return 1\n", None)
                .is_some_and(|t| !t.root_node().has_error())
        })
        .unwrap_or(false);
        let outer = outer_parser
            .parse("fn outer() -> i32 { 1 }\n", None)
            .is_some_and(|t| !t.root_node().has_error());
        (outer, inner)
    })
    .expect("reentrant with_ts_parser");
    assert!(outer_ok);
    assert!(inner_ok);

    // Parallel threads each get their own isolated thread-local parser
    let handles: Vec<_> = (0..4)
        .map(|idx| {
            std::thread::spawn(move || {
                for _ in 0..10 {
                    let parsed_ts = parse_file_with_treesitter(
                        "export function run(n: number): number { return n + 1; }\n",
                        "mod.mts",
                        "typescript",
                    )
                    .expect("parallel mts parse");
                    assert_eq!(parsed_ts.functions.len(), 1);
                    let parsed_cxx = parse_file_with_treesitter(
                        "int compute(int x) { return x * 2; }\n",
                        &format!("unit_{idx}.cxx"),
                        "cpp",
                    )
                    .expect("parallel cxx parse");
                    assert_eq!(parsed_cxx.functions.len(), 1);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread completed cleanly");
    }
}

#[test]
fn test_extract_brace_docstring_behavior_and_edge_cases() {
    let fixtures: &[(&str, Vec<&str>, usize, &str)] = &[
        (
            "rust_doc_with_multiline_attr",
            vec![
                "/// Computes checksum.",
                "/// Uses SHA-256.",
                "#[allow(",
                "    clippy::too_many_arguments,",
                "    dead_code",
                ")]",
                "#[inline]",
                "pub fn checksum() {}",
            ],
            7,
            "Computes checksum. Uses SHA-256.",
        ),
        (
            "csharp_xml_summary_with_attr",
            vec![
                "/// <summary>",
                "/// Fetches user profile.",
                "/// </summary>",
                "[HttpGet]",
                "public User GetUser() {}",
            ],
            4,
            "Fetches user profile.",
        ),
        (
            "jsdoc_with_decorator",
            vec![
                "/**",
                " * Validates incoming payload.",
                " * Rejects negative totals.",
                " */",
                "@Validate()",
                "validate(input: Payload) {}",
            ],
            5,
            "Validates incoming payload. Rejects negative totals.",
        ),
        (
            "cpp_single_line_block_with_nodiscard",
            vec![
                "/* Fast matrix multiply */",
                "[[nodiscard]]",
                "int mul(int a, int b) {}",
            ],
            2,
            "Fast matrix multiply",
        ),
        (
            "module_bang_and_slash_comments",
            vec!["//! Inner doc", "// Regular note", "fn helper() {}"],
            2,
            "Inner doc Regular note",
        ),
        ("sig_at_line_zero", vec!["fn top() {}"], 0, ""),
        (
            "blank_line_breaks_docstring",
            vec!["/// Detached comment", "", "fn detached() {}"],
            2,
            "",
        ),
        (
            "code_line_stops_multiline_attr_scan",
            vec![
                "/// Previous item doc",
                "const ARR: [i32; 1] = [1];",
                "fn next_fn() {}",
            ],
            2,
            "",
        ),
    ];

    for (name, lines, idx, expected) in fixtures {
        let doc = extract_brace_docstring(lines, *idx);
        assert_eq!(
            doc, *expected,
            "unexpected extracted docstring for fixture `{name}`"
        );
    }
}

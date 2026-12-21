use rebut::models::FunctionSpan;
use rebut::mutation_gate::{
    MicroMutationGate, build_entry_trap_source, evaluate_entry_trap_verdict,
    find_c_cpp_include_insert_offset,
};
use std::fs;
use tempfile::tempdir;

fn make_span(name: &str, start: usize, end: usize, src: &str, lang: &str) -> FunctionSpan {
    FunctionSpan {
        function_id: format!("FUNC:{}", name),
        name: name.to_string(),
        start,
        end,
        signature: name.to_string(),
        docstring: String::new(),
        source: src.to_string(),
        language: lang.to_string(),
        calls: Vec::new(),
        uses: Vec::new(),
    }
}

#[test]
fn test_w3_2_entry_trap_snippets_all_9_languages_and_edge_cases() {
    // 1. Python (zero `import sys` needed)
    let py = "def calc(x: int) -> int:\n    return x + 1\n";
    let (py_out, py_tag) =
        build_entry_trap_source(py, "src/a.py", "python", &make_span("calc", 1, 2, py, "python"))
            .unwrap();
    assert_eq!(py_tag, "python");
    assert!(py_out.contains("__import__(\"sys\").stderr.write(\"__REBUT_PROBE__\\n\")"));
    assert!(py_out.contains("__import__(\"sys\").stderr.flush()"));
    assert!(py_out.contains("raise RuntimeError(\"__REBUT_PROBE__\")"));

    // 2. TypeScript (Date.now() >= 0 avoids TS7027; globalThis as any avoids @types/node)
    let ts = "export function fee(x: number): number {\n  return x * 2;\n}\n";
    let (ts_out, ts_tag) = build_entry_trap_source(
        ts,
        "src/fee.ts",
        "typescript",
        &make_span("fee", 1, 3, ts, "typescript"),
    )
    .unwrap();
    assert_eq!(ts_tag, "typescript");
    assert!(ts_out.contains("if (Date.now() >= 0)"));
    assert!(ts_out.contains("(globalThis as any)?.console?.error?.(\"__REBUT_PROBE__\")"));

    // 3. JavaScript (omits `as any`)
    let js = "export function fee(x) {\n  return x * 2;\n}\n";
    let (js_out, js_tag) = build_entry_trap_source(
        js,
        "src/fee.js",
        "javascript",
        &make_span("fee", 1, 3, js, "javascript"),
    )
    .unwrap();
    assert_eq!(js_tag, "javascript");
    assert!(js_out.contains("if (Date.now() >= 0)"));
    assert!(js_out.contains("globalThis?.console?.error?.(\"__REBUT_PROBE__\")"));
    assert!(!js_out.contains("as any"));

    // 4. Rust std, #![no_std], and `const fn` static fallback
    let rs_std = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let (rs_out, rs_tag) = build_entry_trap_source(
        rs_std,
        "src/lib.rs",
        "rust",
        &make_span("add", 1, 3, rs_std, "rust"),
    )
    .unwrap();
    assert_eq!(rs_tag, "rust");
    assert!(rs_out.contains("if true { eprintln!(\"__REBUT_PROBE__\"); panic!(\"__REBUT_PROBE__\"); }"));

    let rs_nostd = "#![no_std]\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let (nostd_out, _) = build_entry_trap_source(
        rs_nostd,
        "src/lib.rs",
        "rust",
        &make_span("add", 2, 4, "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}", "rust"),
    )
    .unwrap();
    assert!(nostd_out.contains("if true { panic!(\"__REBUT_PROBE__\"); }"));
    assert!(!nostd_out.contains("eprintln!"));

    let rs_const = "pub const fn magic(x: u32) -> u32 {\n    x + 1\n}\n";
    assert!(
        build_entry_trap_source(
            rs_const,
            "src/lib.rs",
            "rust",
            &make_span("magic", 1, 3, rs_const, "rust"),
        )
        .is_none(),
        "Rust `const fn` must use static fallback"
    );

    // 5. Go (builtin println + panic, zero imports)
    let go = "package p\nfunc Add(a, b int) int {\n\treturn a + b\n}\n";
    let (go_out, go_tag) = build_entry_trap_source(
        go,
        "calc.go",
        "go",
        &make_span("Add", 2, 4, "func Add(a, b int) int {\n\treturn a + b\n}", "go"),
    )
    .unwrap();
    assert_eq!(go_tag, "go");
    assert!(go_out.contains("if true { println(\"__REBUT_PROBE__\"); panic(\"__REBUT_PROBE__\") }"));

    // 6. Java
    let java = "public class A {\n    public int add(int a, int b) {\n        return a + b;\n    }\n}\n";
    let (java_out, java_tag) = build_entry_trap_source(
        java,
        "A.java",
        "java",
        &make_span("add", 2, 4, "public int add(int a, int b) {\n        return a + b;\n    }", "java"),
    )
    .unwrap();
    assert_eq!(java_tag, "java");
    assert!(java_out.contains("System.err.println(\"__REBUT_PROBE__\"); throw new RuntimeException(\"__REBUT_PROBE__\");"));

    // 7. C# block body (avoids CS0162) AND expression-bodied (`=> expr`) method
    let cs_block = "public class C {\n    public int Add(int a, int b) {\n        return a + b;\n    }\n}\n";
    let (cs_out, cs_tag) = build_entry_trap_source(
        cs_block,
        "C.cs",
        "csharp",
        &make_span("Add", 2, 4, "public int Add(int a, int b) {\n        return a + b;\n    }", "csharp"),
    )
    .unwrap();
    assert_eq!(cs_tag, "csharp");
    assert!(cs_out.contains("if (System.String.Empty.Length == 0)"));
    assert!(cs_out.contains("System.Console.Error.WriteLine(\"__REBUT_PROBE__\");"));

    let cs_arrow = "public class C {\n    public int Double(int x) => x * 2;\n}\n";
    let (cs_arrow_out, _) = build_entry_trap_source(
        cs_arrow,
        "C.cs",
        "csharp",
        &make_span("Double", 2, 2, "public int Double(int x) => x * 2;", "csharp"),
    )
    .unwrap();
    assert!(cs_arrow_out.contains("System.Console.Error.WriteLine(\"__REBUT_PROBE__\");"));
    assert!(!cs_arrow_out.contains("=> x * 2"));

    // 8 & 9. C / C++ include ordering after `#pragma once`, header guard, and `pch.h`
    let hpp_guard = "#ifndef MATH_H\n#define MATH_H\nint add(int a, int b) {\n    return a + b;\n}\n#endif\n";
    let (hpp_out, hpp_tag) = build_entry_trap_source(
        hpp_guard,
        "math.hpp",
        "cpp",
        &make_span("add", 3, 5, "int add(int a, int b) {\n    return a + b;\n}", "cpp"),
    )
    .unwrap();
    assert_eq!(hpp_tag, "cpp");
    assert!(
        hpp_out.starts_with("#ifndef MATH_H\n#define MATH_H\n#include <stdio.h>\n#include <stdlib.h>\n"),
        "Includes must come AFTER header guard: {}",
        hpp_out
    );
    assert!(hpp_out.contains("fputs(\"__REBUT_PROBE__\\n\", stderr); fflush(stderr); abort();"));

    let pch_cpp = "// license\n#include \"pch.h\"\nint sub(int a, int b) {\n    return a - b;\n}\n";
    let off = find_c_cpp_include_insert_offset(pch_cpp);
    assert_eq!(&pch_cpp[..off], "// license\n#include \"pch.h\"\n");
}

#[test]
fn test_w3_2_verdict_and_unconditional_entry_trap_catches_mocked_sut() {
    // Verdict checks
    assert!(evaluate_entry_trap_verdict("python", false, 1, "__REBUT_PROBE__\nHTTP 500"));
    assert!(!evaluate_entry_trap_verdict("python", true, 0, "1 passed"));
    assert!(!evaluate_entry_trap_verdict("python", false, 124, "__REBUT_PROBE__ timeout"));
    assert!(!evaluate_entry_trap_verdict("rust", false, 101, "error[E0080]: evaluation of constant value failed"));
    assert!(!evaluate_entry_trap_verdict("typescript", false, 1, "src/app.ts(2,1): error TS7027: Unreachable code"));

    // End-to-end PSEUDOSWEEP: test statically calls `charge_card` by name, BUT mocks it out at runtime!
    // Unconditional Entry-Trap MUST catch this immediately and short-circuit without running mutants.
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("src/payments.py"),
        "def charge_card(amount: int) -> int:\n    if amount <= 0:\n        raise ValueError('bad')\n    return amount * 2\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_mocked.py"),
        r#"from unittest.mock import patch
import src.payments as payments

def test_charge_mocked():
    with patch.object(payments, "charge_card", return_value=200):
        assert payments.charge_card(100) == 200
"#,
    )
    .unwrap();

    let mocked_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:charge_card",
        "tests/test_mocked.py",
        Some("src/payments.py"),
        true,
        8,
        None,
    );
    assert_eq!(mocked_res.proof_grade, "NONE", "{}", mocked_res.message);
    assert_eq!(mocked_res.proof_status, "fail");
    assert!(
        mocked_res.message.contains("PSEUDOSWEEP"),
        "Expected PSEUDOSWEEP short-circuit message: {}",
        mocked_res.message
    );
    assert!(
        mocked_res.mutation_proof.is_none(),
        "PSEUDOSWEEP must short-circuit before running any mutants"
    );

    // HTTP-500 swallowed exception test: handler catches RuntimeError and returns 500,
    // test asserts 200 -> fails with stderr `__REBUT_PROBE__` -> Entry-Trap confirms execution!
    fs::write(
        root.join("tests/test_http500.py"),
        r#"from src.payments import charge_card

def handle_request(amount: int) -> int:
    try:
        charge_card(amount)
        return 200
    except Exception:
        return 500

def test_http_endpoint():
    assert handle_request(100) == 200
    assert handle_request(0) == 500
    assert charge_card(10) == 20
"#,
    )
    .unwrap();
    let http_res = MicroMutationGate::verify_proof(
        root,
        "FUNC:charge_card",
        "tests/test_http500.py",
        Some("src/payments.py"),
        true,
        8,
        None,
    );
    assert_eq!(http_res.proof_grade, "TITANIUM", "{}", http_res.message);
    assert_eq!(http_res.proof_status, "pass");

    // Timeout during Entry-Trap probe MUST fail-closed as ENTRY_TRAP_TIMEOUT (never misreported as PSEUDOSWEEP!)
    let timeout_dir = tempdir().unwrap();
    let t_root = timeout_dir.path();
    fs::create_dir_all(t_root.join("src")).unwrap();
    fs::create_dir_all(t_root.join("tests")).unwrap();
    fs::write(
        t_root.join("rebut.toml"),
        "[runners]\nsandbox = true\nmin_timeout_ms = 1000\nmax_timeout_ms = 1500\ntimeout_multiplier = 1\n",
    )
    .unwrap();
    fs::write(
        t_root.join("src/slow.py"),
        "def compute(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    // Baseline runs quickly; when `__REBUT_PROBE__` raises RuntimeError, catch it and sleep past 1.5s timeout!
    fs::write(
        t_root.join("tests/test_slow.py"),
        "import time\nfrom src.slow import compute\n\ndef test_slow_probe():\n    try:\n        assert compute(1) == 2\n    except RuntimeError as exc:\n        if '__REBUT_PROBE__' in str(exc):\n            time.sleep(3.0)\n        raise\n",
    )
    .unwrap();
    let to_res = MicroMutationGate::verify_proof(
        t_root,
        "FUNC:compute",
        "tests/test_slow.py",
        Some("src/slow.py"),
        true,
        2,
        None,
    );
    assert_eq!(to_res.proof_grade, "FAILED", "{}", to_res.message);
    assert!(
        to_res.message.contains("ENTRY_TRAP_TIMEOUT"),
        "Probe timeout must report ENTRY_TRAP_TIMEOUT, not PSEUDOSWEEP: {}",
        to_res.message
    );
    assert!(
        !to_res.message.contains("PSEUDOSWEEP"),
        "Probe timeout must never be mislabeled as PSEUDOSWEEP: {}",
        to_res.message
    );
}

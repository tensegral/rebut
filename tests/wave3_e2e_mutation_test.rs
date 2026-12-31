use rebut::foundation::types::FunctionSpan;
use rebut::analyzers::mutation::{
    MicroMutationGate, build_entry_trap_source, is_compile_error_output,
};
use std::collections::HashSet;
use std::fs;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn test_w3_3_spaceless_ror_len_rust_range_and_option_result() {
    // 1. Spaceless `x>=0` -> `x>0` via AST byte spans (no spaces required)
    let py = "def check(x: int) -> bool:\n    return x>=0\n";
    let muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("a.py"),
        Some("python"),
        1,
        2,
        8,
    );
    assert!(
        muts.iter()
            .any(|m| m.mutation == "GtE -> Gt" && m.mutated_line.contains("x>0")),
        "Expected spaceless x>=0 -> x>0: {:?}",
        muts
    );

    // 2. `.len() > 0` -> `.len() >= 0` and `.len() <= 0` -> `.len() < 0` MUST NOT be banned
    let rs = r#"pub fn check_items(items: &[i32], opt: Option<i32>, res: Result<i32, ()>) -> i32 {
    if items.len() > 0 && items.len() <= 0 {
        return 0;
    }
    let mut sum = 0;
    for i in 0..items.len() {
        sum += items[i];
    }
    if opt.is_some() && res.is_ok() {
        return sum;
    }
    sum
}
"#;
    let rs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs,
        Some("lib.rs"),
        Some("rust"),
        1,
        13,
        30,
    );
    assert!(
        rs_muts.iter().any(|m| m.line == 2 && m.mutation == "Gt -> GtE"),
        "`.len() > 0` -> `>= 0` must NOT be banned: {:?}",
        rs_muts
    );
    assert!(
        rs_muts.iter().any(|m| m.line == 2 && m.mutation == "LtE -> Lt"),
        "`.len() <= 0` -> `< 0` must NOT be banned: {:?}",
        rs_muts
    );
    assert!(
        rs_muts
            .iter()
            .any(|m| m.line == 6 && m.mutation == "Range -> RangeInclusive"),
        "Rust 2-sided range `0..items.len()` must mutate to `..=`: {:?}",
        rs_muts
    );
    assert!(rs_muts.iter().any(|m| m.mutation == "IsSome -> IsNone"));
    assert!(rs_muts.iter().any(|m| m.mutation == "IsOk -> IsErr"));

    // 3. TS `??` -> `||`
    let ts = "export function pick(a: number | null, b: number): number {\n  return a ?? b;\n}\n";
    let ts_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        ts,
        Some("pick.ts"),
        Some("typescript"),
        1,
        3,
        8,
    );
    assert!(
        ts_muts
            .iter()
            .any(|m| m.mutation == "NullishCoalesce -> LogicalOr" && m.mutated_line.contains("a || b")),
        "Expected TS ?? -> ||: {:?}",
        ts_muts
    );

    // 4. `self is other` in Python `__eq__` skipped
    let eq_py = "class Box:\n    def __eq__(self, other):\n        if self is other:\n            return True\n        return False\n";
    let eq_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        eq_py,
        Some("box.py"),
        Some("python"),
        2,
        5,
        10,
    );
    assert!(
        !eq_muts.iter().any(|m| m.mutation == "Is -> IsNot"),
        "`self is other` in `__eq__` must not mutate `is` -> `is not`: {:?}",
        eq_muts
    );
}

#[test]
fn test_w3_3_guard_bypass_catches_untested_negative_auth_guard_e2e() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/authz.py"),
        r#"def delete_record(is_admin: bool, record_id: int) -> int:
    if not is_admin:
        raise PermissionError("admin required")
    return record_id + 1
"#,
    )
    .unwrap();

    // Positive-only test never tests `is_admin=False` -> GuardBypass must survive!
    fs::write(
        root.join("tests/test_authz.py"),
        "from src.authz import delete_record\n\ndef test_admin_ok():\n    assert delete_record(True, 41) == 42\n",
    )
    .unwrap();
    let weak = MicroMutationGate::verify_proof(
        root,
        "FUNC:delete_record",
        "tests/test_authz.py",
        Some("src/authz.py"),
        true,
        8,
        None,
    );
    assert_ne!(
        weak.proof_grade, "TITANIUM",
        "Positive-only test must NOT pass TITANIUM when auth guard has no negative test: {}",
        weak.message
    );
    let mp = weak.mutation_proof.as_ref().unwrap();
    assert!(
        mp.details
            .iter()
            .any(|d| d.status == "survived" && d.mutation.contains("GuardBypass")),
        "Expected GuardBypass survivor on untested auth guard: {:?}",
        mp.details
    );

    // Adding negative test kills GuardBypass -> TITANIUM!
    fs::write(
        root.join("tests/test_authz.py"),
        r#"import pytest
from src.authz import delete_record

def test_admin_ok():
    assert delete_record(True, 41) == 42

def test_non_admin_denied():
    with pytest.raises(PermissionError):
        delete_record(False, 41)
"#,
    )
    .unwrap();
    let strong = MicroMutationGate::verify_proof(
        root,
        "FUNC:delete_record",
        "tests/test_authz.py",
        Some("src/authz.py"),
        true,
        8,
        None,
    );
    assert_eq!(strong.proof_grade, "TITANIUM", "{}", strong.message);
}

#[test]
fn test_w3_3_lcr_compile_safety_rust_if_let_go_init_py_walrus_ts_narrowing() {
    // 1. Rust `if let` & `let_chain` skipped by GuardBypass/RemExpCond
    let rs = r#"pub fn parse_opt(opt: Option<i32>, flag: bool) -> i32 {
    if let Some(v) = opt {
        return v + 1;
    }
    if let Some(v) = opt && flag {
        return v;
    }
    0
}
"#;
    let rs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs,
        Some("opt.rs"),
        Some("rust"),
        1,
        9,
        20,
    );
    assert!(
        !rs_muts
            .iter()
            .any(|m| (m.line == 2 || m.line == 5)
                && (m.mutation.contains("Guard")
                    || m.mutation.contains("RemExpCond")
                    || m.mutation.contains("And -> Or"))),
        "Rust `if let` / `let_chain` must NEVER be mutated by GuardBypass or RemExpCond: {:?}",
        rs_muts
    );

    // 2. Go `if err := load(); err != nil` keeps initializer intact!
    let go = r#"package demo
func Run(f func() error) error {
	if err := f(); err != nil {
		return err
	}
	return nil
}
"#;
    let go_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        go,
        Some("run.go"),
        Some("go"),
        2,
        7,
        15,
    );
    let go_gb = go_muts
        .iter()
        .find(|m| m.line == 3 && m.mutation == "GuardBypass -> False")
        .expect("Expected GuardBypass on Go if condition");
    assert!(
        go_gb.mutated_line.contains("if err := f(); false && (err != nil)"),
        "Go `if` initializer MUST be preserved intact: {}",
        go_gb.mutated_line
    );

    // 3. Python walrus `:=` skipped by GuardBypass
    let py = "def f(items):\n    if (n := len(items)) > 0:\n        return n + 1\n    return 0\n";
    let py_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("w.py"),
        Some("python"),
        1,
        4,
        15,
    );
    assert!(
        !py_muts
            .iter()
            .any(|m| m.line == 2 && m.mutation.contains("Guard")),
        "Python walrus `:=` must skip GuardBypass: {:?}",
        py_muts
    );

    // 4. TS narrowing predicates (`!== null`, `typeof`, `!x`) skipped by GuardBypass
    let ts = r#"export function greet(user: { name: string } | null, raw: unknown): string {
  if (user !== null) {
    return user.name;
  }
  if (typeof raw === "string") {
    return raw.trim();
  }
  return "anon";
}
"#;
    let ts_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        ts,
        Some("greet.ts"),
        Some("typescript"),
        1,
        9,
        20,
    );
    assert!(
        !ts_muts
            .iter()
            .any(|m| (m.line == 2 || m.line == 5) && m.mutation.contains("Guard")),
        "TS narrowing predicates must skip GuardBypass: {:?}",
        ts_muts
    );
}

#[test]
fn test_w3_3_sbr_sdl_go_refcount_py_raise_and_rust_match_arm() {
    // 1. Go 15-line unused-var/import filter (NEVER emits `_ = ...`)
    let go = r#"package demo
import "strings"
func Process(s string) string {
	v := strings.TrimSpace(s)
	notify(v)
	return s
}
"#;
    let go_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        go,
        Some("proc.go"),
        Some("go"),
        3,
        7,
        15,
    );
    assert!(
        !go_muts.iter().any(|m| m.line == 5 && m.mutation == "SDL -> DeleteSideEffect"),
        "Deleting `notify(v)` would make local `v` unused in Go — must be filtered: {:?}",
        go_muts
    );
    assert!(
        !go_muts.iter().any(|m| m.mutated_source.contains("_ =")),
        "Go filter must NEVER inject `_ =` hacks"
    );
    assert!(
        !go_muts
            .iter()
            .any(|m| m.mutation.contains("Drop strings.TrimSpace")),
        "Deleting sole `strings.` ref would make `strings` import unused — must be filtered: {:?}",
        go_muts
    );

    // 1b. Positive Go SDL test: when local var has >= 2 remaining uses (decl + return),
    // void call & field assignment ARE deleted; and nested `for range` inside infinite `for {}`
    // must NOT turn outer `break` into `continue` (nor mutate labeled `continue outer`)!
    let go_pos = r#"package demo
func ProcessSafe(s string, xs []int) string {
	v := s
	notify(v)
outer:
	for {
		for _, x := range xs {
			if x == 1 {
				continue outer
			}
			if x == 2 {
				break
			}
		}
		break
	}
	return v
}
"#;
    let go_pos_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        go_pos,
        Some("proc_safe.go"),
        Some("go"),
        2,
        18,
        30,
    );
    assert!(
        go_pos_muts
            .iter()
            .any(|m| m.line == 4 && m.mutation == "SDL -> DeleteSideEffect"),
        "Go void call `notify(v)` with >= 2 remaining uses MUST be deleted by SDL: {:?}",
        go_pos_muts
    );
    assert!(
        !go_pos_muts
            .iter()
            .any(|m| m.line == 9 && m.mutation == "Continue -> Break"),
        "Labeled Go `continue outer` MUST NOT be mutated: {:?}",
        go_pos_muts
    );
    assert!(
        go_pos_muts
            .iter()
            .any(|m| m.line == 12 && m.mutation == "Break -> Continue"),
        "Inner finite `for range` `break` MUST mutate to `continue`: {:?}",
        go_pos_muts
    );
    assert!(
        !go_pos_muts
            .iter()
            .any(|m| m.line == 15 && m.mutation == "Break -> Continue"),
        "Outer infinite `for {{}}` `break` MUST NOT mutate to `continue` despite nested `for range`: {:?}",
        go_pos_muts
    );

    // 2. Python `raise` -> `pass` in except/multi-stmt if, NOT duplicated on single-stmt if
    let py = r#"def handle(x: int) -> int:
    if x < 0:
        raise ValueError("single")
    if x == 0:
        log_note = x + 1
        raise ValueError("multi")
    try:
        return x + 1
    except KeyError:
        raise RuntimeError("wrapped")
"#;
    let py_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("h.py"),
        Some("python"),
        1,
        10,
        30,
    );
    assert!(
        !py_muts.iter().any(|m| m.line == 3 && m.mutation == "Raise -> Pass"),
        "Single-stmt `if` raise must NOT duplicate GuardBypass: {:?}",
        py_muts
    );
    assert!(py_muts.iter().any(|m| m.line == 6 && m.mutation == "Raise -> Pass"));
    assert!(py_muts.iter().any(|m| m.line == 10 && m.mutation == "Raise -> Pass"));

    // 3. Rust `match` arm deletion ONLY when trailing unguarded `_ =>` arm exists
    let rs_with_wc = r#"pub fn classify(code: i32) -> i32 {
    match code {
        1 => 10,
        2 => 20,
        _ => 0,
    }
}
"#;
    let wc_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs_with_wc,
        Some("m.rs"),
        Some("rust"),
        1,
        7,
        15,
    );
    assert!(
        wc_muts.iter().any(|m| m.mutation == "SBR -> DeleteMatchArm"),
        "Expected match arm deletion with trailing `_ =>`: {:?}",
        wc_muts
    );

    let rs_no_wc = r#"pub fn flip(b: bool) -> i32 {
    match b {
        true => 1,
        false => 0,
    }
}
"#;
    let no_wc_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs_no_wc,
        Some("m.rs"),
        Some("rust"),
        1,
        6,
        15,
    );
    assert!(
        !no_wc_muts.iter().any(|m| m.mutation == "SBR -> DeleteMatchArm"),
        "Exhaustive match without `_ =>` must NOT delete arms: {:?}",
        no_wc_muts
    );
}

#[test]
fn test_w3_3_type_safe_returns_chaining_omission_and_lib_pairs() {
    // Rust: Some(x)->None, vec![...]->vec![], &[...]->&[], `.trim()` ONLY when chained, starts_with<->ends_with
    // Untyped `let _s = &[1, 2, 3];` must NOT mutate to `&[]` (E0282), while typed/return `&[1, 2, 3]` DOES!
    let rs = r#"pub fn norm(owned: String, xs: &[i32]) -> Option<Vec<i32>> {
    let bare_ref: &str = owned.trim();
    if owned.trim().starts_with("ok") && !bare_ref.is_empty() {
        let _untyped = &[1, 2, 3];
        let _typed: &[i32] = &[1, 2, 3];
        return Some(vec![xs[0]]);
    }
    None
}
"#;
    let rs_muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs,
        Some("norm.rs"),
        Some("rust"),
        1,
        9,
        30,
    );
    assert!(
        !rs_muts
            .iter()
            .any(|m| m.line == 2 && m.mutation.contains("Drop .trim()")),
        "Bare `owned.trim()` assigned to `&str` must NOT be dropped: {:?}",
        rs_muts
    );
    assert!(
        rs_muts
            .iter()
            .any(|m| m.line == 3 && m.mutation == "OmitChain -> Drop .trim()"),
        "Chained `owned.trim().starts_with(...)` MUST omit `.trim()`: {:?}",
        rs_muts
    );
    assert!(
        !rs_muts
            .iter()
            .any(|m| m.line == 4 && m.mutation == "SliceLiteral -> EmptySlice"),
        "Untyped `let _untyped = &[1, 2, 3];` must NOT mutate to `&[]` (E0282): {:?}",
        rs_muts
    );
    assert!(rs_muts.iter().any(|m| m.mutation == "StartsWith -> EndsWith"));
    assert!(rs_muts.iter().any(|m| m.line == 5 && m.mutation == "SliceLiteral -> EmptySlice"));
    assert!(rs_muts.iter().any(|m| m.mutation == "VecLiteral -> EmptyVec" && m.mutated_line.contains("vec![]")));
    assert!(rs_muts.iter().any(|m| m.mutation == "Some -> None"));
}

#[test]
fn test_w3_3_aor_uoi_digraph_crlf_utf8_and_loop_safe_control() {
    // 1. Digraph guard + CRLF + UTF-8 + `x + 1` kept + `x * 1` skipped + loop-safe break/continue
    let py = "def calc(a: int, b: int, items: list) -> int:\r\n    # 日本語コメント\r\n    label = \"日本語\"\r\n    val = a + -b\r\n    inc = a + 1\r\n    noop = a * 1\r\n    for x in items:\r\n        if x == 3:\r\n            break\r\n        if x == 4:\r\n            continue\r\n    while a > 0:\r\n        break\r\n    return val + inc\r\n";
    let muts = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("calc.py"),
        Some("python"),
        1,
        14,
        40,
    );
    // CRLF and UTF-8 preserved
    assert!(
        muts.iter().all(|m| m.mutated_source.contains("\r\n") && m.mutated_source.contains("日本語")),
        "All mutated sources must preserve CRLF and UTF-8 intact"
    );
    // Digraph guard: `a + -b` -> `a - -b`, never `a--b`
    let add_sub = muts
        .iter()
        .find(|m| m.line == 4 && m.mutation == "Add -> Sub")
        .expect("Expected Add -> Sub on line 4");
    assert!(
        !add_sub.mutated_line.contains("--"),
        "Digraph guard must prevent `a--b`: {}",
        add_sub.mutated_line
    );
    // `a + 1` KEPT, `a * 1` skipped
    assert!(muts.iter().any(|m| m.line == 5 && m.mutation == "Add -> Sub"));
    assert!(!muts.iter().any(|m| m.line == 6));
    // `break` -> `continue` allowed in finite `for x in items`, FORBIDDEN in `while`
    assert!(muts.iter().any(|m| m.line == 9 && m.mutation == "Break -> Continue"));
    assert!(muts.iter().any(|m| m.line == 11 && m.mutation == "Continue -> Break"));
    assert!(
        !muts.iter().any(|m| m.line == 13 && m.mutation == "Break -> Continue"),
        "`break` -> `continue` in `while` loop must be forbidden (infinite loop): {:?}",
        muts
    );
}

#[test]
fn test_w3_3_two_pass_arid_filter_keeps_fn_new_and_no_cache_heuristic() {
    let rs = r#"pub struct Boxed {
    pub count: i32,
}

impl Default for Boxed {
    fn default() -> Self {
        Self { count: 1 + 2 }
    }
}

impl Boxed {
    pub fn new(x: i32) -> Self {
        let mut v = Vec::with_capacity(x as usize + 4);
        v.reserve(8 + 2);
        println!("debug {}", x + 1);
        Self { count: x + 1 }
    }

    pub const fn const_add(a: i32, b: i32) -> i32 {
        a + b
    }

    pub fn compute_cache_memo(x: i32) -> i32 {
        x + 1
    }
}

#[cfg(test)]
mod tests {
    fn helper(x: i32) -> i32 {
        x + 1
    }
}
"#;
    let muts = MicroMutationGate::collect_mutants_for_target_with_context(
        rs,
        Some("boxed.rs"),
        Some("rust"),
        1,
        35,
        40,
    );
    // Filtered arid regions: impl Default (L5-9), with_capacity (L13), reserve (L14), println! (L15), const fn (L19-21), #[cfg(test)] (L28-33)
    assert!(!muts.iter().any(|m| (5..=9).contains(&m.line)), "impl Default must be arid: {:?}", muts);
    assert!(!muts.iter().any(|m| (13..=15).contains(&m.line)), "with_capacity/reserve/println must be arid: {:?}", muts);
    assert!(!muts.iter().any(|m| (19..=21).contains(&m.line)), "const fn must be arid: {:?}", muts);
    assert!(!muts.iter().any(|m| (28..=33).contains(&m.line)), "#[cfg(test)] must be arid: {:?}", muts);

    // KEPT mutatable: `pub fn new` (L16) and `compute_cache_memo` (L24)
    assert!(
        muts.iter().any(|m| m.line == 16 && m.mutation == "Add -> Sub"),
        "`fn new` MUST stay mutatable: {:?}",
        muts
    );
    assert!(
        muts.iter().any(|m| m.line == 24 && m.mutation == "Add -> Sub"),
        "`compute_cache_memo` MUST stay mutatable (no cache/memo name heuristic): {:?}",
        muts
    );
}

#[test]
fn test_w3_3_deterministic_1_per_line_round_robin_ordering() {
    let py = r#"def score(a: int, b: int, c: bool) -> int:
    if a >= 10 and b > 0:
        x = a + 2
        y = b * 3
        if c:
            return x - y
    return 0
"#;
    let run1 = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("s.py"),
        Some("python"),
        1,
        7,
        5,
    );
    let run2 = MicroMutationGate::collect_mutants_for_target_with_context(
        py,
        Some("s.py"),
        Some("python"),
        1,
        7,
        5,
    );
    assert_eq!(run1.len(), 5);
    assert_eq!(
        run1.iter().map(|m| (m.line, &m.mutation, &m.mutated_line)).collect::<Vec<_>>(),
        run2.iter().map(|m| (m.line, &m.mutation, &m.mutated_line)).collect::<Vec<_>>(),
        "Selection must be 100% deterministic"
    );
    let distinct_lines: HashSet<usize> = run1.iter().map(|m| m.line).collect();
    assert_eq!(
        distinct_lines.len(),
        5,
        "First 5 mutants must hit 5 distinct lines (1-per-line first): {:?}",
        run1
    );
}

#[test]
fn test_w3_3_rust_dogfood_zero_stillborn_on_if_let_and_trim() {
    // Compile EVERY generated mutant with real `rustc --crate-type lib --emit=metadata`
    // to prove 0% stillborn compile errors on idiomatic Rust (`if let`, `.trim()`, `vec![]`, `0..n`,
    // `fn new`, `match b { true => 1, false => 0 }`, tail `if flag { 1 } else { 2 }`,
    // untyped `let _s = &[1, 2, 3];`, and return `&[1, 2, 3]`).
    let dir = tempdir().unwrap();
    let root = dir.path();
    let rust_src = r#"pub struct Engine {
    pub limit: usize,
}

impl Engine {
    pub fn new(limit: usize) -> Self {
        Self { limit: limit + 1 }
    }

    pub fn choose(flag: bool) -> i32 {
        if flag { 1 } else { 2 }
    }

    pub fn flip(b: bool) -> i32 {
        match b {
            true => 1,
            false => 0,
        }
    }

    pub fn default_slice() -> &'static [i32] {
        let _s = &[1, 2, 3];
        &[1, 2, 3]
    }

    pub fn inspect(&self, raw: String, opt: Option<usize>, items: &[i32]) -> Option<Vec<i32>> {
        let trimmed: &str = raw.trim();
        if raw.trim().starts_with("go") && !trimmed.is_empty() {
            if let Some(n) = opt {
                let mut total = 0;
                for i in 0..items.len() {
                    if i < n {
                        total += items[i];
                    }
                }
                return Some(vec![total]);
            }
        }
        None
    }
}
"#;
    let mutants = MicroMutationGate::collect_mutants_for_target_with_context(
        rust_src,
        Some("src/engine.rs"),
        Some("rust"),
        1,
        42,
        40,
    );
    assert!(
        mutants.len() >= 10,
        "Expected >= 10 viable Rust mutants, got {}",
        mutants.len()
    );
    assert!(
        !mutants
            .iter()
            .any(|m| m.line == 11 && m.mutation == "SBR -> DeleteElse"),
        "Tail expression `if flag {{ 1 }} else {{ 2 }}` must NOT delete else (E0317): {:?}",
        mutants
    );
    assert!(
        !mutants
            .iter()
            .any(|m| (16..=17).contains(&m.line) && m.mutation.contains("bool:")),
        "Rust match pattern `true`/`false` must NOT be mutated (E0004): {:?}",
        mutants
    );
    assert!(
        mutants
            .iter()
            .any(|m| m.line == 23 && m.mutation == "SliceLiteral -> EmptySlice"),
        "Tail-return `&[1, 2, 3]` MUST mutate to `&[]`: {:?}",
        mutants
    );

    let mut stillborn_errors = Vec::new();
    for m in &mutants {
        let tmp_rs = root.join(format!("mut_{}.rs", m.mutant_id));
        let tmp_rmeta = root.join(format!("libmut_{}.rmeta", m.mutant_id));
        fs::write(&tmp_rs, &m.mutated_source).unwrap();
        let out = Command::new("rustc")
            .args([
                "--edition=2024",
                "--crate-type=lib",
                "--emit=metadata",
                "--cap-lints=allow",
                "-o",
            ])
            .arg(&tmp_rmeta)
            .arg(&tmp_rs)
            .output()
            .expect("rustc must be available");
        if !out.status.success() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(is_compile_error_output("rust", &combined));
            stillborn_errors.push(format!(
                "Mutant #{} line {} ({}):\n{}\n--- stderr ---\n{}",
                m.mutant_id, m.line, m.mutation, m.mutated_line, combined
            ));
        }
    }
    assert!(
        stillborn_errors.is_empty(),
        "Rust dogfood MUST produce 0 stillborn mutants on `if let` / `.trim()` / `match` / tail `if/else` / `&[]`:\n{}",
        stillborn_errors.join("\n\n")
    );
}

#[test]
fn test_w3_3_entry_trap_core4_only_and_tier2_unsupported() {
    // Tier-2 C++ header is cleanly rejected (`None`) in Core-4 kernel
    let cpp = "#pragma once\nint sum(int a, int b) {\n    return a + b;\n}\n";
    let span = FunctionSpan {
        function_id: "FUNC:sum".to_string(),
        name: "sum".to_string(),
        start: 2,
        end: 4,
        signature: "int sum(int a, int b)".to_string(),
        docstring: String::new(),
        source: "int sum(int a, int b) {\n    return a + b;\n}".to_string(),
        language: "cpp".to_string(),
        calls: Vec::new(),
        uses: Vec::new(),
    };
    assert!(
        build_entry_trap_source(cpp, "sum.hpp", "cpp", &span).is_none(),
        "Unsupported Tier-2 .hpp must return None from build_entry_trap_source"
    );

    // Core-4 Rust entry trap works cleanly
    let rs = "pub fn sum(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let rs_span = FunctionSpan {
        function_id: "FUNC:sum".to_string(),
        name: "sum".to_string(),
        start: 1,
        end: 3,
        signature: "pub fn sum(a: i32, b: i32) -> i32".to_string(),
        docstring: String::new(),
        source: rs.trim_end().to_string(),
        language: "rust".to_string(),
        calls: Vec::new(),
        uses: Vec::new(),
    };
    let (trapped, tag) = build_entry_trap_source(rs, "src/lib.rs", "rust", &rs_span).unwrap();
    assert_eq!(tag, "rust");
    assert!(trapped.contains("__REBUT_PROBE__"));
}

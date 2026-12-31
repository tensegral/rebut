//! 1-run same-package Go Tier-A counterexample witness driver (`<= 5/6` internal fan-out).
//!
//! Security & correctness invariants:
//! - Writes `rebut_witness_gen_{pid}_{seq}_test.go` (NO leading `_` — Go ignores `_*` files!)
//!   via `create_new(true)` strictly inside canonical `MutationSandbox`, auditing ALL `*.go` files
//!   in `pkg_dir` via Tree-sitter for `init()`, `TestMain`, `import "C"`, and package `var`s.
//! - Aliases ALL harness stdlib imports (`_rjson`, `_rfmt`, `_rmath`, `_ros`, `_rreflect`, `_rtesting`,
//!   `_rtime`) and emits ONLY allowlisted pure stdlib imports actually used by `renamed_mutants`.
//! - Uses `interface{}` (Go `< 1.18`), fresh slice literals, `50 ms` goroutine timeout with detached
//!   cap (`<= 5`), consecutive 2x determinism verification (`h1==h2`, `m1==m2`), rune-safe truncation,
//!   embedded path + cryptographic nonce, `-cpu=1` (keeps Go compiler multi-core!), and fail-closed cleanup.

use super::common::{
    MAX_TIER_A_MUTANTS, MAX_WITNESS_CANDIDATES, PrivateTempDirGuard, WitnessVal,
    apply_witness_records, build_candidate_tuples, format_call_repr, generate_witness_nonce,
    parse_authenticated_ndjson, remove_file_with_retry,
};
use super::go_ast::{
    ParamTypeKind, PolyglotFnSpec, ReturnTypeKind, analyze_go_target_with_extra_vars,
    build_param_pools, extract_go_mutant_fn_renamed, filter_go_imports_used_in_mutants,
    go_pkg_dir_inspect_siblings,
};
use crate::analyzers::mutation::runners::{
    build_resolved_command, find_nearest_go_mod_dir, path_is_within_root, prep_strict_witness_cmd,
    resolve_go_bin, resolve_on_path, run_witness_cmd_with_timeout,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const TIER_A_GO_TIMEOUT_MS: u64 = 40_000;
static GO_WIT_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

const GO_WITNESS_RUNTIME_TEMPLATE: &str = r#"type _rebutRes struct {
	kind string
	val  interface{}
	err  bool
}

type _rebutRec struct {
	Nonce         string `json:"nonce"`
	MutantId      int    `json:"mutant_id"`
	InputsRepr    string `json:"inputs_repr"`
	HeadOutcome   string `json:"head_outcome"`
	MutantOutcome string `json:"mutant_outcome"`
}

func _rebutNormFloat(f float64) float64 {
	if f == 0 {
		return 0
	}
	return f
}

func _rebutTruncRunes(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(r[:maxLen])
	}
	return string(r[:maxLen-3]) + "..."
}

func _rebutValEq(a, b interface{}) bool {
	if fa, ok := a.(float64); ok {
		fb, ok2 := b.(float64)
		if !ok2 {
			return false
		}
		if _rmath.IsNaN(fa) && _rmath.IsNaN(fb) {
			return true
		}
		return _rebutNormFloat(fa) == _rebutNormFloat(fb)
	}
	if fa, ok := a.(float32); ok {
		fb, ok2 := b.(float32)
		if !ok2 {
			return false
		}
		if _rmath.IsNaN(float64(fa)) && _rmath.IsNaN(float64(fb)) {
			return true
		}
		return _rebutNormFloat(float64(fa)) == _rebutNormFloat(float64(fb))
	}
	if sa, ok := a.([]float64); ok {
		sb, ok2 := b.([]float64)
		if !ok2 || len(sa) != len(sb) {
			return false
		}
		for i := range sa {
			if !_rebutValEq(sa[i], sb[i]) {
				return false
			}
		}
		return true
	}
	va, vb := _rreflect.ValueOf(a), _rreflect.ValueOf(b)
	if va.IsValid() && vb.IsValid() && va.Kind() == _rreflect.Slice && vb.Kind() == _rreflect.Slice {
		if va.Len() == 0 && vb.Len() == 0 {
			return true
		}
	}
	return _rreflect.DeepEqual(a, b)
}

func _rebutResEq(a, b _rebutRes) bool {
	if a.kind != b.kind || a.err != b.err {
		return false
	}
	if a.kind != "ok" {
		return true
	}
	return _rebutValEq(a.val, b.val)
}

func _rebutFmtVal(v interface{}) string {
	switch t := v.(type) {
	case string:
		return _rebutTruncRunes(_rfmt.Sprintf("%q", t), 60)
	case float64:
		if _rmath.IsNaN(t) {
			return "NaN"
		}
		return _rfmt.Sprintf("%v", _rebutNormFloat(t))
	case float32:
		if _rmath.IsNaN(float64(t)) {
			return "NaN"
		}
		return _rfmt.Sprintf("%v", _rebutNormFloat(float64(t)))
	case []float64:
		norm := make([]float64, len(t))
		for i, x := range t {
			norm[i] = _rebutNormFloat(x)
		}
		return _rebutTruncRunes(_rfmt.Sprintf("%v", norm), 60)
	default:
		return _rebutTruncRunes(_rfmt.Sprintf("%v", v), 60)
	}
}

func _rebutFmtRes(r _rebutRes, isErrTuple bool) string {
	if r.kind == "panic" {
		return "panics"
	}
	if isErrTuple {
		if r.err {
			return "error"
		}
		return _rebutTruncRunes(_rfmt.Sprintf("(%s, nil)", _rebutFmtVal(r.val)), 60)
	}
	return _rebutFmtVal(r.val)
}

func _rebutCall(fn func() (interface{}, bool), detached *int) (_rebutRes, bool) {
	if *detached >= 5 {
		return _rebutRes{kind: "timeout"}, true
	}
	ch := make(chan _rebutRes, 1)
	go func() {
		defer func() {
			if _r := recover(); _r != nil {
				ch <- _rebutRes{kind: "panic"}
			}
		}()
		v, hasErr := fn()
		ch <- _rebutRes{kind: "ok", val: v, err: hasErr}
	}()
	select {
	case res := <-ch:
		return res, false
	case <-_rtime.After(50 * _rtime.Millisecond):
		*detached++
		return _rebutRes{kind: "timeout"}, true
	}
}

func TestRebutWitnessInternal(t *_rtesting.T) {
	_ = t
	f, err := _ros.Create(_rebutOutPath)
	if err != nil {
		return
	}
	defer f.Close()
	deadline := _rtime.Now().Add(2 * _rtime.Second)
	detached := 0
"#;

const GO_WITNESS_LOOP_TEMPLATE: &str = r#"	for _, m := range muts {
		if _rtime.Now().After(deadline) || detached >= 5 {
			break
		}
		mutConsecTimeouts := 0
		for idx, mfn := range m.fns {
			if _rtime.Now().After(deadline) || detached >= 5 {
				break
			}
			if headBad[idx] {
				continue
			}
			if !headDone[idx] {
				// Consecutive 2x head determinism check prevents period-2 shared-state FP.
				hr1, t1 := _rebutCall(headFns[idx], &detached)
				headDone[idx] = true
				if t1 {
					headBad[idx] = true
					continue
				}
				hr2, t2 := _rebutCall(headFns[idx], &detached)
				if t2 || !_rebutResEq(hr1, hr2) {
					headBad[idx] = true
					continue
				}
				headCache[idx] = hr1
			}
			h1 := headCache[idx]
			m1, mTimed := _rebutCall(mfn, &detached)
			if mTimed {
				mutConsecTimeouts++
				if mutConsecTimeouts >= 3 {
					break
				}
				continue
			}
			mutConsecTimeouts = 0
			if _rebutResEq(h1, m1) {
				continue
			}
			// Consecutive 2x mutant determinism verification with fresh inputs.
			m2, m2Timed := _rebutCall(mfn, &detached)
			if m2Timed || !_rebutResEq(m1, m2) {
				continue
			}
			hDisp := _rebutFmtRes(h1, isErrTuple)
			mDisp := _rebutFmtRes(m1, isErrTuple)
			if hDisp == "" || mDisp == "" || hDisp == mDisp {
				continue
			}
			rec := _rebutRec{
				Nonce:         _rebutNonce,
				MutantId:      m.id,
				InputsRepr:    inputReprs[idx],
				HeadOutcome:   hDisp,
				MutantOutcome: mDisp,
			}
			if raw, jerr := _rjson.Marshal(rec); jerr == nil {
				_, _ = f.Write(append(raw, '\n'))
				_ = f.Sync()
			}
			break
		}
	}
}
"#;

struct GoHarnessFileGuard {
    path: PathBuf,
    disarmed: bool,
}

impl GoHarnessFileGuard {
    fn disarm_and_remove(mut self) -> Result<(), String> {
        self.disarmed = true;
        remove_file_with_retry(&self.path)
    }
}

impl Drop for GoHarnessFileGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = remove_file_with_retry(&self.path);
        }
    }
}

fn go_string_lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn format_go_val_expr(val: &WitnessVal, param_kind: &ParamTypeKind) -> String {
    match (val, param_kind) {
        (WitnessVal::Bool(b), _) => b.to_string(),
        (WitnessVal::Int(i), ParamTypeKind::Int(_, ty)) => format!("{}({})", ty, i),
        (WitnessVal::Int(i), _) => format!("int({})", i),
        (WitnessVal::Float(f), ParamTypeKind::Float(ty)) => format!("{}({:?})", ty, f),
        (WitnessVal::Float(f), _) => format!("float64({:?})", f),
        (WitnessVal::Str(s), _) => go_string_lit(s),
        (WitnessVal::SliceInt(v), _) => {
            let elems: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            format!("[]int{{{}}}", elems.join(", "))
        }
        (WitnessVal::SliceStr(v), _) => {
            let elems: Vec<String> = v.iter().map(|x| go_string_lit(x)).collect();
            format!("[]string{{{}}}", elems.join(", "))
        }
        (WitnessVal::SliceBool(v), _) => {
            let elems: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            format!("[]bool{{{}}}", elems.join(", "))
        }
        (WitnessVal::SliceFloat(v), _) => {
            let elems: Vec<String> = v.iter().map(|x| format!("{:?}", x)).collect();
            format!("[]float64{{{}}}", elems.join(", "))
        }
    }
}

/// Generates a self-contained Go same-package witness test file (`rebut_witness_gen_*_test.go`),
/// emitting ONLY those pure stdlib imports actually referenced by `renamed_mutants`.
pub(crate) fn render_go_witness_harness(
    spec: &PolyglotFnSpec,
    renamed_mutants: &[(usize, String)],
    tuples: &[Vec<WitnessVal>],
    out_path: &Path,
    nonce: &str,
) -> Option<String> {
    let pkg = spec.go_package.as_deref()?;
    let param_names: Vec<String> = spec.params.iter().map(|p| p.name.clone()).collect();
    let is_err_tuple = matches!(spec.return_kind, ReturnTypeKind::GoErrorTuple { .. });
    let active_imports = filter_go_imports_used_in_mutants(&spec.go_imports, renamed_mutants);

    let mut code = String::with_capacity(4096);
    let _ = writeln!(code, "package {}\n", pkg);
    code.push_str("import (\n");
    code.push_str("\t_rjson \"encoding/json\"\n");
    code.push_str("\t_rfmt \"fmt\"\n");
    code.push_str("\t_rmath \"math\"\n");
    code.push_str("\t_ros \"os\"\n");
    code.push_str("\t_rreflect \"reflect\"\n");
    code.push_str("\t_rtesting \"testing\"\n");
    code.push_str("\t_rtime \"time\"\n");
    for imp in &active_imports {
        if let Some(ref alias) = imp.alias {
            let _ = writeln!(code, "\t{} {}", alias, go_string_lit(&imp.path));
        } else {
            let _ = writeln!(code, "\t{}", go_string_lit(&imp.path));
        }
    }
    code.push_str(")\n\n");
    code.push_str("var (\n\t_ = _rmath.IsNaN\n\t_ = _rreflect.DeepEqual\n)\n\n");

    let _ = writeln!(
        code,
        "const _rebutOutPath = {}",
        go_string_lit(&out_path.to_string_lossy())
    );
    let _ = writeln!(code, "const _rebutNonce = {}\n", go_string_lit(nonce));

    for (_mid, fn_src) in renamed_mutants {
        code.push_str(fn_src);
        code.push_str("\n\n");
    }

    code.push_str(GO_WITNESS_RUNTIME_TEMPLATE);

    let _ = writeln!(code, "\tisErrTuple := {}", is_err_tuple);
    let _ = writeln!(code, "\theadCache := make(map[int]_rebutRes)");
    let _ = writeln!(code, "\theadDone := make(map[int]bool)");
    let _ = writeln!(code, "\theadBad := make(map[int]bool)");

    code.push_str("\theadFns := []func() (interface{}, bool){\n");
    for row in tuples {
        let arg_exprs: Vec<String> = row
            .iter()
            .zip(spec.params.iter())
            .map(|(v, p)| format_go_val_expr(v, &p.kind))
            .collect();
        if is_err_tuple {
            let _ = writeln!(
                code,
                "\t\tfunc() (interface{{}}, bool) {{ v, e := {}({}); return v, e != nil }},",
                spec.short_name,
                arg_exprs.join(", ")
            );
        } else {
            let _ = writeln!(
                code,
                "\t\tfunc() (interface{{}}, bool) {{ return {}({}), false }},",
                spec.short_name,
                arg_exprs.join(", ")
            );
        }
    }
    code.push_str("\t}\n");

    code.push_str("\tinputReprs := []string{\n");
    for row in tuples {
        let repr = format_call_repr(&spec.short_name, &param_names, row);
        let _ = writeln!(code, "\t\t{},", go_string_lit(&repr));
    }
    code.push_str("\t}\n");

    code.push_str("\ttype _rebutMut struct {\n\t\tid int\n\t\tfns []func() (interface{}, bool)\n\t}\n");
    code.push_str("\tmuts := []_rebutMut{\n");
    for (mid, _) in renamed_mutants {
        let mname = format!("_rebutWitMut_{}", mid);
        let _ = writeln!(code, "\t\t{{id: {}, fns: []func() (interface{{}}, bool){{", mid);
        for row in tuples {
            let arg_exprs: Vec<String> = row
                .iter()
                .zip(spec.params.iter())
                .map(|(v, p)| format_go_val_expr(v, &p.kind))
                .collect();
            if is_err_tuple {
                let _ = writeln!(
                    code,
                    "\t\t\tfunc() (interface{{}}, bool) {{ v, e := {}({}); return v, e != nil }},",
                    mname,
                    arg_exprs.join(", ")
                );
            } else {
                let _ = writeln!(
                    code,
                    "\t\t\tfunc() (interface{{}}, bool) {{ return {}({}), false }},",
                    mname,
                    arg_exprs.join(", ")
                );
            }
        }
        code.push_str("\t\t}},\n");
    }
    code.push_str("\t}\n");

    code.push_str(GO_WITNESS_LOOP_TEMPLATE);
    Some(code)
}

pub(super) fn run_go_tier_a_witnesses(
    sandbox: &MutationSandbox,
    safe_source_rel: &str,
    original_code: &str,
    matched_fn: &FunctionSpan,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) -> Result<Option<String>, String> {
    let go_bin = resolve_go_bin();
    let go_available = ((go_bin.contains('/') || go_bin.contains('\\')) && Path::new(&go_bin).is_file())
        || resolve_on_path(&go_bin).is_some();
    if !go_available {
        return Ok(None);
    }

    let norm_rel = safe_source_rel.replace('\\', "/");
    if norm_rel.starts_with("vendor/") || norm_rel.contains("/vendor/") {
        return Ok(None);
    }
    let src_abs = sandbox.path().join(safe_source_rel);
    let Some(pkg_dir) = src_abs.parent() else {
        return Ok(None);
    };
    // Canonical containment guard prevents writing into junctioned/symlinked dirs pointing at live repo.
    if !path_is_within_root(pkg_dir, sandbox.path()) {
        return Ok(None);
    }
    let Some(sibling_vars) = go_pkg_dir_inspect_siblings(pkg_dir) else {
        return Ok(None);
    };

    let Some(spec) = analyze_go_target_with_extra_vars(
        original_code,
        safe_source_rel,
        matched_fn,
        Some(&sibling_vars),
    ) else {
        return Ok(None);
    };

    let mut renamed_mutants: Vec<(usize, String)> = Vec::new();
    for d in details.iter() {
        if d.status != "survived" || d.counterexample_witness.is_some() {
            continue;
        }
        if renamed_mutants.len() >= MAX_TIER_A_MUTANTS {
            break;
        }
        if let Some(msrc) = surviving_sources.get(&d.mutant_id) {
            let new_name = format!("_rebutWitMut_{}", d.mutant_id);
            if let Some(fn_src) = extract_go_mutant_fn_renamed(
                msrc,
                safe_source_rel,
                &spec.short_name,
                matched_fn,
                &new_name,
            ) {
                renamed_mutants.push((d.mutant_id, fn_src));
            }
        }
    }
    if renamed_mutants.is_empty() {
        return Ok(None);
    }

    let pools = build_param_pools(&spec.params, &spec.seeds);
    let tuples = build_candidate_tuples(&pools, MAX_WITNESS_CANDIDATES);
    if tuples.is_empty() {
        return Ok(None);
    }

    let nonce = generate_witness_nonce();
    let Ok(tmp_dir) = PrivateTempDirGuard::create(&nonce) else {
        return Ok(None);
    };
    let out_path = tmp_dir.path().join("out.ndjson");
    let Some(harness_code) =
        render_go_witness_harness(&spec, &renamed_mutants, &tuples, &out_path, &nonce)
    else {
        return Ok(None);
    };

    // IMPORTANT: Filename MUST NOT start with `_` or `.` (Go toolchain ignores `_*` files!).
    let seq = GO_WIT_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let gen_name = format!("rebut_witness_gen_{}_{}_test.go", std::process::id(), seq);
    let gen_path = pkg_dir.join(&gen_name);
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&gen_path)
    {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    let guard = GoHarnessFileGuard {
        path: gen_path.clone(),
        disarmed: false,
    };
    {
        use std::io::Write as IoWrite;
        if file.write_all(harness_code.as_bytes()).is_err() {
            guard
                .disarm_and_remove()
                .map_err(|e| format!("SANDBOX_RESTORE_ERROR (go witness cleanup): {}", e))?;
            return Ok(None);
        }
    }
    drop(file);

    let go_mod_dir = find_nearest_go_mod_dir(sandbox.path(), safe_source_rel);
    let has_go_mod = go_mod_dir.is_some();
    let cwd = go_mod_dir.unwrap_or_else(|| sandbox.path().to_path_buf());
    let pkg_arg = pkg_dir
        .strip_prefix(&cwd)
        .ok()
        .and_then(|rel| rel.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| format!("./{}", s.replace('\\', "/")))
        .unwrap_or_else(|| ".".to_string());

    let args = vec![
        "test".to_string(),
        "-count=1".to_string(),
        "-vet=off".to_string(),
        "-cpu=1".to_string(),
        "-timeout=3s".to_string(),
        "-run".to_string(),
        "^TestRebutWitnessInternal$".to_string(),
        pkg_arg,
    ];
    let mut cmd = build_resolved_command(&go_bin, &args);
    prep_strict_witness_cmd(&mut cmd);
    cmd.current_dir(&cwd)
        .env("CGO_ENABLED", "0")
        .env("GOPROXY", "off")
        .env("GOSUMDB", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOWORK", "off")
        .env("GOMEMLIMIT", "256MiB");
    if has_go_mod {
        cmd.env("GO111MODULE", "on");
    } else {
        cmd.env("GO111MODULE", "off")
            .env("GOPATH", tmp_dir.path().join("gopath"));
    }
    if std::env::var_os("GOCACHE").is_none()
        && std::env::var_os("HOME").is_none()
        && std::env::var_os("XDG_CACHE_HOME").is_none()
        && std::env::var_os("LOCALAPPDATA").is_none()
    {
        cmd.env("GOCACHE", tmp_dir.path().join("gocache"));
    }

    let (ok, code, out_log) = run_witness_cmd_with_timeout(&mut cmd, TIER_A_GO_TIMEOUT_MS);

    guard
        .disarm_and_remove()
        .map_err(|e| format!("SANDBOX_RESTORE_ERROR (go witness cleanup): {}", e))?;

    let debug_note = (!ok).then(|| {
        format!(
            "Tier-A Go witness driver exited {} for {}: {}",
            code,
            safe_source_rel,
            out_log.lines().take(3).collect::<Vec<_>>().join(" | ")
        )
    });

    let mut found = parse_authenticated_ndjson(&out_path, &nonce);
    apply_witness_records(details, &mut found);
    Ok(debug_note)
}

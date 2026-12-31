//! Single-Process Python Batch Mutation & Bytecode TCE Engine (`execution_mode: "python_inprocess"`).
//!
//! Eliminates `N + 1` cold CPython + `pytest` startup launches by running:
//!   1. Unconditional Entry-Trap reachability probe (verifying `__REBUT_PROBE__` in output),
//!   2. Trivial Compiler Equivalence (TCE) via normalized Python `CodeType` SHA-256 hashing
//!      (including Python 3.11+ `co_exceptiontable`, `0.0%` FP),
//!   3. All non-TCE-pruned mutants inside ONE warm `pytest.main()` process (evicting sandbox
//!      repo modules from `sys.modules` + clearing `linecache` + snapshotting/restoring
//!      `cwd`/`os.environ`/`sys.path`/`sys.argv`/`warnings.filters`/`logging` between mutants).
//!
//! Security & Fail-Closed Guarantees:
//! - Spec JSON containing the per-run sentinel nonce is unlinked immediately after reading
//!   (before importing `pytest` or running any user code) and `sys.argv[1:]` is cleared.
//! - Uses `class _RebutTimeout(BaseException)` so `except Exception:` cannot swallow timeouts.
//! - Guards Windows `PyThreadState_SetAsyncExc` watchdog with a lock + completion flag and
//!   clears pending async exceptions in `finally:`.
//! - Verifies exact `sentinel_count == 1`, wrapper `rc == 0`, and `executed > 0` on Entry-Trap
//!   and every `SURVIVED` mutant.
//! - Propagates sandbox restore errors fail-closed as `PyBatchRawOutcome::FatalError`.
//! - On any plugin/C-extension/collection anomaly, returns `PyBatchRawOutcome::Fallback`.

use super::probe::build_entry_trap_source;
use super::runners::{
    apply_python_env, build_django_runtests_args, build_python_runner_env, prep_runner_cmd,
    resolve_python_bin, sanitize_pytest_extra_args, should_disable_pytest_plugin_autoload,
};
use super::sandbox::{MutationSandbox, write_file_replacing};
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{FunctionSpan, MutantSpec};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static PY_BATCH_SEQ: AtomicU64 = AtomicU64::new(0);

const PY_BATCH_RUNNER_SCRIPT: &str = r#"import contextlib
import ctypes
import hashlib
import importlib
import json
import linecache
import logging
import os
import signal
import stat
import sys
import threading
import time
import types
import warnings

SENTINEL_PREFIX = "__REBUT_PY_BATCH_OK__:"


class _RebutTimeout(BaseException):
    """Subclasses BaseException so `except Exception:` cannot swallow mutant timeouts."""


class _CappedWriter:
    """Bounded stdout/stderr sink keeping tail chars so infinite print loops cannot OOM."""

    encoding = "utf-8"
    errors = "replace"

    def __init__(self, max_chars=4800):
        self._max = max_chars
        self._buf = ""

    def isatty(self):
        return False

    def write(self, s):
        if not s:
            return 0
        n = len(s)
        if n >= self._max:
            self._buf = s[-self._max:]
        else:
            combined = self._buf + s
            if len(combined) > self._max * 2:
                self._buf = combined[-self._max:]
            else:
                self._buf = combined
        return n

    def flush(self):
        pass

    def getvalue(self):
        return self._buf[-self._max:]


def _norm_code(co):
    consts = []
    for c in co.co_consts:
        if isinstance(c, types.CodeType):
            consts.append(("code", _norm_code(c)))
        else:
            consts.append((type(c).__name__, repr(c)))
    return (
        co.co_code.hex(),
        getattr(co, "co_exceptiontable", b"").hex(),
        tuple(consts),
        co.co_names,
        co.co_varnames,
        co.co_freevars,
        co.co_cellvars,
        co.co_argcount,
        getattr(co, "co_posonlyargcount", 0),
        co.co_kwonlyargcount,
        co.co_flags,
    )


def _tce_digest(src):
    try:
        co = compile(src, "<rebut_tce>", "exec")
    except SyntaxError as exc:
        return None, f"SyntaxError: {exc}"
    payload = repr(_norm_code(co)).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest(), None


def _evict_sandbox_modules(sandbox_norm, sandbox_prefix):
    """Evicts pure-Python sandbox modules. Returns False if a C-extension lives inside sandbox."""
    to_drop = []
    for name, mod in list(sys.modules.items()):
        if mod is None or name == "__main__":
            continue
        mf = getattr(mod, "__file__", None)
        if isinstance(mf, str) and mf:
            try:
                nm = os.path.normcase(os.path.realpath(mf))
            except OSError:
                nm = os.path.normcase(mf)
            if nm == sandbox_norm or nm.startswith(sandbox_prefix):
                if nm.endswith((".so", ".pyd", ".dll", ".dylib")):
                    return False
                to_drop.append(name)
                continue
        mp = getattr(mod, "__path__", None)
        if mp is not None:
            try:
                for p in list(mp):
                    nm = os.path.normcase(os.path.realpath(p))
                    if nm == sandbox_norm or nm.startswith(sandbox_prefix):
                        to_drop.append(name)
                        break
            except Exception:
                pass
    for name in to_drop:
        sys.modules.pop(name, None)
    for finder in sys.meta_path:
        if type(finder).__name__ == "RebutSandboxMetaFinder":
            clear_fn = getattr(finder, "clear_cache", None)
            if callable(clear_fn):
                clear_fn()
    linecache.clearcache()
    importlib.invalidate_caches()
    return True


class _RebutCountPlugin:
    def __init__(self):
        self.collected = 0
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.errors = 0
        self.saw_probe = False

    def pytest_sessionfinish(self, session):
        self.collected = getattr(session, "testscollected", self.collected)

    def pytest_collection_modifyitems(self, items):
        self.collected = len(items)

    def pytest_runtest_logreport(self, report):
        if not self.saw_probe:
            longrepr = getattr(report, "longreprtext", "") or str(getattr(report, "longrepr", "") or "")
            caperr = getattr(report, "capstderr", "") or ""
            capout = getattr(report, "capstdout", "") or ""
            if "__REBUT_PROBE__" in longrepr or "__REBUT_PROBE__" in caperr or "__REBUT_PROBE__" in capout:
                self.saw_probe = True
        if report.when == "call":
            if report.passed:
                self.passed += 1
            elif report.failed:
                self.failed += 1
            elif report.skipped:
                self.skipped += 1
        elif report.when in ("setup", "teardown") and report.failed:
            self.errors += 1

    @property
    def executed(self):
        return self.passed + self.failed + self.skipped + self.errors


def _set_async_exc(tid, exc_obj):
    try:
        res = ctypes.pythonapi.PyThreadState_SetAsyncExc(
            ctypes.c_ulong(tid), exc_obj
        )
        if res > 1:
            ctypes.pythonapi.PyThreadState_SetAsyncExc(
                ctypes.c_ulong(tid), ctypes.c_void_p(0)
            )
    except Exception:
        pass


def _run_pytest_once(pytest_mod, test_args, timeout_s, sandbox_dir):
    plugin = _RebutCountPlugin()
    buf = _CappedWriter(2400)
    timed_out = [False]
    finished = [False]
    lock = threading.Lock()
    timer = None
    prev_handler = None
    use_alarm = hasattr(signal, "SIGALRM") and os.name != "nt"
    main_tid = threading.get_ident()
    t0 = time.perf_counter()

    # Snapshot mutable process state so mutant i cannot pollute mutant i+1.
    saved_env = dict(os.environ)
    saved_path = list(sys.path)
    saved_argv = list(sys.argv)
    saved_warnings = list(warnings.filters)
    saved_log_handlers = list(logging.root.handlers)

    if use_alarm:
        def _alarm_handler(_signum, _frame):
            timed_out[0] = True
            raise _RebutTimeout("Mutant timed out")
        prev_handler = signal.signal(signal.SIGALRM, _alarm_handler)
        signal.alarm(max(1, int(timeout_s + 0.999)))
    else:
        def _win_watchdog():
            with lock:
                if finished[0]:
                    return
                timed_out[0] = True
                _set_async_exc(main_tid, ctypes.py_object(_RebutTimeout))
        timer = threading.Timer(max(0.5, float(timeout_s)), _win_watchdog)
        timer.daemon = True
        timer.start()

    rc = 3
    try:
        os.chdir(sandbox_dir)
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = int(pytest_mod.main(test_args, plugins=[plugin]))
    except _RebutTimeout:
        timed_out[0] = True
        rc = 124
    except SystemExit as exc:
        code = exc.code
        rc = int(code) if isinstance(code, int) else 1
    except Exception as exc:
        buf.write(f"\n[rebut batch exception: {type(exc).__name__}: {exc}]")
        rc = 3
    finally:
        with lock:
            finished[0] = True
        if use_alarm:
            signal.alarm(0)
            if prev_handler is not None:
                signal.signal(signal.SIGALRM, prev_handler)
        if timer is not None:
            timer.cancel()
        if not use_alarm:
            _set_async_exc(main_tid, ctypes.c_void_p(0))
        # Restore process state cleanly
        try:
            os.chdir(sandbox_dir)
        except OSError:
            pass
        os.environ.clear()
        os.environ.update(saved_env)
        sys.path[:] = saved_path
        sys.argv[:] = saved_argv
        warnings.filters[:] = saved_warnings
        logging.root.handlers[:] = saved_log_handlers

    duration_ms = int((time.perf_counter() - t0) * 1000.0)
    return {
        "rc": rc,
        "timed_out": bool(timed_out[0]),
        "duration_ms": duration_ms,
        "collected": plugin.collected,
        "executed": plugin.executed,
        "saw_probe": bool(plugin.saw_probe),
        "output": buf.getvalue(),
    }


def _write_atomic(path, content):
    parent = os.path.dirname(path) or "."
    tmp_path = os.path.join(parent, f".rebut_tmp_{os.getpid()}_{os.path.basename(path)}")
    with open(tmp_path, "w", encoding="utf-8", newline="") as f:
        f.write(content)
    try:
        if os.path.exists(path):
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except OSError:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def _emit(nonce, payload):
    sys.__stdout__.write(f"\n{SENTINEL_PREFIX}{nonce}:{json.dumps(payload)}\n")
    sys.__stdout__.flush()


def main():
    if len(sys.argv) < 2:
        return 2
    spec_path = sys.argv[1]
    with open(spec_path, "r", encoding="utf-8") as f:
        spec = json.load(f)
    # Remove spec file containing sentinel nonce immediately before importing pytest/user code
    try:
        os.remove(spec_path)
    except OSError:
        pass
    sys.argv[:] = [sys.argv[0]]

    nonce = spec["nonce"]
    sandbox_dir = os.path.realpath(spec["sandbox_dir"])
    sandbox_norm = os.path.normcase(sandbox_dir)
    sandbox_prefix = sandbox_norm.rstrip("\\/") + os.sep
    src_path = os.path.join(sandbox_dir, spec["source_rel"])
    orig_source = spec["orig_source"]
    test_target = spec["test_target"]
    extra_args = spec.get("extra_args") or []
    entry_trap_source = spec.get("entry_trap_source")
    primary_mutants = spec.get("primary_mutants") or []
    backfill_mutants = spec.get("backfill_mutants") or []
    max_viable = int(spec.get("max_viable", 8))
    per_run_timeout_s = max(0.5, float(spec.get("per_run_timeout_ms", 10000)) / 1000.0)

    os.chdir(sandbox_dir)
    try:
        import pytest
    except Exception as exc:
        _emit(nonce, {"status": "fallback", "reason": f"pytest import failed: {exc}"})
        return 0

    # Preserve repo pyproject.toml/pytest.ini `addopts` (never blank with `-o addopts=`).
    failfast_args = [
        "-q",
        "--no-header",
        "-p",
        "no:cacheprovider",
        "-p",
        "no:xdist",
        "-x",
        *extra_args,
        "--",
        test_target,
    ]

    try:
        # 1. Sound Entry-Trap reachability probe (MUST observe `__REBUT_PROBE__` in output)
        entry_trap_confirmed = False
        if entry_trap_source is not None:
            _write_atomic(src_path, entry_trap_source)
            if not _evict_sandbox_modules(sandbox_norm, sandbox_prefix):
                _emit(nonce, {"status": "fallback", "reason": "c_extension_in_sandbox"})
                return 0
            et_res = _run_pytest_once(pytest, failfast_args, per_run_timeout_s, sandbox_dir)
            if et_res["timed_out"] or et_res["rc"] == 124:
                _emit(nonce, {"status": "fallback", "reason": "entry_trap_timeout"})
                return 0
            if et_res["rc"] in (3, 4, 5):
                _emit(nonce, {"status": "fallback", "reason": f"entry_trap_pytest_rc={et_res['rc']}"})
                return 0
            if et_res["rc"] == 0:
                if et_res["executed"] > 0:
                    _emit(nonce, {"status": "pseudosweep"})
                    return 0
                _emit(nonce, {"status": "fallback", "reason": "entry_trap_zero_executed"})
                return 0
            if not et_res.get("saw_probe") and "__REBUT_PROBE__" not in et_res["output"]:
                _emit(nonce, {"status": "fallback", "reason": "entry_trap_missing_probe_marker"})
                return 0
            entry_trap_confirmed = True

        # 2. Bytecode TCE pre-pass (`0.0%` FP equivalent + duplicate detection)
        orig_digest, orig_err = _tce_digest(orig_source)
        if orig_err is not None:
            _emit(nonce, {"status": "fallback", "reason": f"orig_compile_error: {orig_err}"})
            return 0

        seen_digests = set()
        results = []
        viable_count = 0
        tce_pruned = 0

        def _eval_one(m):
            nonlocal viable_count, tce_pruned
            mid = m["idx"]
            msrc = m["mutated_source"]
            mdig, merr = _tce_digest(msrc)
            if merr is not None:
                results.append({
                    "idx": mid,
                    "tce_equivalent": False,
                    "tce_duplicate": False,
                    "passed": False,
                    "rc": 2,
                    "duration_ms": 0,
                    "output": merr,
                })
                return True
            if mdig == orig_digest:
                tce_pruned += 1
                results.append({
                    "idx": mid,
                    "tce_equivalent": True,
                    "tce_duplicate": False,
                    "passed": True,
                    "rc": 0,
                    "duration_ms": 0,
                    "output": "",
                })
                return True
            if mdig in seen_digests:
                tce_pruned += 1
                results.append({
                    "idx": mid,
                    "tce_equivalent": False,
                    "tce_duplicate": True,
                    "passed": True,
                    "rc": 0,
                    "duration_ms": 0,
                    "output": "",
                })
                return True
            seen_digests.add(mdig)

            _write_atomic(src_path, msrc)
            if not _evict_sandbox_modules(sandbox_norm, sandbox_prefix):
                _emit(nonce, {"status": "fallback", "reason": "c_extension_in_sandbox"})
                return False
            m_res = _run_pytest_once(pytest, failfast_args, per_run_timeout_s, sandbox_dir)
            rc = m_res["rc"]
            if rc in (3, 4, 5):
                _emit(nonce, {"status": "fallback", "reason": f"mutant_pytest_rc={rc}"})
                return False
            passed = (rc == 0 and not m_res["timed_out"])
            if passed and m_res["executed"] == 0:
                _emit(nonce, {"status": "fallback", "reason": "mutant_zero_executed"})
                return False
            results.append({
                "idx": mid,
                "tce_equivalent": False,
                "tce_duplicate": False,
                "passed": passed,
                "rc": 124 if m_res["timed_out"] else rc,
                "duration_ms": m_res["duration_ms"],
                "output": m_res["output"],
            })
            # Do NOT count rc==2 collection/syntax errors toward viable_count so backfill fills slots
            if rc != 2:
                viable_count += 1
            return True

        # Evaluate primary stratified round-robin batch first, then backfill only freed slots!
        for m in primary_mutants:
            if viable_count >= max_viable:
                break
            if not _eval_one(m):
                return 0
        if viable_count < max_viable:
            for m in backfill_mutants:
                if viable_count >= max_viable:
                    break
                if not _eval_one(m):
                    return 0

        _emit(nonce, {
            "status": "completed",
            "entry_trap_confirmed": entry_trap_confirmed,
            "tce_pruned": tce_pruned,
            "results": results,
        })
        return 0
    finally:
        try:
            _write_atomic(src_path, orig_source)
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
"#;

#[derive(Serialize)]
struct PyBatchMutantItem {
    idx: usize,
    mutated_source: String,
}

#[derive(Serialize)]
struct PyBatchSpec {
    nonce: String,
    sandbox_dir: String,
    source_rel: String,
    orig_source: String,
    test_target: String,
    extra_args: Vec<String>,
    entry_trap_source: Option<String>,
    primary_mutants: Vec<PyBatchMutantItem>,
    backfill_mutants: Vec<PyBatchMutantItem>,
    max_viable: usize,
    per_run_timeout_ms: u64,
}

#[derive(Deserialize)]
pub(crate) struct PyBatchMutantOutcome {
    pub(crate) idx: usize,
    #[serde(default)]
    pub(crate) tce_equivalent: bool,
    #[serde(default)]
    pub(crate) tce_duplicate: bool,
    pub(crate) passed: bool,
    pub(crate) rc: i32,
    #[serde(default)]
    pub(crate) duration_ms: u64,
    #[serde(default)]
    pub(crate) output: String,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct PyBatchResponse {
    status: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    entry_trap_confirmed: bool,
    #[serde(default)]
    tce_pruned: usize,
    #[serde(default)]
    results: Vec<PyBatchMutantOutcome>,
}

pub(crate) enum PyBatchRawOutcome {
    Completed {
        entry_trap_confirmed: bool,
        tce_pruned: usize,
        per_run_timeout_ms: u64,
        results: Vec<PyBatchMutantOutcome>,
    },
    Pseudosweep,
    FatalError(String),
    Fallback,
}

pub(crate) fn is_py_batch_disabled() -> bool {
    std::env::var("REBUT_DISABLE_PY_BATCH")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
}

fn generate_batch_nonce(seq: u64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}_{:x}_{:x}", std::process::id(), seq, nanos)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_python_inprocess_batch_raw(
    sb: &MutationSandbox,
    repo_path: &Path,
    resolved_source: &str,
    test_target: &str,
    original_code: &str,
    fn_span: &FunctionSpan,
    all_specs: &[MutantSpec],
    primary_count: usize,
    max_viable: usize,
    can_run_entry_probe: bool,
    extra_pytest_args: Option<&str>,
    runners_cfg: &RunnersConfig,
    baseline_ms: u64,
) -> PyBatchRawOutcome {
    if is_py_batch_disabled() || all_specs.is_empty() {
        return PyBatchRawOutcome::Fallback;
    }
    let Some(pyshim_dir) = sb.pyshim_dir() else {
        return PyBatchRawOutcome::Fallback;
    };
    let safe_file_rel = test_target.split("::").next().unwrap_or(test_target).trim();
    if build_django_runtests_args(sb.path(), safe_file_rel, "").is_some() {
        return PyBatchRawOutcome::Fallback;
    }

    let entry_trap_source = if can_run_entry_probe {
        build_entry_trap_source(original_code, resolved_source, "python", fn_span).map(|(s, _)| s)
    } else {
        None
    };

    let split_at = primary_count.min(all_specs.len());
    let primary_mutants: Vec<PyBatchMutantItem> = all_specs[..split_at]
        .iter()
        .enumerate()
        .map(|(idx, sp)| PyBatchMutantItem {
            idx,
            mutated_source: sp.mutated_source.clone(),
        })
        .collect();
    let backfill_mutants: Vec<PyBatchMutantItem> = all_specs[split_at..]
        .iter()
        .enumerate()
        .map(|(off, sp)| PyBatchMutantItem {
            idx: split_at + off,
            mutated_source: sp.mutated_source.clone(),
        })
        .collect();

    let seq = PY_BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = generate_batch_nonce(seq);
    let runner_script_path = pyshim_dir.join(format!("_rebut_py_batch_{}.py", seq));
    let spec_json_path = pyshim_dir.join(format!("_rebut_py_batch_spec_{}.json", seq));

    let extra_args_vec = sanitize_pytest_extra_args(extra_pytest_args);
    let per_run_timeout_ms = (baseline_ms.saturating_mul(runners_cfg.timeout_multiplier.max(1)))
        .max(runners_cfg.min_timeout_ms)
        .min(runners_cfg.max_timeout_ms);

    let batch_spec = PyBatchSpec {
        nonce: nonce.clone(),
        sandbox_dir: sb.path().to_string_lossy().to_string(),
        source_rel: resolved_source.to_string(),
        orig_source: original_code.to_string(),
        test_target: test_target.to_string(),
        extra_args: extra_args_vec,
        entry_trap_source,
        primary_mutants,
        backfill_mutants,
        max_viable: max_viable.max(1),
        per_run_timeout_ms,
    };

    let Ok(spec_text) = serde_json::to_string(&batch_spec) else {
        return PyBatchRawOutcome::Fallback;
    };
    if fs::write(&runner_script_path, PY_BATCH_RUNNER_SCRIPT).is_err() {
        return PyBatchRawOutcome::Fallback;
    }
    if fs::write(&spec_json_path, &spec_text).is_err() {
        let _ = fs::remove_file(&runner_script_path);
        return PyBatchRawOutcome::Fallback;
    }

    let py_bin = resolve_python_bin(sb.path(), repo_path);
    let py_env = build_python_runner_env(sb.path(), repo_path, true, Some(sb));
    let mut cmd = Command::new(&py_bin);
    prep_runner_cmd(&mut cmd, runners_cfg);
    cmd.arg("-B")
        .arg(&runner_script_path)
        .arg(&spec_json_path)
        .current_dir(sb.path());
    apply_python_env(&mut cmd, &py_env);
    if should_disable_pytest_plugin_autoload(sb.path(), safe_file_rel) {
        cmd.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
    }

    let total_timeout_ms = per_run_timeout_ms
        .saturating_mul((max_viable as u64).saturating_add(2))
        .min(runners_cfg.max_timeout_ms.saturating_mul(4))
        .max(15_000);

    let (ok, rc, raw_out) = crate::analyzers::mutation::process::run_cmd_with_timeout(&mut cmd, total_timeout_ms);
    let _ = fs::remove_file(&runner_script_path);
    let _ = fs::remove_file(&spec_json_path);
    if let Err(err) = write_file_replacing(&sb.path().join(resolved_source), original_code) {
        return PyBatchRawOutcome::FatalError(format!("SANDBOX_RESTORE_ERROR (fail-closed): {}", err));
    }

    if !ok || rc != 0 {
        return PyBatchRawOutcome::Fallback;
    }

    let marker = format!("__REBUT_PY_BATCH_OK__:{}:", nonce);
    let matches: Vec<&str> = raw_out
        .lines()
        .filter_map(|ln| ln.strip_prefix(&marker))
        .collect();
    if matches.len() != 1 {
        return PyBatchRawOutcome::Fallback;
    }

    let Ok(resp) = serde_json::from_str::<PyBatchResponse>(matches[0]) else {
        return PyBatchRawOutcome::Fallback;
    };

    match resp.status.as_str() {
        "pseudosweep" => PyBatchRawOutcome::Pseudosweep,
        "fallback" => {
PyBatchRawOutcome::Fallback
        }
        "completed" => PyBatchRawOutcome::Completed {
            entry_trap_confirmed: resp.entry_trap_confirmed,
            tce_pruned: resp.tce_pruned,
            per_run_timeout_ms,
            results: resp.results,
        },
        _ => PyBatchRawOutcome::Fallback,
    }
}

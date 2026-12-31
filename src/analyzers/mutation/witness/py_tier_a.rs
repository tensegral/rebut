//! Sandboxed 1-process Python Tier-A counterexample witness driver (`<200ms`).

use super::purity::WitnessSeeds;
use crate::analyzers::mutation::process::run_cmd_with_timeout;
use crate::analyzers::mutation::runners::{
    apply_python_env, build_python_runner_env, prep_runner_cmd,
};
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use crate::foundation::types::{CounterexampleWitness, FunctionSpan, MutantEvalDetail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static WITNESS_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_TIER_A_MUTANTS: usize = 5;
const TIER_A_TIMEOUT_MS: u64 = 1_500;

const WITNESS_DRIVER_PY: &str = r#"import builtins
import contextlib
import copy
import dataclasses
import enum
import importlib
import importlib.util
import inspect
import io
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import types
import typing

_ORIG_OPEN = builtins.open
_ALLOWED_WRITE_PATH = ""


def _install_sandbox_guards(allowed_out_path):
    global _ALLOWED_WRITE_PATH
    _ALLOWED_WRITE_PATH = os.path.normcase(os.path.abspath(allowed_out_path))

    def _blocked(*_args, **_kwargs):
        raise PermissionError("rebut witness sandbox blocked side-effecting call")

    def _guarded_open(file, mode="r", *args, **kwargs):
        m = str(mode) if mode is not None else "r"
        if any(ch in m for ch in ("w", "a", "x", "+")):
            raise PermissionError("rebut witness sandbox blocked write open()")
        return _ORIG_OPEN(file, mode, *args, **kwargs)

    builtins.open = _guarded_open
    io.open = _guarded_open
    socket.socket = _blocked
    socket.create_connection = _blocked
    subprocess.Popen = _blocked
    os.system = _blocked
    os.popen = _blocked
    os.remove = _blocked
    os.unlink = _blocked
    os.rename = _blocked
    os.replace = _blocked
    os.mkdir = _blocked
    os.makedirs = _blocked
    os.rmdir = _blocked
    shutil.rmtree = _blocked
    shutil.copy = _blocked
    shutil.copy2 = _blocked
    shutil.move = _blocked

    _orig_os_open = os.open
    _write_flags = (
        getattr(os, "O_WRONLY", 0)
        | getattr(os, "O_RDWR", 0)
        | getattr(os, "O_CREAT", 0)
        | getattr(os, "O_TRUNC", 0)
        | getattr(os, "O_APPEND", 0)
    )

    def _guarded_os_open(path, flags, *args, **kwargs):
        if flags & _write_flags:
            raise PermissionError("rebut witness sandbox blocked write os.open()")
        return _orig_os_open(path, flags, *args, **kwargs)

    os.open = _guarded_os_open

    if hasattr(sys, "addaudithook"):
        def _audit_hook(event, args):
            if event == "open":
                path_arg = args[0] if len(args) > 0 else None
                mode_arg = args[1] if len(args) > 1 else None
                flags_arg = args[2] if len(args) > 2 else 0
                is_write = (isinstance(mode_arg, str) and any(c in mode_arg for c in ("w", "a", "x", "+"))) or (
                    isinstance(flags_arg, int) and bool(flags_arg & _write_flags)
                )
                if is_write:
                    try:
                        norm_p = os.path.normcase(os.path.abspath(os.fspath(path_arg)))
                    except Exception:
                        norm_p = ""
                    if norm_p != _ALLOWED_WRITE_PATH:
                        raise PermissionError(f"rebut witness audit hook blocked write open: {event}")
            elif event in (
                "subprocess.Popen",
                "os.system",
                "os.remove",
                "os.unlink",
                "os.rename",
                "os.mkdir",
                "os.rmdir",
                "os.truncate",
                "os.chmod",
                "os.chown",
                "os.exec",
                "os.spawn",
                "os.fork",
                "socket.connect",
                "socket.bind",
                "socket.sendto",
                "socket.getaddrinfo",
                "shutil.rmtree",
                "shutil.copyfile",
                "shutil.move",
                "sqlite3.connect",
                "ctypes.dlopen",
                "ctypes.dlsym",
            ):
                raise PermissionError(f"rebut witness audit hook blocked {event}")

        sys.addaudithook(_audit_hook)


def _resolve_import_root_and_qualname(sandbox_root, source_rel):
    norm_rel = source_rel.replace("\\", "/")
    while norm_rel.startswith("./"):
        norm_rel = norm_rel[2:]
    norm_rel = norm_rel.lstrip("/")
    sb_abs = os.path.abspath(sandbox_root)
    sb_norm = os.path.normcase(sb_abs)
    abs_src = os.path.abspath(os.path.join(sb_abs, norm_rel))
    src_dir = os.path.dirname(abs_src)

    # Walk upward across `__init__.py` strictly INSIDE sandbox_root (never above/including sb_abs itself).
    stem = os.path.splitext(os.path.basename(abs_src))[0]
    pkg_parts = []
    cur = src_dir
    while True:
        cur_norm = os.path.normcase(cur)
        if cur_norm == sb_norm:
            break
        try:
            if os.path.commonpath([cur_norm, sb_norm]) != sb_norm:
                break
        except ValueError:
            break
        init_py = os.path.join(cur, "__init__.py")
        if os.path.isfile(init_py):
            pkg_parts.append(os.path.basename(cur))
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        else:
            break
    pkg_parts.reverse()
    import_root = cur
    if import_root not in sys.path:
        sys.path.insert(0, import_root)
    parent_pkg = ".".join(pkg_parts)
    if parent_pkg:
        try:
            importlib.import_module(parent_pkg)
        except Exception:
            pass
        qualname = parent_pkg + "." + stem
    else:
        qualname = stem
    return abs_src, parent_pkg, qualname


def _load_module_from_path(qualname, file_path):
    spec = importlib.util.spec_from_file_location(qualname, file_path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[qualname] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_mutant_module_in_memory(mut_qual, parent_pkg, abs_src, msrc):
    mod = types.ModuleType(mut_qual)
    mod.__file__ = abs_src
    mod.__package__ = parent_pkg
    sys.modules[mut_qual] = mod
    code = compile(msrc, abs_src, "exec")
    exec(code, mod.__dict__)
    return mod


_STR_TYPE_MAP = {
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "None": type(None),
    "Any": typing.Any,
    "typing.Any": typing.Any,
}


def _resolve_string_annotation(ann):
    if not isinstance(ann, str):
        return ann
    s = ann.strip()
    if s in _STR_TYPE_MAP:
        return _STR_TYPE_MAP[s]
    if "|" in s:
        parts = [p.strip() for p in s.split("|")]
        resolved = [_STR_TYPE_MAP.get(p) for p in parts]
        if all(r is not None for r in resolved):
            return typing.Union[tuple(resolved)]
    return ann


def _primitive_pool_for_annotation(ann, seeds, depth=0):
    if depth > 2:
        return None
    ann = _resolve_string_annotation(ann)
    ints = seeds.get("ints") or [0, 1, -1, 2]
    floats = seeds.get("floats") or [0.0, 1.0, -1.0, 0.5]
    strs = seeds.get("strs") or ["", "a", "other"]

    if ann is inspect.Parameter.empty or ann is typing.Any:
        out = []
        for v in ints[:5]:
            out.append(v)
        for v in floats[:2]:
            if v not in out:
                out.append(v)
        for v in strs[:2]:
            out.append(v)
        out.append([])
        return out

    origin = typing.get_origin(ann)
    args = typing.get_args(ann)

    if ann is bool:
        return [False, True]
    if ann is int:
        return list(ints[:8])
    if ann is float:
        return list(floats[:6]) + [float(x) for x in ints[:4]]
    if ann is str:
        return list(strs[:6])
    if ann is type(None):
        return [None]

    union_type = getattr(types, "UnionType", None)
    if origin is typing.Union or (union_type is not None and origin is union_type):
        non_none = [a for a in args if a is not type(None)]
        has_none = len(non_none) < len(args)
        if len(non_none) == 1:
            inner = _primitive_pool_for_annotation(non_none[0], seeds, depth + 1)
            if inner is None:
                return None
            return ([None] + inner) if has_none else inner
        return None

    if origin in (list, typing.Sequence, typing.Iterable):
        elem_ann = args[0] if args else int
        elem_pool = _primitive_pool_for_annotation(elem_ann, seeds, depth + 1)
        if elem_pool is None or not elem_pool:
            return None
        e0 = elem_pool[0]
        e1 = elem_pool[1] if len(elem_pool) > 1 else e0
        e2 = elem_pool[2] if len(elem_pool) > 2 else e1
        return [[], [e0], [e0, e1], [e1, e0], [e0, e1, e2]]

    if origin is tuple:
        if not args:
            return [(), (ints[0],), (ints[0], ints[1] if len(ints) > 1 else ints[0])]
        if len(args) == 2 and args[1] is Ellipsis:
            elem_pool = _primitive_pool_for_annotation(args[0], seeds, depth + 1)
            if elem_pool is None or not elem_pool:
                return None
            e0 = elem_pool[0]
            e1 = elem_pool[1] if len(elem_pool) > 1 else e0
            return [(), (e0,), (e0, e1)]
        pools = [_primitive_pool_for_annotation(a, seeds, depth + 1) for a in args]
        if any(p is None or not p for p in pools):
            return None
        t0 = tuple(p[0] for p in pools)
        t1 = tuple(p[1] if len(p) > 1 else p[0] for p in pools)
        return [t0, t1]

    if origin in (dict, typing.Mapping):
        k_ann = args[0] if len(args) >= 1 else str
        v_ann = args[1] if len(args) >= 2 else int
        if k_ann is not str:
            return None
        v_pool = _primitive_pool_for_annotation(v_ann, seeds, depth + 1)
        if v_pool is None or not v_pool:
            return None
        k0 = strs[0] if strs and strs[0] else "a"
        k1 = strs[1] if len(strs) > 1 and strs[1] else "b"
        v0 = v_pool[0]
        v1 = v_pool[1] if len(v_pool) > 1 else v0
        return [{}, {k0: v0}, {k0: v0, k1: v1}]

    if dataclasses.is_dataclass(ann) and isinstance(ann, type):
        fields = dataclasses.fields(ann)
        if not fields or len(fields) > 4:
            return None
        try:
            dc_hints = typing.get_type_hints(ann)
        except Exception:
            dc_hints = {}
        f_pools = []
        for f in fields:
            f_ann = dc_hints.get(f.name, f.type)
            fp = _primitive_pool_for_annotation(f_ann, seeds, depth + 1)
            if fp is None or not fp:
                return None
            f_pools.append(fp)
        objs = []
        try:
            objs.append(ann(*[fp[0] for fp in f_pools]))
            for idx, fp in enumerate(f_pools):
                if len(fp) > 1:
                    vals = [f_pools[j][0] for j in range(len(f_pools))]
                    vals[idx] = fp[1]
                    objs.append(ann(*vals))
        except Exception:
            return None
        return objs

    return None


def _build_candidate_calls(fn, seeds, max_tuples=24):
    try:
        sig = inspect.signature(fn)
    except Exception:
        return None
    try:
        hints = typing.get_type_hints(fn)
    except Exception:
        hints = {}

    params = []
    for p in sig.parameters.values():
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if p.name in ("self", "cls"):
            return None
        ann = hints.get(p.name, p.annotation)
        if ann is inspect.Parameter.empty and p.default is not inspect.Parameter.empty and p.default is not None:
            ann = type(p.default)
        pool = _primitive_pool_for_annotation(ann, seeds)
        if pool is None or not pool:
            return None
        params.append((p.name, p.kind, pool))

    if not params:
        return [([], {}, [])]
    if len(params) > 5:
        return None

    base_vals = []
    for _name, _kind, pool in params:
        chosen = pool[0]
        for v in pool:
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v != 0:
                chosen = v
                break
            if isinstance(v, str) and v != "":
                chosen = v
                break
            if isinstance(v, list) and len(v) > 0:
                chosen = v
                break
        base_vals.append(chosen)

    raw_combos = []
    seen = set()

    def _add_combo(vals):
        try:
            key = repr(vals)
        except Exception:
            return
        if key in seen or len(raw_combos) >= max_tuples:
            return
        seen.add(key)
        raw_combos.append(list(vals))

    _add_combo(base_vals)
    for i, (_name, _kind, pool) in enumerate(params):
        for v in pool:
            if len(raw_combos) >= max_tuples:
                break
            row = list(base_vals)
            row[i] = v
            _add_combo(row)

    if len(params) >= 2 and len(raw_combos) < max_tuples:
        for i in range(len(params)):
            for j in range(i + 1, len(params)):
                for vi in params[i][2][:4]:
                    for vj in params[j][2][:4]:
                        if len(raw_combos) >= max_tuples:
                            break
                        row = list(base_vals)
                        row[i] = vi
                        row[j] = vj
                        _add_combo(row)

    calls = []
    pnames = [name for name, _k, _p in params]
    for vals in raw_combos:
        pos = []
        kw = {}
        for (name, kind, _pool), v in zip(params, vals):
            if kind == inspect.Parameter.KEYWORD_ONLY:
                kw[name] = v
            else:
                pos.append(v)
        calls.append((pos, kw, pnames))
    return calls


class _StepLimitExceeded(BaseException):
    pass


def _run_bounded(fn, pos_args, kw_args, max_steps=50_000):
    steps = [0]

    def _tracer(frame, event, arg):
        if event == "line":
            steps[0] += 1
            if steps[0] > max_steps:
                raise _StepLimitExceeded()
        return _tracer

    buf_out = io.StringIO()
    buf_err = io.StringIO()
    sys.settrace(_tracer)
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            val = fn(*pos_args, **kw_args)
        return ("ok", val)
    except _StepLimitExceeded:
        return ("step_limit", None)
    except BaseException as exc:
        return ("exc", type(exc).__name__)
    finally:
        sys.settrace(None)


def _is_non_comparable_obj(val, depth=0):
    if depth > 6:
        return False
    if isinstance(val, (int, float, bool, str, bytes, type(None), enum.Enum)):
        return False
    if isinstance(val, (list, tuple, set)):
        return any(_is_non_comparable_obj(x, depth + 1) for x in val)
    if isinstance(val, dict):
        return any(_is_non_comparable_obj(k, depth + 1) or _is_non_comparable_obj(v, depth + 1) for k, v in val.items())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        try:
            return any(_is_non_comparable_obj(getattr(val, f.name), depth + 1) for f in dataclasses.fields(val))
        except Exception:
            return True
    try:
        r = repr(val)
    except Exception:
        return True
    return " object at 0x" in r


def _values_equal_nan_aware(a, b, depth=0):
    if depth > 8:
        return True
    # Cross-module structural value checks BEFORE strict `type(a) is not type(b)`
    # so same-file `@dataclass` / `Enum` / `NamedTuple` instances from orig_mod vs mut_mod compare cleanly.
    if (
        dataclasses.is_dataclass(a)
        and dataclasses.is_dataclass(b)
        and not isinstance(a, type)
        and not isinstance(b, type)
        and type(a).__name__ == type(b).__name__
    ):
        fa = [f.name for f in dataclasses.fields(a)]
        fb = [f.name for f in dataclasses.fields(b)]
        if fa != fb:
            return False
        return all(_values_equal_nan_aware(getattr(a, n), getattr(b, n), depth + 1) for n in fa)
    if isinstance(a, enum.Enum) and isinstance(b, enum.Enum) and type(a).__name__ == type(b).__name__:
        return a.name == b.name and _values_equal_nan_aware(a.value, b.value, depth + 1)
    if (
        isinstance(a, tuple)
        and isinstance(b, tuple)
        and hasattr(a, "_fields")
        and hasattr(b, "_fields")
        and type(a).__name__ == type(b).__name__
        and a._fields == b._fields
    ):
        return len(a) == len(b) and all(_values_equal_nan_aware(x, y, depth + 1) for x, y in zip(a, b))

    if type(a) is bool or type(b) is bool:
        return type(a) is type(b) and a == b
    if type(a) is float and type(b) is float:
        if math.isnan(a) and math.isnan(b):
            return True
        return a == b
    # Distinguish int vs float so Python `/` <-> `//` type changes surface on exact dividends too.
    if type(a) is not type(b):
        return False
    if isinstance(a, (list, tuple)):
        if len(a) != len(b):
            return False
        return all(_values_equal_nan_aware(x, y, depth + 1) for x, y in zip(a, b))
    if isinstance(a, dict):
        if len(a) != len(b) or set(a.keys()) != set(b.keys()):
            return False
        return all(_values_equal_nan_aware(a[k], b[k], depth + 1) for k in a)
    try:
        return bool(a == b)
    except Exception:
        return True


def _short_repr(val, max_len=60):
    try:
        r = repr(val)
    except Exception:
        r = f"<{type(val).__name__}>"
    if len(r) > max_len:
        return r[: max_len - 3] + "..."
    return r


def _format_call(fn_name, param_names, pos_args, kw_args):
    parts = []
    for i, v in enumerate(pos_args):
        if i < len(param_names):
            parts.append(f"{param_names[i]}={_short_repr(v, 24)}")
        else:
            parts.append(_short_repr(v, 24))
    for k, v in kw_args.items():
        parts.append(f"{k}={_short_repr(v, 24)}")
    s = f"{fn_name}(" + ", ".join(parts) + ")"
    return s if len(s) <= 80 else s[:77] + "..."


def main():
    if len(sys.argv) < 3:
        return 0
    req_path = sys.argv[1]
    out_path = sys.argv[2]

    with _ORIG_OPEN(req_path, "r", encoding="utf-8") as fh:
        req = json.load(fh)

    sandbox_root = req["sandbox_root"]
    source_rel = req["source_rel"]
    fn_name = req["fn_name"]
    seeds = req.get("seeds") or {}
    mutants = req.get("mutants") or []

    out_fh = _ORIG_OPEN(out_path, "w", encoding="utf-8")
    try:
        _install_sandbox_guards(out_path)
        abs_src, parent_pkg, orig_qual = _resolve_import_root_and_qualname(sandbox_root, source_rel)
        orig_mod = _load_module_from_path(orig_qual, abs_src)
        if orig_mod is None or not hasattr(orig_mod, fn_name):
            return 0
        head_fn = getattr(orig_mod, fn_name)
        if not inspect.isfunction(head_fn) or inspect.iscoroutinefunction(head_fn) or inspect.isgeneratorfunction(head_fn):
            return 0

        calls = _build_candidate_calls(head_fn, seeds, max_tuples=24)
        if not calls:
            return 0

        # Lazy head outcome memoization (only evaluates tuples as needed).
        head_cache = {}
        pid = os.getpid()

        for mut in mutants:
            mid = mut["id"]
            msrc = mut["source"]
            tmp_stem = f"_rebut_wit_{pid}_{mid}"
            mut_qual = (parent_pkg + "." + tmp_stem) if parent_pkg else tmp_stem
            try:
                mut_mod = _load_mutant_module_in_memory(mut_qual, parent_pkg, abs_src, msrc)
                if mut_mod is None or not hasattr(mut_mod, fn_name):
                    continue
                mut_fn = getattr(mut_mod, fn_name)

                for idx, (pos, kw, pnames) in enumerate(calls):
                    if idx not in head_cache:
                        head_cache[idx] = _run_bounded(head_fn, copy.deepcopy(pos), copy.deepcopy(kw))
                    h_res = head_cache[idx]
                    if h_res[0] == "step_limit":
                        continue
                    m_res = _run_bounded(mut_fn, copy.deepcopy(pos), copy.deepcopy(kw))
                    if m_res[0] == "step_limit":
                        continue
                    if h_res[0] == "ok" and m_res[0] == "ok":
                        if _is_non_comparable_obj(h_res[1]) and _is_non_comparable_obj(m_res[1]):
                            continue
                        if _values_equal_nan_aware(h_res[1], m_res[1]):
                            continue
                        h_str = _short_repr(h_res[1])
                        m_str = _short_repr(m_res[1])
                    elif h_res[0] == "exc" and m_res[0] == "exc":
                        if h_res[1] == m_res[1]:
                            continue
                        h_str = f"raises {h_res[1]}"
                        m_str = f"raises {m_res[1]}"
                    else:
                        h_str = _short_repr(h_res[1]) if h_res[0] == "ok" else f"raises {h_res[1]}"
                        m_str = _short_repr(m_res[1]) if m_res[0] == "ok" else f"raises {m_res[1]}"

                    rec = {
                        "mutant_id": mid,
                        "inputs_repr": _format_call(fn_name, pnames, pos, kw),
                        "head_outcome": h_str,
                        "mutant_outcome": m_str,
                    }
                    out_fh.write(json.dumps(rec) + "\n")
                    out_fh.flush()
                    break
            except Exception:
                continue
            finally:
                sys.modules.pop(mut_qual, None)
    finally:
        out_fh.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"#;

#[derive(Debug, Serialize)]
struct WitnessMutantReq {
    id: usize,
    source: String,
}

#[derive(Debug, Serialize)]
struct WitnessRequest {
    sandbox_root: String,
    source_rel: String,
    fn_name: String,
    seeds: WitnessSeeds,
    mutants: Vec<WitnessMutantReq>,
}

#[derive(Debug, Deserialize)]
struct WitnessRecord {
    mutant_id: usize,
    inputs_repr: String,
    head_outcome: String,
    mutant_outcome: String,
}

struct TempFilesGuard(Vec<PathBuf>);

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}



#[allow(clippy::too_many_arguments)]
pub(super) fn run_python_tier_a_witnesses(
    repo_path: &Path,
    sandbox: &MutationSandbox,
    runners_cfg: &RunnersConfig,
    py_bin: &str,
    safe_source_rel: &str,
    matched_fn: &FunctionSpan,
    seeds: WitnessSeeds,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) -> Option<String> {
    let mut mutants: Vec<WitnessMutantReq> = Vec::new();
    for d in details.iter() {
        if d.status != "survived" {
            continue;
        }
        if mutants.len() >= MAX_TIER_A_MUTANTS {
            break;
        }
        if let Some(msrc) = surviving_sources.get(&d.mutant_id) {
            mutants.push(WitnessMutantReq {
                id: d.mutant_id,
                source: msrc.clone(),
            });
        }
    }
    if mutants.is_empty() {
        return None;
    }

    let fn_short_name = matched_fn
        .name
        .split('.')
        .next_back()
        .unwrap_or(&matched_fn.name)
        .to_string();
    let req = WitnessRequest {
        sandbox_root: sandbox.path().to_string_lossy().to_string(),
        source_rel: safe_source_rel.to_string(),
        fn_name: fn_short_name,
        seeds,
        mutants,
    };

    let Ok(req_json) = serde_json::to_string(&req) else {
        return None;
    };

    let seq = WITNESS_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let driver_path = tmp.join(format!("rebut_wit_driver_{}_{}.py", pid, seq));
    let req_path = tmp.join(format!("rebut_wit_req_{}_{}.json", pid, seq));
    let out_path = tmp.join(format!("rebut_wit_out_{}_{}.ndjson", pid, seq));
    let _cleanup = TempFilesGuard(vec![driver_path.clone(), req_path.clone(), out_path.clone()]);

    if fs::write(&driver_path, WITNESS_DRIVER_PY).is_err() || fs::write(&req_path, req_json).is_err()
    {
        return None;
    }

    let py_env = build_python_runner_env(sandbox.path(), repo_path, true, Some(sandbox));
    let mut cmd = Command::new(py_bin);
    prep_runner_cmd(&mut cmd, runners_cfg);
    apply_python_env(&mut cmd, &py_env);
    cmd.arg("-B")
        .arg(&driver_path)
        .arg(&req_path)
        .arg(&out_path)
        .current_dir(sandbox.path());

    let (ok, code, out_log) = run_cmd_with_timeout(&mut cmd, TIER_A_TIMEOUT_MS);
    let debug_note = if !ok {
        Some(format!(
            "Tier-A Python witness driver exited {} for {}: {}",
            code,
            safe_source_rel,
            out_log.lines().take(3).collect::<Vec<_>>().join(" | ")
        ))
    } else {
        None
    };

    let Ok(raw_out) = fs::read_to_string(&out_path) else {
        return debug_note;
    };
    let mut found: HashMap<usize, WitnessRecord> = HashMap::new();
    for line in raw_out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<WitnessRecord>(t) {
            found.insert(rec.mutant_id, rec);
        }
    }

    for d in details.iter_mut() {
        if d.status == "survived"
            && let Some(rec) = found.remove(&d.mutant_id)
        {
            let hint = format!(
                "{} => head={} vs mutant={}. Verify which output matches the specification and add a regression test.",
                rec.inputs_repr, rec.head_outcome, rec.mutant_outcome
            );
            d.counterexample_witness = Some(CounterexampleWitness {
                kind: "runtime_counterexample".to_string(),
                inputs_repr: rec.inputs_repr,
                head_outcome: Some(rec.head_outcome),
                mutant_outcome: Some(rec.mutant_outcome),
                hint,
            });
        }
    }
    debug_note
}

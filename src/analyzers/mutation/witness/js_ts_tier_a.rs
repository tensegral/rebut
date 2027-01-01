//! Zero-escape 1-process Node.js Tier-A counterexample witness driver for JavaScript & TypeScript
//! (`<= 4/6` internal fan-out).
//!
//! Security & determinism invariants:
//! - Isolated V8 `vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false }, microtaskMode: 'afterEvaluate' })`
//!   with ZERO host-realm objects injected and a fresh context per head + per mutant.
//! - Snapshots guest intrinsics inside an IIFE before user code runs, poisons `Math.random`/`Date`,
//!   and attaches the invoker as a non-writable, non-configurable nonce-keyed property.
//! - Strict JSON-string host<->guest boundary; `50 ms` V8 timeout on BOTH module load and every call.
//! - Host spawned with `--disallow-code-generation-from-strings`, `--max-old-space-size=256`,
//!   `--no-warnings`, strict env scrubbing (`NODE_OPTIONS` removed), and `0o700` private temp dir.
//! - Mandatory consecutive 2x determinism verification (`h1 == h2`, `m1 == m2`, `h1 != m1`),
//!   codepoint-safe truncation, bounded Map/Set formatting, and cryptographic nonce NDJSON auth.

use super::common::{
    MAX_TIER_A_MUTANTS, MAX_WITNESS_CANDIDATES, PrivateTempDirGuard, WitnessVal,
    apply_witness_records, build_candidate_tuples, generate_witness_nonce,
    parse_authenticated_ndjson,
};
use super::polyglot_ast::{
    analyze_js_ts_target, build_param_pools, normalize_js_ts_exports_for_vm,
};
use crate::analyzers::mutation::runners::{
    build_resolved_command, prep_strict_witness_cmd, resolve_on_path, run_witness_cmd_with_timeout,
};
use crate::foundation::types::{FunctionSpan, MutantEvalDetail};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;

const TIER_A_JS_TIMEOUT_MS: u64 = 4_000;

const WITNESS_DRIVER_CJS: &str = r#"'use strict';
const fs = require('fs');
const vm = require('vm');
const mod = require('module');

process.on('unhandledRejection', () => {});

function buildGuestPrelude(invKey) {
  return `
var module = { exports: Object.create(null) };
var exports = module.exports;
(function() {
  var _JSONParse = JSON.parse;
  var _JSONStringify = JSON.stringify;
  var _ArrayIsArray = Array.isArray;
  var _ObjectKeys = Object.keys;
  var _ObjectGetProto = Object.getPrototypeOf;
  var _ObjectProto = Object.prototype;
  var _ObjectDefineProperty = Object.defineProperty;
  var _NumberIsNaN = Number.isNaN;
  var _Map = Map;
  var _Set = Set;
  var _Error = Error;
  try {
    _ObjectDefineProperty(Math, 'random', {
      value: function() { throw new _Error('nondeterministic'); },
      writable: false, configurable: false
    });
  } catch (_e) {}
  try {
    _ObjectDefineProperty(globalThis, 'Date', {
      value: function() { throw new _Error('nondeterministic'); },
      writable: false, configurable: false
    });
  } catch (_e) {}

  function _norm(v, depth, seen) {
    if (depth > 6) return { t: 'non_comparable' };
    if (v === undefined) return { t: 'undef' };
    if (v === null) return { t: 'null' };
    var tp = typeof v;
    if (tp === 'boolean' || tp === 'string') return { t: 'prim', v: v };
    if (tp === 'bigint') return { t: 'bigint', v: v.toString() };
    if (tp === 'number') {
      if (_NumberIsNaN(v)) return { t: 'nan' };
      if (v === Infinity) return { t: 'inf' };
      if (v === -Infinity) return { t: 'ninf' };
      return { t: 'prim', v: v === 0 ? 0 : v };
    }
    if (tp === 'function' || tp === 'symbol') return { t: 'non_comparable' };
    if (typeof v.then === 'function') return { t: 'non_comparable' };
    if (seen.indexOf(v) !== -1) return { t: 'non_comparable' };
    seen.push(v);
    try {
      if (_ArrayIsArray(v)) {
        if (v.length > 64) return { t: 'non_comparable' };
        var arr = [];
        for (var i = 0; i < v.length; i++) {
          var el = _norm(v[i], depth + 1, seen);
          if (el.t === 'non_comparable') return el;
          arr.push(el);
        }
        return { t: 'arr', v: arr };
      }
      if (v instanceof _Map) {
        if (v.size > 32) return { t: 'non_comparable' };
        var entries = [];
        v.forEach(function(val, key) {
          entries.push([_norm(key, depth + 1, seen), _norm(val, depth + 1, seen)]);
        });
        for (var mi = 0; mi < entries.length; mi++) {
          if (entries[mi][0].t === 'non_comparable' || entries[mi][1].t === 'non_comparable') {
            return { t: 'non_comparable' };
          }
        }
        entries.sort(function(a, b) {
          var sa = _JSONStringify(a[0]);
          var sb = _JSONStringify(b[0]);
          return sa < sb ? -1 : (sa > sb ? 1 : 0);
        });
        return { t: 'map', v: entries };
      }
      if (v instanceof _Set) {
        if (v.size > 32) return { t: 'non_comparable' };
        var items = [];
        v.forEach(function(val) { items.push(_norm(val, depth + 1, seen)); });
        for (var si = 0; si < items.length; si++) {
          if (items[si].t === 'non_comparable') return { t: 'non_comparable' };
        }
        items.sort(function(a, b) {
          var sa = _JSONStringify(a);
          var sb = _JSONStringify(b);
          return sa < sb ? -1 : (sa > sb ? 1 : 0);
        });
        return { t: 'set', v: items };
      }
      var proto = _ObjectGetProto(v);
      if (proto !== _ObjectProto && proto !== null) {
        return { t: 'non_comparable' };
      }
      var keys = _ObjectKeys(v).sort();
      if (keys.length > 32) return { t: 'non_comparable' };
      var out = [];
      for (var ki = 0; ki < keys.length; ki++) {
        var kk = keys[ki];
        var ev = _norm(v[kk], depth + 1, seen);
        if (ev.t === 'non_comparable') return ev;
        out.push([kk, ev]);
      }
      return { t: 'obj', v: out };
    } finally {
      seen.pop();
    }
  }

  _ObjectDefineProperty(globalThis, ${JSON.stringify(invKey)}, {
    value: function(argsJson) {
      var target = globalThis[${JSON.stringify(invKey + '_fn')}];
      if (typeof target !== 'function') {
        return _JSONStringify({ status: 'missing' });
      }
      var parsed = _JSONParse(argsJson);
      try {
        var r = target.apply(undefined, parsed);
        var norm = _norm(r, 0, []);
        if (norm.t === 'non_comparable') {
          return _JSONStringify({ status: 'non_comparable' });
        }
        return _JSONStringify({ status: 'ok', norm: norm });
      } catch (e) {
        var ename = (e && typeof e === 'object' && typeof e.name === 'string' && e.name) ? e.name : 'Error';
        return _JSONStringify({ status: 'exc', name: ename });
      }
    },
    writable: false,
    configurable: false
  });
})();
`;
}

function prepareSource(rawSrc, isTs) {
  if (!isTs) return rawSrc;
  if (typeof mod.stripTypeScriptTypes !== 'function') return null;
  try {
    return mod.stripTypeScriptTypes(rawSrc, { mode: 'strip' });
  } catch (_e) {
    return null;
  }
}

function createIsolatedFnContext(jsSource, fnName, invKey) {
  const ctx = vm.createContext(Object.create(null), {
    codeGeneration: { strings: false, wasm: false },
    microtaskMode: 'afterEvaluate',
  });
  vm.runInContext(buildGuestPrelude(invKey), ctx, { timeout: 50 });
  const fnProp = JSON.stringify(invKey + '_fn');
  const exportBind =
    '\n;globalThis[' + fnProp + '] = (typeof ' + fnName + ' === "function" ? ' + fnName +
    ' : (module && module.exports && typeof module.exports[' + JSON.stringify(fnName) + '] === "function"' +
    ' ? module.exports[' + JSON.stringify(fnName) + ']' +
    ' : (exports && typeof exports[' + JSON.stringify(fnName) + '] === "function"' +
    ' ? exports[' + JSON.stringify(fnName) + ']' +
    ' : (typeof (module && module.exports) === "function" ? module.exports : undefined))));\n';
  vm.runInContext(jsSource + exportBind, ctx, { timeout: 50 });
  return ctx;
}

function runCallInContext(ctx, invKey, argsJson) {
  try {
    const expr = 'globalThis[' + JSON.stringify(invKey) + '](' + JSON.stringify(argsJson) + ')';
    const raw = vm.runInContext(expr, ctx, { timeout: 50 });
    if (typeof raw !== 'string') return { status: 'non_comparable' };
    return JSON.parse(raw);
  } catch (_e) {
    return { status: 'timeout' };
  }
}

function truncCodepoints(s, maxLen) {
  const chars = Array.from(String(s));
  if (chars.length <= maxLen) return chars.join('');
  return chars.slice(0, Math.max(0, maxLen - 3)).join('') + '...';
}

function formatNorm(n, depth) {
  if (depth > 6 || !n || typeof n !== 'object') return '?';
  switch (n.t) {
    case 'undef': return 'undefined';
    case 'null': return 'null';
    case 'nan': return 'NaN';
    case 'inf': return 'Infinity';
    case 'ninf': return '-Infinity';
    case 'bigint': return String(n.v) + 'n';
    case 'prim': return typeof n.v === 'string' ? JSON.stringify(n.v) : String(n.v);
    case 'arr':
      if (!Array.isArray(n.v)) return '?';
      return '[' + n.v.slice(0, 12).map(function(x) { return formatNorm(x, depth + 1); }).join(', ') + ']';
    case 'obj':
      if (!Array.isArray(n.v)) return '?';
      return '{' + n.v.slice(0, 8).map(function(p) {
        return Array.isArray(p) && p.length === 2 ? String(p[0]) + ': ' + formatNorm(p[1], depth + 1) : '?';
      }).join(', ') + '}';
    case 'map':
      if (!Array.isArray(n.v)) return '?';
      return 'Map{' + n.v.slice(0, 6).map(function(p) {
        return Array.isArray(p) && p.length === 2 ? formatNorm(p[0], depth + 1) + '=>' + formatNorm(p[1], depth + 1) : '?';
      }).join(', ') + '}';
    case 'set':
      if (!Array.isArray(n.v)) return '?';
      return 'Set{' + n.v.slice(0, 6).map(function(x) { return formatNorm(x, depth + 1); }).join(', ') + '}';
    default: return '?';
  }
}

function formatOutcome(res) {
  let s;
  if (res.status === 'ok') s = formatNorm(res.norm, 0);
  else if (res.status === 'exc') s = 'throws ' + String(res.name || 'Error');
  else return '';
  return truncCodepoints(s, 60);
}

function formatArgShort(v) {
  let s = JSON.stringify(v);
  if (typeof s !== 'string') s = String(v);
  return truncCodepoints(s, 24);
}

function formatCall(fnName, pnames, args) {
  const parts = [];
  for (let i = 0; i < args.length; i++) {
    if (i < pnames.length) parts.push(pnames[i] + '=' + formatArgShort(args[i]));
    else parts.push(formatArgShort(args[i]));
  }
  return truncCodepoints(fnName + '(' + parts.join(', ') + ')', 80);
}

function main() {
  if (process.argv.length < 4) return 0;
  const reqPath = process.argv[2];
  const outPath = process.argv[3];
  const req = JSON.parse(fs.readFileSync(reqPath, 'utf8'));
  const invKey = '__rebut_inv_' + String(req.nonce || '0');

  const headJs = prepareSource(req.head_source, req.is_ts);
  if (headJs === null) return 0;

  let headCtx;
  try {
    headCtx = createIsolatedFnContext(headJs, req.fn_name, invKey);
  } catch (_e) {
    return 0;
  }

  const headCache = new Map();
  const candidates = req.candidates || [];
  const pnames = req.param_names || [];
  const fd = fs.openSync(outPath, 'w');

  try {
    for (const mut of (req.mutants || [])) {
      const mutJs = prepareSource(mut.source, req.is_ts);
      if (mutJs === null) continue;
      let mutCtx;
      try {
        mutCtx = createIsolatedFnContext(mutJs, req.fn_name, invKey);
      } catch (_e) {
        continue;
      }

      let mutConsecTimeouts = 0;
      for (let i = 0; i < candidates.length; i++) {
        const argsJson = JSON.stringify(candidates[i]);
        let hEntry = headCache.get(i);
        if (!hEntry) {
          // Consecutive 2x head determinism check prevents period-2 shared-state FP.
          const h1 = runCallInContext(headCtx, invKey, argsJson);
          if (h1.status !== 'ok' && h1.status !== 'exc') {
            hEntry = { ok: false };
          } else {
            const h2 = runCallInContext(headCtx, invKey, argsJson);
            const hs1 = JSON.stringify(h1);
            hEntry = (JSON.stringify(h2) === hs1) ? { ok: true, res: h1, ser: hs1 } : { ok: false };
          }
          headCache.set(i, hEntry);
        }
        if (!hEntry.ok) continue;

        const m1 = runCallInContext(mutCtx, invKey, argsJson);
        if (m1.status === 'timeout') {
          mutConsecTimeouts++;
          if (mutConsecTimeouts >= 3) break;
          continue;
        }
        mutConsecTimeouts = 0;
        if (m1.status !== 'ok' && m1.status !== 'exc') continue;

        const ms1 = JSON.stringify(m1);
        if (hEntry.ser === ms1) continue;

        // Consecutive 2x mutant determinism verification with fresh JSON-parsed inputs.
        const m2 = runCallInContext(mutCtx, invKey, argsJson);
        if (JSON.stringify(m2) !== ms1) continue;

        const hDisp = formatOutcome(hEntry.res);
        const mDisp = formatOutcome(m1);
        if (!hDisp || !mDisp || hDisp === mDisp) continue;

        const rec = {
          nonce: req.nonce,
          mutant_id: mut.id,
          inputs_repr: formatCall(req.fn_name, pnames, candidates[i]),
          head_outcome: hDisp,
          mutant_outcome: mDisp,
        };
        fs.writeSync(fd, JSON.stringify(rec) + '\n');
        break;
      }
    }
  } finally {
    fs.closeSync(fd);
  }
  return 0;
}

process.exitCode = main();
"#;

#[derive(Debug, Serialize)]
struct JsWitnessMutantReq {
    id: usize,
    source: String,
}

#[derive(Debug, Serialize)]
struct JsWitnessRequest {
    nonce: String,
    fn_name: String,
    is_ts: bool,
    head_source: String,
    param_names: Vec<String>,
    candidates: Vec<Vec<serde_json::Value>>,
    mutants: Vec<JsWitnessMutantReq>,
}

fn witness_val_to_json(val: &WitnessVal) -> serde_json::Value {
    match val {
        WitnessVal::Bool(b) => serde_json::Value::Bool(*b),
        WitnessVal::Int(i) => serde_json::json!(i),
        WitnessVal::Float(f) => serde_json::json!(f),
        WitnessVal::Str(s) => serde_json::Value::String(s.clone()),
        WitnessVal::SliceInt(v) => serde_json::json!(v),
        WitnessVal::SliceStr(v) => serde_json::json!(v),
        WitnessVal::SliceBool(v) => serde_json::json!(v),
        WitnessVal::SliceFloat(v) => serde_json::json!(v),
    }
}

pub(super) fn run_js_ts_tier_a_witnesses(
    safe_source_rel: &str,
    lang: &str,
    original_code: &str,
    matched_fn: &FunctionSpan,
    details: &mut [MutantEvalDetail],
    surviving_sources: &HashMap<usize, String>,
) -> Option<String> {
    resolve_on_path("node")?;
    let spec = analyze_js_ts_target(original_code, safe_source_rel, lang, matched_fn)?;
    let head_source = normalize_js_ts_exports_for_vm(original_code, safe_source_rel, lang)?;

    let mut mutants = Vec::new();
    for d in details.iter() {
        if d.status != "survived" || d.counterexample_witness.is_some() {
            continue;
        }
        if mutants.len() >= MAX_TIER_A_MUTANTS {
            break;
        }
        if let Some(msrc) = surviving_sources.get(&d.mutant_id)
            && let Some(norm_mut) = normalize_js_ts_exports_for_vm(msrc, safe_source_rel, lang)
        {
            mutants.push(JsWitnessMutantReq {
                id: d.mutant_id,
                source: norm_mut,
            });
        }
    }
    if mutants.is_empty() {
        return None;
    }

    let pools = build_param_pools(&spec.params, &spec.seeds);
    let tuples = build_candidate_tuples(&pools, MAX_WITNESS_CANDIDATES);
    if tuples.is_empty() {
        return None;
    }
    let candidates: Vec<Vec<serde_json::Value>> = tuples
        .iter()
        .map(|row| row.iter().map(witness_val_to_json).collect())
        .collect();
    let param_names: Vec<String> = spec.params.iter().map(|p| p.name.clone()).collect();

    let lower = safe_source_rel.to_ascii_lowercase();
    let is_ts = lang == "typescript"
        || lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts");

    let nonce = generate_witness_nonce();
    let req = JsWitnessRequest {
        nonce: nonce.clone(),
        fn_name: spec.short_name,
        is_ts,
        head_source,
        param_names,
        candidates,
        mutants,
    };
    let req_json = serde_json::to_string(&req).ok()?;

    let tmp_dir = PrivateTempDirGuard::create(&nonce).ok()?;
    let driver_path = tmp_dir.path().join("driver.cjs");
    let req_path = tmp_dir.path().join("req.json");
    let out_path = tmp_dir.path().join("out.ndjson");
    if fs::write(&driver_path, WITNESS_DRIVER_CJS).is_err() || fs::write(&req_path, req_json).is_err()
    {
        return None;
    }

    let args = vec![
        "--disallow-code-generation-from-strings".to_string(),
        "--max-old-space-size=256".to_string(),
        "--no-warnings".to_string(),
        driver_path.to_string_lossy().to_string(),
        req_path.to_string_lossy().to_string(),
        out_path.to_string_lossy().to_string(),
    ];
    let mut cmd = build_resolved_command("node", &args);
    prep_strict_witness_cmd(&mut cmd);
    cmd.current_dir(tmp_dir.path());

    let (ok, code, out_log) = run_witness_cmd_with_timeout(&mut cmd, TIER_A_JS_TIMEOUT_MS);
    let debug_note = (!ok).then(|| {
        format!(
            "Tier-A JS/TS witness driver exited {} for {}: {}",
            code,
            safe_source_rel,
            out_log.lines().take(3).collect::<Vec<_>>().join(" | ")
        )
    });

    let mut found = parse_authenticated_ndjson(&out_path, &nonce);
    apply_witness_records(details, &mut found);
    debug_note
}

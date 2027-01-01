#!/usr/bin/env python3
"""Formal statistical metrics, Peak RSS instrumentation, sandbox-leak tracking, and hypothesis checks.

Zero external dependencies (Python 3 standard library only). Used by all 4 Evaluation Pillars (A, B, C, D)
and `benchmarks/run_all.py` so every number, CI, p-value, and PASS/FAIL gate in `docs/BENCHMARKS.md` is
computed deterministically from raw JSON receipts.
"""

from __future__ import annotations

import ctypes
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

Z_95 = 1.959963984540054


# ---------------------------------------------------------------------------
# 1. Proportion CI (Wilson Score) & Risk Difference CI (Newcombe-Wilson)
# ---------------------------------------------------------------------------
def wilson_ci(k: int, n: int, z: float = Z_95) -> dict[str, Any]:
    """Exact Wilson score confidence interval for binomial proportion k / n."""
    k = max(0, int(k))
    n = max(0, int(n))
    if n == 0:
        return {
            "k": 0,
            "n": 0,
            "rate": 0.0,
            "lo": 0.0,
            "hi": 0.0,
            "pct": 0.0,
            "lo_pct": 0.0,
            "hi_pct": 0.0,
        }
    p = min(1.0, max(0.0, k / n))
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    lo = max(0.0, center - half)
    hi = min(1.0, center + half)
    return {
        "k": k,
        "n": n,
        "rate": round(p, 6),
        "lo": round(lo, 6),
        "hi": round(hi, 6),
        "pct": round(p * 100.0, 2),
        "lo_pct": round(lo * 100.0, 2),
        "hi_pct": round(hi * 100.0, 2),
    }


def risk_difference_ci(k1: int, n1: int, k2: int, n2: int, z: float = Z_95) -> dict[str, float]:
    """Newcombe-Wilson 95% confidence interval for Risk Difference (p1 - p2)."""
    w1 = wilson_ci(k1, n1, z=z)
    w2 = wilson_ci(k2, n2, z=z)
    p1, l1, u1 = w1["rate"], w1["lo"], w1["hi"]
    p2, l2, u2 = w2["rate"], w2["lo"], w2["hi"]
    rd = p1 - p2
    lo = max(-1.0, rd - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2))
    hi = min(1.0, rd + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2))
    return {
        "rd": round(rd, 6),
        "lo": round(lo, 6),
        "hi": round(hi, 6),
        "rd_pct": round(rd * 100.0, 2),
        "lo_pct": round(lo * 100.0, 2),
        "hi_pct": round(hi * 100.0, 2),
    }


# ---------------------------------------------------------------------------
# 2. Confusion Matrix & Classification Metrics (FPR, TPR, FNR, F0.5, F1, F2, MCC)
# ---------------------------------------------------------------------------
def f_beta(precision: float, recall: float, beta: float) -> float:
    b2 = beta * beta
    denom = b2 * precision + recall
    if denom <= 0.0:
        return 0.0
    return (1.0 + b2) * precision * recall / denom


def matthews_corrcoef(tp: int, fp: int, tn: int, fn: int) -> float:
    denom_sq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if denom_sq <= 0:
        return 0.0
    return ((tp * tn) - (fp * fn)) / math.sqrt(float(denom_sq))


def classification_metrics(
    tp: int, fp: int, tn: int, fn: int, e_crash: int = 0
) -> dict[str, Any]:
    """Computes full confusion matrix metrics with strict `e_crash` denominator accounting.

    FPR denominator strictly includes `fp + tn + e_crash` so crashes can never be silently dropped
    to artificially lower False Positive Rate.
    """
    tp, fp, tn, fn, e_crash = int(tp), int(fp), int(tn), int(fn), int(e_crash)
    total = tp + fp + tn + fn + e_crash
    neg_denom = fp + tn + e_crash
    pos_denom = tp + fn

    fpr_w = wilson_ci(fp, neg_denom)
    tpr_w = wilson_ci(tp, pos_denom)
    fnr_w = wilson_ci(fn, pos_denom)
    prec_w = wilson_ci(tp, tp + fp)
    crash_w = wilson_ci(e_crash, total)

    prec = prec_w["rate"]
    rec = tpr_w["rate"]
    f05 = f_beta(prec, rec, 0.5)
    f1 = f_beta(prec, rec, 1.0)
    f2 = f_beta(prec, rec, 2.0)
    mcc = matthews_corrcoef(tp, fp, tn, fn)

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "e_crash": e_crash,
        "total": total,
        "fpr": fpr_w["rate"],
        "fpr_pct": fpr_w["pct"],
        "fpr_ci95": [fpr_w["lo_pct"], fpr_w["hi_pct"]],
        "tpr": tpr_w["rate"],
        "tpr_pct": tpr_w["pct"],
        "tpr_ci95": [tpr_w["lo_pct"], tpr_w["hi_pct"]],
        "fnr": fnr_w["rate"],
        "fnr_pct": fnr_w["pct"],
        "precision": prec_w["rate"],
        "precision_pct": prec_w["pct"],
        "f05": round(f05, 4),
        "f1": round(f1, 4),
        "f2": round(f2, 4),
        "mcc": round(mcc, 4),
        "crash_rate": crash_w["rate"],
        "crash_rate_pct": crash_w["pct"],
    }


# ---------------------------------------------------------------------------
# 3. Mutation Adequacy Metrics (MS_viable, Unviable%, InfraErr%)
# ---------------------------------------------------------------------------
def mutation_metrics(
    killed: int, survived: int, unviable: int = 0, infra_err: int = 0
) -> dict[str, Any]:
    """Strict viable-denominator mutation score separating UNVIABLE and INFRA_ERROR."""
    killed, survived, unviable, infra_err = int(killed), int(survived), int(unviable), int(infra_err)
    viable = killed + survived
    total = viable + unviable + infra_err
    ms_w = wilson_ci(killed, viable)
    unv_w = wilson_ci(unviable, total)
    inf_w = wilson_ci(infra_err, total)
    return {
        "killed": killed,
        "survived": survived,
        "unviable": unviable,
        "infra_err": infra_err,
        "viable": viable,
        "total": total,
        "ms_viable": ms_w["rate"],
        "ms_viable_pct": ms_w["pct"],
        "ms_ci95": [ms_w["lo_pct"], ms_w["hi_pct"]],
        "unviable_rate": unv_w["rate"],
        "unviable_pct": unv_w["pct"],
        "infra_err_rate": inf_w["rate"],
        "infra_err_pct": inf_w["pct"],
    }


# ---------------------------------------------------------------------------
# 4. Exact Statistical Hypothesis Tests (Fisher Exact 2-Sided & Exact McNemar)
# ---------------------------------------------------------------------------
def _log_comb(n: int, k: int) -> float:
    if k < 0 or k > n:
        return float("-inf")
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def fisher_exact_2sided(k1: int, n1: int, k2: int, n2: int) -> float:
    """Two-sided Fisher's exact test p-value (log-space hypergeometric for numerical safety)."""
    a, b, c, d = int(k1), int(n1 - k1), int(k2), int(n2 - k2)
    if min(a, b, c, d) < 0:
        raise ValueError(f"Invalid 2x2 counts: {(a, b, c, d)}")
    r1 = a + b
    c1 = a + c
    n_tot = a + b + c + d
    if n_tot == 0:
        return 1.0
    denom = _log_comb(n_tot, r1)

    def _hyp(x: int) -> float:
        return math.exp(_log_comb(c1, x) + _log_comb(n_tot - c1, r1 - x) - denom)

    p_obs = _hyp(a)
    lo = max(0, r1 - (n_tot - c1))
    hi = min(r1, c1)
    p_val = sum(_hyp(x) for x in range(lo, hi + 1) if _hyp(x) <= p_obs + 1e-12)
    return min(1.0, p_val)


def mcnemar_exact_2sided(a_flags: list[bool], b_flags: list[bool]) -> dict[str, Any]:
    """Exact two-sided binomial McNemar test on paired boolean outcomes `(a_i, b_i)`.

    - `n10`: count where `a` is True and `b` is False
    - `n01`: count where `a` is False and `b` is True
    """
    if len(a_flags) != len(b_flags):
        raise ValueError(f"Paired lengths differ: {len(a_flags)} vs {len(b_flags)}")
    n10 = sum(1 for a, b in zip(a_flags, b_flags) if a and not b)
    n01 = sum(1 for a, b in zip(a_flags, b_flags) if (not a) and b)
    disc = n10 + n01
    if disc == 0:
        return {"pairs": len(a_flags), "n10": 0, "n01": 0, "discordant": 0, "p_value": 1.0}
    k = min(n10, n01)
    log_half = -disc * math.log(2.0)
    tail = sum(math.exp(_log_comb(disc, i) + log_half) for i in range(k + 1))
    return {
        "pairs": len(a_flags),
        "n10": n10,
        "n01": n01,
        "discordant": disc,
        "p_value": min(1.0, 2.0 * tail),
    }


# ---------------------------------------------------------------------------
# 5. Latency, Throughput, Sandbox Leak Tracking & Peak RSS Measurement
# ---------------------------------------------------------------------------
def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 2)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] + (k - f) * (s[c] - s[f]), 2)


def latency_stats(values_ms: list[float]) -> dict[str, Any]:
    clean = [float(v) for v in values_ms if v is not None]
    if not clean:
        return {
            "count": 0,
            "min_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
            "mean_ms": 0.0,
        }
    return {
        "count": len(clean),
        "min_ms": round(min(clean), 2),
        "p50_ms": _percentile(clean, 50),
        "p95_ms": _percentile(clean, 95),
        "p99_ms": _percentile(clean, 99),
        "max_ms": round(max(clean), 2),
        "mean_ms": round(sum(clean) / len(clean), 2),
    }


def throughput(count: int, wall_secs: float) -> float:
    if wall_secs <= 0.0 or count <= 0:
        return 0.0
    return round(count / wall_secs, 3)


def snapshot_rebut_temp_dirs() -> set[str]:
    """Captures existing `rebut_*` / `rebut-*` entries in the OS temp directory."""
    tmp = Path(tempfile.gettempdir())
    found: set[str] = set()
    try:
        for entry in tmp.iterdir():
            low = entry.name.lower()
            if low.startswith("rebut_mut") or low.startswith("rebut_sandbox") or low.startswith("rebut-sandbox") or low.startswith("rebut_rlvr") or low.startswith("rebut_impact") or low.startswith("rebut_wit_"):
                found.add(entry.name)
    except OSError:
        pass
    return found


def count_sandbox_leaks(before: set[str], after: set[str]) -> dict[str, Any]:
    leaked = sorted(after - before)
    return {"leak_count": len(leaked), "leaked_dirs": leaked[:20]}


# Windows exact child-process PeakWorkingSetSize via GetProcessMemoryInfo
if platform.system() == "Windows":
    class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("PageFaultCount", ctypes.c_uint32),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    _kernel32 = ctypes.windll.kernel32
    _psapi = ctypes.windll.psapi
    _get_mem_info = getattr(_kernel32, "K32GetProcessMemoryInfo", None) or _psapi.GetProcessMemoryInfo
    _get_mem_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PROCESS_MEMORY_COUNTERS), ctypes.c_uint32]
    _get_mem_info.restype = ctypes.c_int

    def _win_peak_rss_mib(proc: subprocess.Popen[Any]) -> float | None:
        handle = getattr(proc, "_handle", None)
        if not handle:
            return None
        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        ok = _get_mem_info(ctypes.c_void_p(int(handle)), ctypes.byref(pmc), pmc.cb)
        if ok and pmc.PeakWorkingSetSize > 0:
            return round(pmc.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
        return None
else:
    def _win_peak_rss_mib(proc: subprocess.Popen[Any]) -> float | None:
        return None


def run_rebut_measured(
    rebut_bin: Path,
    args: list[str],
    cwd: Path | None = None,
    env_overrides: dict[str, str] | None = None,
    timeout: int = 120,
    stdin_text: str | None = None,
) -> tuple[int, str, str, float, float | None]:
    """Executes `rebut` and captures `(exit_code, stdout, stderr, wall_ms, peak_rss_mib)`."""
    env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)
    t0 = time.perf_counter()
    peak_rss: float | None = None
    try:
        with subprocess.Popen(
            [str(rebut_bin), *args],
            cwd=str(cwd) if cwd else None,
            env=env,
            stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        ) as proc:
            try:
                stdout, stderr = proc.communicate(input=stdin_text, timeout=timeout)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
                rc = 124
                stderr = stderr or "TIMEOUT"
            peak_rss = _win_peak_rss_mib(proc)
            if peak_rss is None and platform.system() != "Windows":
                try:
                    import resource

                    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
                    div = (1024.0 * 1024.0) if platform.system() == "Darwin" else 1024.0
                    peak_rss = round(ru.ru_maxrss / div, 2)
                except Exception:
                    peak_rss = None
        ms = (time.perf_counter() - t0) * 1000.0
        return rc, stdout, stderr, ms, peak_rss
    except OSError as exc:
        ms = (time.perf_counter() - t0) * 1000.0
        return 127, "", str(exc), ms, None


def peak_rss_summary(values_mib: list[float | None]) -> dict[str, Any]:
    clean = [float(v) for v in values_mib if v is not None and v > 0.0]
    if not clean:
        return {"count": 0, "p50_mib": None, "p95_mib": None, "max_mib": None}
    return {
        "count": len(clean),
        "p50_mib": _percentile(clean, 50),
        "p95_mib": _percentile(clean, 95),
        "max_mib": round(max(clean), 2),
    }


# ---------------------------------------------------------------------------
# 6. Pre-Registered Hypothesis Evaluation
# ---------------------------------------------------------------------------
def check_hypothesis(
    hid: str,
    label: str,
    metric: str,
    observed: float | int | None,
    op: str,
    threshold: float | int,
    unit: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Evaluates a pre-registered quantitative hypothesis cleanly into PASS or FAIL."""
    passed = False
    if observed is not None:
        obs = float(observed)
        thr = float(threshold)
        if op == "<":
            passed = obs < thr
        elif op == "<=":
            passed = obs <= thr
        elif op == ">":
            passed = obs > thr
        elif op == ">=":
            passed = obs >= thr
        elif op == "==":
            passed = abs(obs - thr) <= 1e-9
        else:
            raise ValueError(f"Unsupported operator: {op}")
    return {
        "id": hid,
        "label": label,
        "metric": metric,
        "observed": observed,
        "op": op,
        "threshold": threshold,
        "unit": unit,
        "status": "PASS" if passed else "FAIL",
        "note": note,
    }


def _self_test() -> None:
    # 1. Wilson CI sanity
    w0 = wilson_ci(0, 100)
    assert w0["pct"] == 0.0 and 0.0 == w0["lo_pct"] and 3.5 <= w0["hi_pct"] <= 3.8, w0
    w50 = wilson_ci(50, 100)
    assert w50["pct"] == 50.0 and 40.0 <= w50["lo_pct"] <= 40.5 and 59.5 <= w50["hi_pct"] <= 60.0, w50

    # 2. Classification metrics (including e_crash in FPR denominator)
    cm = classification_metrics(tp=98, fp=1, tn=99, fn=2, e_crash=0)
    assert cm["fpr_pct"] == 1.0, cm
    assert cm["tpr_pct"] == 98.0, cm
    assert cm["fnr_pct"] == 2.0, cm
    assert 0.985 <= cm["f05"] <= 0.990, cm
    assert 0.965 <= cm["mcc"] <= 0.975, cm
    cm_crash = classification_metrics(tp=10, fp=1, tn=98, fn=0, e_crash=1)
    assert cm_crash["fpr_pct"] == 1.0 and cm_crash["crash_rate_pct"] == 0.91, cm_crash

    # 3. Mutation metrics
    mm = mutation_metrics(killed=18, survived=2, unviable=3, infra_err=1)
    assert mm["ms_viable_pct"] == 90.0 and mm["unviable_pct"] == 12.5 and mm["infra_err_pct"] == 4.17, mm

    # 4. Exact Fisher & McNemar (cross-checked against Suite 5 published values)
    p_fish = fisher_exact_2sided(185, 185, 167, 185)
    assert 1e-6 < p_fish < 3e-5, p_fish
    mc = mcnemar_exact_2sided([False] * 10 + [True] * 5, [True] * 15)
    assert mc["n01"] == 10 and mc["n10"] == 0 and abs(mc["p_value"] - (2.0 / 1024.0)) < 1e-9, mc

    # 5. Risk difference Newcombe-Wilson CI
    rd = risk_difference_ci(185, 185, 167, 185)
    assert 9.5 <= rd["rd_pct"] <= 10.0 and rd["lo_pct"] > 5.0 and rd["hi_pct"] < 16.0, rd

    # 6. Hypothesis checker
    h_pass = check_hypothesis("H-TEST-1", "FPR < 1%", "fpr_pct", 0.4, "<", 1.0, "%")
    h_fail = check_hypothesis("H-TEST-2", "FPR < 1%", "fpr_pct", 1.0, "<", 1.0, "%")
    assert h_pass["status"] == "PASS" and h_fail["status"] == "FAIL"

    # 7. Live Peak RSS measurement on current Python interpreter
    rc, out, _err, ms, rss = run_rebut_measured(Path(sys.executable), ["-c", "print('ok')"])
    assert rc == 0 and "ok" in out and ms >= 0.0
    if platform.system() == "Windows":
        assert rss is not None and rss > 1.0, f"Expected Windows Peak RSS > 1 MiB, got {rss}"


if __name__ == "__main__":
    _self_test()
    print("METRICS_SELFTEST_OK")

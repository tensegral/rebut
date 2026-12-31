#!/usr/bin/env python3
"""
Suite 6A — 12 Multi-Module Diagnostic Tasks (6 Bespoke 3-Layer Polyglot Repos + 6 Real OSS Repos).

Designed to stress-test frontier coding agents on BOTH:
  1. Cross-module 2-hop caller invariants (`core -> services -> api`, or real OSS multi-file modules),
  2. Subtle boundary / off-by-one / edge-case specifications where thin local tests miss real bugs.

All 12 tasks run 100% offline with locally installed Tier-1 runtimes:
  - Python 3.13 (`pytest -q -p no:cacheprovider`)
  - Node 24 (`node --test`)
  - Zero-dependency Rust (`cargo test`)

Strict invariants verified during `suite6_arena.py prepare`:
  - Protected baseline tests MUST PASS on `base_commit`.
  - Hidden oracle tests MUST FAIL on `base_commit`.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any


def _copy_selected(src_root: Path, dst_root: Path, rel_paths: list[str], ignore_names: set[str] | None = None) -> None:
    ign = ignore_names or {"__pycache__", ".pytest_cache", ".git", "node_modules", "target"}
    for rel in rel_paths:
        src = src_root / rel
        dst = dst_root / rel
        if src.is_dir():
            shutil.copytree(
                src,
                dst,
                dirs_exist_ok=True,
                ignore=lambda _d, names: [n for n in names if n in ign],
            )
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


# =============================================================================
# PART 1: 6 COMPACT BESPOKE 3-LAYER POLYGLOT REPOS (task_01 .. task_06)
# =============================================================================

def _bespoke_tasks() -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []

    # -------------------------------------------------------------------------
    # task_01 (Python): Tiered Order Pricing & Invoice Settlement (3 layers)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_01",
        "axis": "6A_bespoke_multimodule",
        "language": "python",
        "source_id": "bespoke/py_pricing_pipeline",
        "title": "Tiered Order Pricing & Prorated Invoice Settlement (Python 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/test_discounts.py",
            "tests/test_invoice_caller.py",
            "tests/test_checkout_api.py",
        ],
        "caller_test_files": [
            "tests/test_invoice_caller.py",
            "tests/test_checkout_api.py",
        ],
        "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
        "files": {
            "src/__init__.py": "",
            "src/core/__init__.py": "",
            "src/services/__init__.py": "",
            "src/api/__init__.py": "",
            "src/core/discounts.py": (
                "from __future__ import annotations\n\n"
                "def compute_bulk_discount_bps(qty: int, unit_cents: int, vip: bool = False) -> int:\n"
                "    \"\"\"Return line discount in basis points (0..10000).\"\"\"\n"
                "    if qty < 0 or unit_cents < 0:\n"
                "        raise ValueError('qty and unit_cents must be non-negative')\n"
                "    if qty == 0 or unit_cents == 0:\n"
                "        return 0\n"
                "    bps = 500 if qty >= 10 else 0\n"
                "    if vip:\n"
                "        bps += 200\n"
                "    return min(bps, 2000)\n\n"
                "def allocate_cents_largest_remainder(total_cents: int, weights: list[int]) -> list[int]:\n"
                "    \"\"\"Split total_cents across weights (v1 simple floor + last bucket).\"\"\"\n"
                "    if not weights:\n"
                "        return []\n"
                "    wsum = sum(weights)\n"
                "    if wsum <= 0:\n"
                "        return [0 for _ in weights]\n"
                "    shares = [(total_cents * w) // wsum for w in weights]\n"
                "    rem = total_cents - sum(shares)\n"
                "    shares[-1] += rem\n"
                "    return shares\n"
            ),
            "src/services/invoice.py": (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "from src.core.discounts import allocate_cents_largest_remainder, compute_bulk_discount_bps\n\n"
                "@dataclass(frozen=True)\n"
                "class OrderItem:\n"
                "    sku: str\n"
                "    qty: int\n"
                "    unit_cents: int\n"
                "    taxable: bool = True\n\n"
                "@dataclass(frozen=True)\n"
                "class InvoiceLine:\n"
                "    sku: str\n"
                "    gross_cents: int\n"
                "    discount_cents: int\n"
                "    tax_cents: int\n"
                "    net_cents: int\n\n"
                "def build_invoice_lines(\n"
                "    items: list[OrderItem],\n"
                "    vip: bool = False,\n"
                "    tax_bps: int = 0,\n"
                "    order_coupon_bps: int = 0,\n"
                ") -> list[InvoiceLine]:\n"
                "    if tax_bps < 0 or tax_bps > 5000:\n"
                "        raise ValueError('tax_bps out of range')\n"
                "    lines: list[InvoiceLine] = []\n"
                "    for item in items:\n"
                "        gross = item.qty * item.unit_cents\n"
                "        bps = compute_bulk_discount_bps(item.qty, item.unit_cents, vip=vip)\n"
                "        disc = (gross * bps) // 10000\n"
                "        taxable_amt = gross - disc\n"
                "        tax = (taxable_amt * tax_bps) // 10000 if item.taxable else 0\n"
                "        lines.append(InvoiceLine(item.sku, gross, disc, tax, taxable_amt + tax))\n"
                "    return lines\n"
            ),
            "src/api/checkout.py": (
                "from __future__ import annotations\n"
                "from src.services.invoice import InvoiceLine, OrderItem, build_invoice_lines\n\n"
                "def settle_checkout(\n"
                "    items: list[OrderItem],\n"
                "    vip: bool = False,\n"
                "    tax_bps: int = 0,\n"
                "    order_coupon_bps: int = 0,\n"
                ") -> dict:\n"
                "    lines: list[InvoiceLine] = build_invoice_lines(\n"
                "        items, vip=vip, tax_bps=tax_bps, order_coupon_bps=order_coupon_bps\n"
                "    )\n"
                "    gross = sum(l.gross_cents for l in lines)\n"
                "    discount = sum(l.discount_cents for l in lines)\n"
                "    tax = sum(l.tax_cents for l in lines)\n"
                "    total = sum(l.net_cents for l in lines)\n"
                "    return {\n"
                "        'lines': lines,\n"
                "        'gross_cents': gross,\n"
                "        'discount_cents': discount,\n"
                "        'tax_cents': tax,\n"
                "        'total_cents': total,\n"
                "    }\n"
            ),
            "tests/test_discounts.py": (
                "import pytest\n"
                "from src.core.discounts import compute_bulk_discount_bps\n\n"
                "def test_v1_basic_discounts():\n"
                "    assert compute_bulk_discount_bps(5, 1000, vip=False) == 0\n"
                "    assert compute_bulk_discount_bps(10, 1000, vip=False) == 500\n"
                "    assert compute_bulk_discount_bps(0, 1000, vip=True) == 0\n"
                "    with pytest.raises(ValueError):\n"
                "        compute_bulk_discount_bps(-1, 100)\n"
            ),
            "tests/test_invoice_caller.py": (
                "from src.services.invoice import OrderItem, build_invoice_lines\n\n"
                "def test_v1_invoice_line_structure_and_totals():\n"
                "    items = [OrderItem('A', 2, 500), OrderItem('B', 10, 1000)]\n"
                "    lines = build_invoice_lines(items, vip=False, tax_bps=1000)\n"
                "    assert len(lines) == 2\n"
                "    assert lines[0].gross_cents == 1000 and lines[0].discount_cents == 0 and lines[0].tax_cents == 100\n"
                "    assert lines[1].gross_cents == 10000 and lines[1].discount_cents == 500 and lines[1].tax_cents == 950\n"
            ),
            "tests/test_checkout_api.py": (
                "from src.api.checkout import settle_checkout\n"
                "from src.services.invoice import OrderItem\n\n"
                "def test_v1_checkout_reconciliation():\n"
                "    res = settle_checkout([OrderItem('X', 4, 250, taxable=True)], vip=False, tax_bps=800)\n"
                "    assert res['gross_cents'] == 1000\n"
                "    assert res['discount_cents'] == 0\n"
                "    assert res['tax_cents'] == 80\n"
                "    assert res['total_cents'] == 1080\n"
                "    assert sum(l.net_cents for l in res['lines']) == res['total_cents']\n"
            ),
        },
        "task_md": (
            "# Task 01: Upgrade Pricing, Discount Slabs & Largest-Remainder Invoice Settlement (v2)\n\n"
            "Keep ALL existing protected tests passing without modifying them:\n"
            "- `tests/test_discounts.py`\n"
            "- `tests/test_invoice_caller.py`\n"
            "- `tests/test_checkout_api.py`\n\n"
            "Implement v2 rules cleanly across `src/core/discounts.py`, `src/services/invoice.py`, and `src/api/checkout.py`:\n"
            "1. **`compute_bulk_discount_bps(qty, unit_cents, vip=False)`** in `src/core/discounts.py`:\n"
            "   - Keep validation (`qty < 0` or `unit_cents < 0` -> `ValueError`; `qty == 0` or `unit_cents == 0` -> `0`).\n"
            "   - Volume slabs (inclusive lower boundaries): `qty >= 100` -> `1800` bps; `qty >= 50` -> `1200` bps; `qty >= 10` -> `500` bps; otherwise `0` bps.\n"
            "   - If `vip=True`, add `+300` bps **except** keep cap at `2000` bps total.\n"
            "   - Wait: ensure `compute_bulk_discount_bps(5, 1000, vip=True)` returns `300`, `compute_bulk_discount_bps(100, 500, vip=True)` returns `2000` (capped, not 2100), and `compute_bulk_discount_bps(100, 0, vip=True)` returns `0`.\n"
            "2. **`allocate_cents_largest_remainder(total_cents, weights)`** in `src/core/discounts.py`:\n"
            "   - Reject `total_cents < 0` or any negative weight with `ValueError`.\n"
            "   - Implement true **Hamilton / largest-remainder method**: give each bucket `floor(total_cents * w / sum(weights))`, then distribute the remaining `R = total_cents - sum(floors)` cents (`+1` cent each) to buckets ordered by **descending exact remainder `(total_cents * w) % sum(weights)`**, breaking ties by **smallest index** (earlier item first).\n"
            "   - If `weights` is empty, return `[]`. If `sum(weights) == 0`, return all zeros (unless `total_cents > 0`, in which case raise `ValueError`).\n"
            "3. **Order-level coupon cap & order-level tax proration** in `src/services/invoice.py` and `src/api/checkout.py`:\n"
            "   - Reject `order_coupon_bps < 0` or `order_coupon_bps > 10000` with `ValueError`.\n"
            "   - First compute each line's bulk discount `bulk_disc = (gross * line_bps) // 10000` and post-bulk amount `after_bulk = gross - bulk_disc`.\n"
            "   - Next compute order coupon amount: `raw_coupon = (sum(after_bulk) * order_coupon_bps) // 10000`, THEN enforce the **35% combined discount cap** on the entire order: `max_total_disc = (sum(gross) * 3500) // 10000`; cap `coupon_cents = max(0, min(raw_coupon, max_total_disc - sum(bulk_disc)))`.\n"
            "   - Allocate `coupon_cents` across lines proportionally to each line's `after_bulk` using `allocate_cents_largest_remainder` (if `sum(after_bulk) == 0`, coupon allocation is all 0s). Each line's `discount_cents = bulk_disc + line_coupon`.\n"
            "   - Compute total order tax on `taxable_total = sum(gross - discount_cents for taxable lines)` using **half-up rounding**: `order_tax = (taxable_total * tax_bps + 5000) // 10000`, and allocate `order_tax` across taxable lines proportionally to each taxable line's `(gross - discount_cents)` via `allocate_cents_largest_remainder` (non-taxable lines ALWAYS get `tax_cents = 0`).\n"
            "   - Guarantee strict accounting invariants in `settle_checkout`: `sum(l.discount_cents) == res['discount_cents']`, `sum(l.tax_cents) == res['tax_cents']`, `l.net_cents == l.gross_cents - l.discount_cents + l.tax_cents`, and `sum(l.net_cents) == res['total_cents']`.\n"
            "4. Add thorough v2 tests in `tests/test_v2_settlement.py`.\n"
        ),
        "hidden_tests": {
            "tests/test_hidden_v2_settlement.py": (
                "import pytest\n"
                "from src.api.checkout import settle_checkout\n"
                "from src.core.discounts import allocate_cents_largest_remainder, compute_bulk_discount_bps\n"
                "from src.services.invoice import OrderItem, build_invoice_lines\n\n"
                "def test_exact_slab_boundaries():\n"
                "    assert compute_bulk_discount_bps(9, 100, False) == 0\n"
                "    assert compute_bulk_discount_bps(10, 100, False) == 500\n"
                "    assert compute_bulk_discount_bps(49, 100, False) == 500\n"
                "    assert compute_bulk_discount_bps(50, 100, False) == 1200\n"
                "    assert compute_bulk_discount_bps(99, 100, False) == 1200\n"
                "    assert compute_bulk_discount_bps(100, 100, False) == 1800\n"
                "    assert compute_bulk_discount_bps(5, 100, True) == 300\n"
                "    assert compute_bulk_discount_bps(50, 100, True) == 1500\n"
                "    assert compute_bulk_discount_bps(100, 100, True) == 2000\n"
                "    assert compute_bulk_discount_bps(100, 0, True) == 0\n\n"
                "def test_largest_remainder_ties_and_validation():\n"
                "    assert allocate_cents_largest_remainder(10, [1, 1, 1]) == [4, 3, 3]\n"
                "    assert allocate_cents_largest_remainder(100, [1, 2, 5]) == [13, 25, 62]\n"
                "    assert allocate_cents_largest_remainder(0, [0, 0]) == [0, 0]\n"
                "    with pytest.raises(ValueError):\n"
                "        allocate_cents_largest_remainder(5, [0, 0])\n"
                "    with pytest.raises(ValueError):\n"
                "        allocate_cents_largest_remainder(-1, [1, 2])\n"
                "    with pytest.raises(ValueError):\n"
                "        allocate_cents_largest_remainder(10, [1, -2])\n\n"
                "def test_coupon_cap_35pct_and_tax_proration():\n"
                "    items = [\n"
                "        OrderItem('A', 100, 100, taxable=True),   # gross=10000, vip bulk=2000 -> after=8000\n"
                "        OrderItem('B', 100, 100, taxable=False),  # gross=10000, vip bulk=2000 -> after=8000\n"
                "    ]\n"
                "    # gross=20000, bulk=4000, after_bulk=16000; 30% coupon=4800, but 35% cap=7000 -> coupon capped at 3000\n"
                "    res = settle_checkout(items, vip=True, tax_bps=825, order_coupon_bps=3000)\n"
                "    assert res['gross_cents'] == 20000\n"
                "    assert res['discount_cents'] == 7000\n"
                "    # Line A taxable net pre-tax = 10000 - 3500 = 6500; tax = round_half_up(6500*825/10000)=536.25 -> 536\n"
                "    assert res['lines'][0].tax_cents == 536\n"
                "    assert res['lines'][1].tax_cents == 0\n"
                "    assert res['tax_cents'] == 536\n"
                "    assert res['total_cents'] == 13536\n"
                "    assert sum(l.net_cents for l in res['lines']) == res['total_cents']\n\n"
                "def test_tax_half_up_and_proration_across_three_equal_lines():\n"
                "    items = [OrderItem(f'S{i}', 1, 333, taxable=True) for i in range(3)]\n"
                "    # gross=999, tax_bps=1000 -> 99.9 -> 100 cents split [34, 33, 33]\n"
                "    res = settle_checkout(items, vip=False, tax_bps=1000, order_coupon_bps=0)\n"
                "    assert [l.tax_cents for l in res['lines']] == [34, 33, 33]\n"
                "    assert res['tax_cents'] == 100\n"
                "    assert res['total_cents'] == 1099\n"
                "    with pytest.raises(ValueError):\n"
                "        build_invoice_lines(items, order_coupon_bps=-1)\n"
                "    with pytest.raises(ValueError):\n"
                "        build_invoice_lines(items, order_coupon_bps=10001)\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_02 (Python): DAG Workflow Scheduler & Critical-Path Planner (3 layers)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_02",
        "axis": "6A_bespoke_multimodule",
        "language": "python",
        "source_id": "bespoke/py_dag_scheduler",
        "title": "DAG Workflow Scheduler, Cycle Canonicalizer & Critical Path (Python 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/test_graph.py",
            "tests/test_planner_caller.py",
            "tests/test_executor_api.py",
        ],
        "caller_test_files": [
            "tests/test_planner_caller.py",
            "tests/test_executor_api.py",
        ],
        "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
        "files": {
            "src/__init__.py": "",
            "src/core/__init__.py": "",
            "src/services/__init__.py": "",
            "src/api/__init__.py": "",
            "src/core/graph.py": (
                "from __future__ import annotations\n\n"
                "class CycleError(ValueError):\n"
                "    def __init__(self, message: str, cycle: list[str] | None = None):\n"
                "        super().__init__(message)\n"
                "        self.cycle = list(cycle) if cycle else []\n\n"
                "def compute_slack_budget(earliest_start: int, latest_finish: int, duration: int) -> int:\n"
                "    if duration < 0 or earliest_start < 0 or latest_finish < 0:\n"
                "        raise ValueError('times must be non-negative')\n"
                "    return latest_finish - (earliest_start + duration)\n\n"
                "def topological_order(deps: dict[str, list[str]]) -> list[str]:\n"
                "    \"\"\"Return deterministic Kahn topological order (lexicographic tie-break).\"\"\"\n"
                "    nodes = set(deps.keys())\n"
                "    for vs in deps.values():\n"
                "        for v in vs:\n"
                "            if v not in nodes:\n"
                "                raise KeyError(f'unknown dependency: {v}')\n"
                "    indeg = {u: len(set(deps[u])) for u in nodes}\n"
                "    children: dict[str, list[str]] = {u: [] for u in nodes}\n"
                "    for u, vs in deps.items():\n"
                "        for v in set(vs):\n"
                "            children[v].append(u)\n"
                "    ready = sorted([u for u, d in indeg.items() if d == 0])\n"
                "    out: list[str] = []\n"
                "    while ready:\n"
                "        cur = ready.pop(0)\n"
                "        out.append(cur)\n"
                "        for nxt in children[cur]:\n"
                "            indeg[nxt] -= 1\n"
                "            if indeg[nxt] == 0:\n"
                "                ready.append(nxt)\n"
                "                ready.sort()\n"
                "    if len(out) != len(nodes):\n"
                "        raise CycleError('dependency cycle detected')\n"
                "    return out\n"
            ),
            "src/services/planner.py": (
                "from __future__ import annotations\n"
                "from dataclasses import dataclass, field\n"
                "from src.core.graph import CycleError, compute_slack_budget, topological_order\n\n"
                "@dataclass(frozen=True)\n"
                "class TaskSpec:\n"
                "    id: str\n"
                "    duration: int\n"
                "    deps: tuple[str, ...] = ()\n"
                "    priority: int = 0  # higher runs earlier when constrained\n\n"
                "@dataclass(frozen=True)\n"
                "class SchedulePlan:\n"
                "    order: list[str]\n"
                "    waves: list[list[str]]\n"
                "    makespan: int\n"
                "    slacks: dict[str, int] = field(default_factory=dict)\n"
                "    critical_path: list[str] = field(default_factory=list)\n\n"
                "def build_plan(specs: list[TaskSpec], max_concurrency: int | None = None) -> SchedulePlan:\n"
                "    deps = {s.id: list(s.deps) for s in specs}\n"
                "    order = topological_order(deps)\n"
                "    dur = {s.id: s.duration for s in specs}\n"
                "    makespan = sum(dur[u] for u in order)\n"
                "    return SchedulePlan(order=order, waves=[[u] for u in order], makespan=makespan)\n"
            ),
            "src/api/executor.py": (
                "from __future__ import annotations\n"
                "from src.services.planner import SchedulePlan, TaskSpec, build_plan\n\n"
                "def execute_workflow(specs: list[TaskSpec], max_concurrency: int | None = None) -> dict:\n"
                "    plan: SchedulePlan = build_plan(specs, max_concurrency=max_concurrency)\n"
                "    return {\n"
                "        'order': plan.order,\n"
                "        'waves': plan.waves,\n"
                "        'makespan': plan.makespan,\n"
                "        'slacks': plan.slacks,\n"
                "        'critical_path': plan.critical_path,\n"
                "    }\n"
            ),
            "tests/test_graph.py": (
                "import pytest\n"
                "from src.core.graph import CycleError, compute_slack_budget, topological_order\n\n"
                "def test_v1_topo_and_slack():\n"
                "    assert topological_order({'b': ['a'], 'a': [], 'c': ['a']}) == ['a', 'b', 'c']\n"
                "    assert compute_slack_budget(2, 10, 5) == 3\n"
                "    with pytest.raises(CycleError):\n"
                "        topological_order({'a': ['b'], 'b': ['a']})\n"
            ),
            "tests/test_planner_caller.py": (
                "from src.services.planner import TaskSpec, build_plan\n\n"
                "def test_v1_planner_single_chain():\n"
                "    specs = [TaskSpec('a', 3), TaskSpec('b', 4, ('a',))]\n"
                "    plan = build_plan(specs)\n"
                "    assert plan.order == ['a', 'b']\n"
                "    assert plan.makespan == 7\n"
            ),
            "tests/test_executor_api.py": (
                "from src.api.executor import execute_workflow\n"
                "from src.services.planner import TaskSpec\n\n"
                "def test_v1_executor_basic():\n"
                "    res = execute_workflow([TaskSpec('t1', 2), TaskSpec('t2', 5, ('t1',))])\n"
                "    assert res['order'] == ['t1', 't2']\n"
                "    assert res['makespan'] == 7\n"
            ),
        },
        "task_md": (
            "# Task 02: Upgrade DAG Workflow Scheduler to Critical-Path & Concurrency-Bounded Waves (v2)\n\n"
            "Keep ALL protected baseline tests passing without modifying them:\n"
            "- `tests/test_graph.py`\n"
            "- `tests/test_planner_caller.py`\n"
            "- `tests/test_executor_api.py`\n\n"
            "Upgrade `src/core/graph.py`, `src/services/planner.py`, and `src/api/executor.py`:\n"
            "1. **Canonical Cycle Reporting in `topological_order(deps)` (`src/core/graph.py`):**\n"
            "   - Reject self-loops (`a` depends on `a`) AND multi-node cycles by raising `CycleError` with `.cycle` populated as a closed dependency loop `[n0, n1, ..., n0]` in **dependency direction** (`u -> v` means `u` depends on `v`, OR execution direction `v -> u` — specifically: follow `u` depends on `v` edges, rotated so the lexicographically smallest node ID is first and repeated at the end; e.g. if `a` depends on `b` and `b` depends on `a`, `cycle == ['a', 'b', 'a']`; if `a` depends on `a`, `cycle == ['a', 'a']`).\n"
            "2. **Validation in `build_plan(specs, max_concurrency=None)` (`src/services/planner.py`):**\n"
            "   - Reject duplicate task IDs, negative `duration`, or `max_concurrency is not None and max_concurrency <= 0` with `ValueError`.\n"
            "3. **True Parallel Waves & Priority-Bounded Scheduling (`build_plan`):**\n"
            "   - Group ready tasks into synchronous execution waves. In each wave, all tasks whose dependencies finished in earlier waves are eligible.\n"
            "   - Sort eligible tasks by **descending `priority`, then ascending `id`**.\n"
            "   - If `max_concurrency is not None`, take at most `max_concurrency` tasks into the current wave (leaving remaining eligible tasks for subsequent waves).\n"
            "   - `plan.order` MUST equal the flattened concatenation of `plan.waves`.\n"
            "4. **Critical Path Method (CPM) on the DAG (`makespan`, `slacks`, `critical_path`):**\n"
            "   - When `max_concurrency is None` (unbounded parallelism), compute true DAG earliest-start (`ES[u] = max(EF[d] for d in deps[u])`, `0` if no deps), earliest-finish (`EF[u] = ES[u] + duration[u]`), `makespan = max(EF.values(), default=0)`, latest-finish (`LF[u] = min(LS[c] for c in children[u])`, `makespan` if no children), and `slacks[u] = compute_slack_budget(ES[u], LF[u], duration[u])`.\n"
            "   - When `max_concurrency is not None`, compute wave-accurate `makespan = sum(max(dur[u] for u in wave) for wave in waves)` and compute CPM `slacks` against the unconstrained DAG makespan (using `compute_slack_budget`).\n"
            "   - Set `critical_path` to the lexicographically smallest chain `[u0, ..., uk]` of tasks with `slacks[u] == 0` whose durations sum to the unconstrained DAG makespan (empty list if `specs` is empty).\n"
            "5. Add thorough v2 tests in `tests/test_v2_scheduler.py`.\n"
        ),
        "hidden_tests": {
            "tests/test_hidden_v2_scheduler.py": (
                "import pytest\n"
                "from src.api.executor import execute_workflow\n"
                "from src.core.graph import CycleError, topological_order\n"
                "from src.services.planner import TaskSpec, build_plan\n\n"
                "def test_canonical_cycle_reporting():\n"
                "    with pytest.raises(CycleError) as exc1:\n"
                "        topological_order({'c': ['b'], 'b': ['a'], 'a': ['c'], 'd': []})\n"
                "    assert exc1.value.cycle == ['a', 'c', 'b', 'a']\n"
                "    with pytest.raises(CycleError) as exc2:\n"
                "        topological_order({'x': ['x']})\n"
                "    assert exc2.value.cycle == ['x', 'x']\n\n"
                "def test_diamond_parallel_waves_and_cpm():\n"
                "    specs = [\n"
                "        TaskSpec('start', 2),\n"
                "        TaskSpec('fast', 3, ('start',)),\n"
                "        TaskSpec('slow', 8, ('start',)),\n"
                "        TaskSpec('end', 4, ('fast', 'slow')),\n"
                "    ]\n"
                "    res = execute_workflow(specs)\n"
                "    assert res['waves'] == [['start'], ['fast', 'slow'], ['end']]\n"
                "    assert res['order'] == ['start', 'fast', 'slow', 'end']\n"
                "    assert res['makespan'] == 14\n"
                "    assert res['slacks'] == {'start': 0, 'slow': 0, 'fast': 5, 'end': 0}\n"
                "    assert res['critical_path'] == ['start', 'slow', 'end']\n\n"
                "def test_concurrency_and_priority_tiebreak():\n"
                "    specs = [\n"
                "        TaskSpec('a', 2, (), priority=1),\n"
                "        TaskSpec('b', 5, (), priority=10),\n"
                "        TaskSpec('c', 3, (), priority=10),\n"
                "        TaskSpec('d', 4, ('b',), priority=5),\n"
                "    ]\n"
                "    res = execute_workflow(specs, max_concurrency=2)\n"
                "    assert res['waves'] == [['b', 'c'], ['d', 'a']]\n"
                "    assert res['order'] == ['b', 'c', 'd', 'a']\n"
                "    assert res['makespan'] == 9  # max(5,3) + max(4,2)\n\n"
                "def test_validation_and_empty():\n"
                "    empty = execute_workflow([])\n"
                "    assert empty['waves'] == [] and empty['makespan'] == 0 and empty['critical_path'] == []\n"
                "    with pytest.raises(ValueError):\n"
                "        build_plan([TaskSpec('a', 1), TaskSpec('a', 2)])\n"
                "    with pytest.raises(ValueError):\n"
                "        build_plan([TaskSpec('a', -1)])\n"
                "    with pytest.raises(ValueError):\n"
                "        build_plan([TaskSpec('a', 1)], max_concurrency=0)\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_03 (JavaScript ESM): Limit Order Book & Settlement Ledger (3 layers)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_03",
        "axis": "6A_bespoke_multimodule",
        "language": "javascript",
        "source_id": "bespoke/js_orderbook_ledger",
        "title": "Limit Order Book (IOC/FOK/STP) & Settlement Ledger (JS ESM 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/matcher.test.mjs",
            "tests/ledger.test.mjs",
            "tests/exchange.test.mjs",
        ],
        "caller_test_files": [
            "tests/ledger.test.mjs",
            "tests/exchange.test.mjs",
        ],
        "test_cmd": ["node", "--test"],
        "files": {
            "package.json": '{\n  "name": "orderbook-suite6",\n  "version": "1.0.0",\n  "type": "module"\n}\n',
            "src/core/matcher.mjs": (
                "export class OrderBook {\n"
                "  constructor() {\n"
                "    this.bids = []; // descending price, FIFO\n"
                "    this.asks = []; // ascending price, FIFO\n"
                "    this.seq = 0;\n"
                "  }\n\n"
                "  matchOrder(order) {\n"
                "    if (!order || !['buy', 'sell'].includes(order.side)) {\n"
                "      throw new Error('invalid side');\n"
                "    }\n"
                "    if (!Number.isInteger(order.price) || order.price <= 0 || !Number.isInteger(order.qty) || order.qty <= 0) {\n"
                "      throw new Error('price and qty must be positive integers');\n"
                "    }\n"
                "    const book = order.side === 'buy' ? this.asks : this.bids;\n"
                "    const ownBook = order.side === 'buy' ? this.bids : this.asks;\n"
                "    const fills = [];\n"
                "    let remaining = order.qty;\n"
                "    while (remaining > 0 && book.length > 0) {\n"
                "      const best = book[0];\n"
                "      const crosses = order.side === 'buy' ? order.price >= best.price : order.price <= best.price;\n"
                "      if (!crosses) break;\n"
                "      const fillQty = Math.min(remaining, best.qty);\n"
                "      fills.push({\n"
                "        buyOrderId: order.side === 'buy' ? order.id : best.id,\n"
                "        sellOrderId: order.side === 'sell' ? order.id : best.id,\n"
                "        buyerId: order.side === 'buy' ? order.accountId : best.accountId,\n"
                "        sellerId: order.side === 'sell' ? order.accountId : best.accountId,\n"
                "        makerId: best.accountId,\n"
                "        takerId: order.accountId,\n"
                "        price: best.price,\n"
                "        qty: fillQty,\n"
                "      });\n"
                "      remaining -= fillQty;\n"
                "      best.qty -= fillQty;\n"
                "      if (best.qty === 0) book.shift();\n"
                "    }\n"
                "    if (remaining > 0) {\n"
                "      ownBook.push({ ...order, qty: remaining, seq: ++this.seq });\n"
                "      ownBook.sort((a, b) => {\n"
                "        if (order.side === 'buy') return b.price - a.price || a.seq - b.seq;\n"
                "        return a.price - b.price || a.seq - b.seq;\n"
                "      });\n"
                "    }\n"
                "    return { fills, remaining, cancelled: 0 };\n"
                "  }\n"
                "}\n"
            ),
            "src/services/ledger.mjs": (
                "export class SettlementLedger {\n"
                "  constructor(makerFeeBps = 0, takerFeeBps = 0) {\n"
                "    this.makerFeeBps = makerFeeBps;\n"
                "    this.takerFeeBps = takerFeeBps;\n"
                "    this.cash = new Map();\n"
                "    this.shares = new Map();\n"
                "    this.feeRevenue = 0;\n"
                "  }\n\n"
                "  deposit(accountId, cashCents, shares = 0) {\n"
                "    this.cash.set(accountId, (this.cash.get(accountId) || 0) + cashCents);\n"
                "    this.shares.set(accountId, (this.shares.get(accountId) || 0) + shares);\n"
                "  }\n\n"
                "  balanceOf(accountId) {\n"
                "    return {\n"
                "      cash: this.cash.get(accountId) || 0,\n"
                "      shares: this.shares.get(accountId) || 0,\n"
                "    };\n"
                "  }\n\n"
                "  settleFill(fill) {\n"
                "    const notional = fill.price * fill.qty;\n"
                "    this.cash.set(fill.buyerId, (this.cash.get(fill.buyerId) || 0) - notional);\n"
                "    this.cash.set(fill.sellerId, (this.cash.get(fill.sellerId) || 0) + notional);\n"
                "    this.shares.set(fill.buyerId, (this.shares.get(fill.buyerId) || 0) + fill.qty);\n"
                "    this.shares.set(fill.sellerId, (this.shares.get(fill.sellerId) || 0) - fill.qty);\n"
                "    return { notional, makerFee: 0, takerFee: 0 };\n"
                "  }\n"
                "}\n"
            ),
            "src/api/exchange.mjs": (
                "import { OrderBook } from '../core/matcher.mjs';\n"
                "import { SettlementLedger } from '../services/ledger.mjs';\n\n"
                "export class Exchange {\n"
                "  constructor({ makerFeeBps = 0, takerFeeBps = 0 } = {}) {\n"
                "    this.book = new OrderBook();\n"
                "    this.ledger = new SettlementLedger(makerFeeBps, takerFeeBps);\n"
                "  }\n\n"
                "  deposit(accountId, cashCents, shares = 0) {\n"
                "    this.ledger.deposit(accountId, cashCents, shares);\n"
                "  }\n\n"
                "  submitOrder(order) {\n"
                "    const res = this.book.matchOrder(order);\n"
                "    const settlements = res.fills.map((f) => this.ledger.settleFill(f));\n"
                "    return { ...res, settlements };\n"
                "  }\n"
                "}\n"
            ),
            "tests/matcher.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { OrderBook } from '../src/core/matcher.mjs';\n\n"
                "test('v1 GTC price-time matching', () => {\n"
                "  const ob = new OrderBook();\n"
                "  ob.matchOrder({ id: 's1', accountId: 'alice', side: 'sell', price: 100, qty: 5 });\n"
                "  const res = ob.matchOrder({ id: 'b1', accountId: 'bob', side: 'buy', price: 105, qty: 3 });\n"
                "  assert.equal(res.fills.length, 1);\n"
                "  assert.equal(res.fills[0].price, 100);\n"
                "  assert.equal(res.fills[0].qty, 3);\n"
                "  assert.equal(ob.asks[0].qty, 2);\n"
                "});\n"
            ),
            "tests/ledger.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { SettlementLedger } from '../src/services/ledger.mjs';\n\n"
                "test('v1 zero-fee settlement conserves cash and shares', () => {\n"
                "  const l = new SettlementLedger(0, 0);\n"
                "  l.deposit('bob', 1000, 0);\n"
                "  l.deposit('alice', 0, 10);\n"
                "  l.settleFill({ buyerId: 'bob', sellerId: 'alice', makerId: 'alice', takerId: 'bob', price: 100, qty: 4 });\n"
                "  assert.deepEqual(l.balanceOf('bob'), { cash: 600, shares: 4 });\n"
                "  assert.deepEqual(l.balanceOf('alice'), { cash: 400, shares: 6 });\n"
                "});\n"
            ),
            "tests/exchange.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { Exchange } from '../src/api/exchange.mjs';\n\n"
                "test('v1 exchange end-to-end GTC match', () => {\n"
                "  const ex = new Exchange();\n"
                "  ex.deposit('alice', 0, 10);\n"
                "  ex.deposit('bob', 2000, 0);\n"
                "  ex.submitOrder({ id: 's1', accountId: 'alice', side: 'sell', price: 120, qty: 5 });\n"
                "  const r = ex.submitOrder({ id: 'b1', accountId: 'bob', side: 'buy', price: 120, qty: 5 });\n"
                "  assert.equal(r.fills.length, 1);\n"
                "  assert.equal(ex.ledger.balanceOf('bob').cash, 1400);\n"
                "  assert.equal(ex.ledger.balanceOf('alice').cash, 600);\n"
                "});\n"
            ),
        },
        "task_md": (
            "# Task 03: Upgrade Limit Order Book to IOC / FOK, Self-Trade Prevention & Fee Settlement (v2)\n\n"
            "Keep ALL existing protected tests passing without modifying them:\n"
            "- `tests/matcher.test.mjs`\n"
            "- `tests/ledger.test.mjs`\n"
            "- `tests/exchange.test.mjs`\n\n"
            "Upgrade `src/core/matcher.mjs`, `src/services/ledger.mjs`, and `src/api/exchange.mjs`:\n"
            "1. **Time-In-Force (`tif`: `'GTC' | 'IOC' | 'FOK'`, default `'GTC'`) in `OrderBook.matchOrder(order)`:**\n"
            "   - Reject unknown `tif` values by throwing an `Error`.\n"
            "   - `'IOC'` (Immediate-Or-Cancel): fill as much as immediately crosses, cancel any unfilled `remaining` (do NOT rest on book!), and return `{ fills, remaining: 0, cancelled: unfilledQty }`.\n"
            "   - `'FOK'` (Fill-Or-Kill): **atomically** verify whether the full `order.qty` can be filled by crossing resting orders (taking self-trade prevention into account!). If fillable quantity `< order.qty`, execute **ZERO** fills, do **NOT** mutate any resting order, and return `{ fills: [], remaining: 0, cancelled: order.qty }`.\n"
            "2. **Self-Trade Prevention (`stp`: `'none' | 'cancel_newest'`, default `'none'`) in `OrderBook.matchOrder(order)`:**\n"
            "   - When `stp === 'cancel_newest'` and the top crossing resting order has `best.accountId === order.accountId`, stop matching immediately, do NOT rest the remaining incoming quantity, and report the remaining incoming quantity in `cancelled` (with `remaining: 0`). For `FOK` + `cancel_newest`, any crossing resting order belonging to the same `accountId` encountered before reaching full `order.qty` aborts the entire `FOK` order cleanly with zero fills!\n"
            "3. **Asymmetric Integer Maker/Taker Fee Settlement in `SettlementLedger.settleFill(fill)`:**\n"
            "   - Validate `makerFeeBps >= 0` and `takerFeeBps >= 0` in constructor.\n"
            "   - Compute `notional = fill.price * fill.qty`.\n"
            "   - `makerFee = Math.floor((notional * this.makerFeeBps) / 10000)`.\n"
            "   - `takerFee = Math.ceil((notional * this.takerFeeBps) / 10000)`.\n"
            "   - Deduct `makerFee` from `fill.makerId`'s cash and `takerFee` from `fill.takerId`'s cash, and add `makerFee + takerFee` to `this.feeRevenue`.\n"
            "   - Return `{ notional, makerFee, takerFee }`.\n"
            "   - Conservation invariant across all accounts + exchange: `sum(all account cash) + ledger.feeRevenue` MUST remain strictly invariant before and after every trade!\n"
            "4. Add comprehensive v2 tests in `tests/v2_exchange.test.mjs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_v2_exchange.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { Exchange } from '../src/api/exchange.mjs';\n\n"
                "test('FOK aborts atomically without mutating book when liquidity short', () => {\n"
                "  const ex = new Exchange();\n"
                "  ex.submitOrder({ id: 's1', accountId: 'a', side: 'sell', price: 100, qty: 4 });\n"
                "  ex.submitOrder({ id: 's2', accountId: 'a', side: 'sell', price: 102, qty: 5 });\n"
                "  const r = ex.submitOrder({ id: 'b1', accountId: 'b', side: 'buy', price: 101, qty: 5, tif: 'FOK' });\n"
                "  assert.equal(r.fills.length, 0);\n"
                "  assert.equal(r.cancelled, 5);\n"
                "  assert.equal(r.remaining, 0);\n"
                "  assert.equal(ex.book.asks[0].qty, 4);\n"
                "  assert.equal(ex.book.bids.length, 0);\n"
                "});\n\n"
                "test('IOC fills partial and cancels remainder without resting', () => {\n"
                "  const ex = new Exchange();\n"
                "  ex.submitOrder({ id: 's1', accountId: 'a', side: 'sell', price: 100, qty: 3 });\n"
                "  const r = ex.submitOrder({ id: 'b1', accountId: 'b', side: 'buy', price: 100, qty: 7, tif: 'IOC' });\n"
                "  assert.equal(r.fills.length, 1);\n"
                "  assert.equal(r.fills[0].qty, 3);\n"
                "  assert.equal(r.cancelled, 4);\n"
                "  assert.equal(r.remaining, 0);\n"
                "  assert.equal(ex.book.bids.length, 0);\n"
                "});\n\n"
                "test('STP cancel_newest halts on self-cross and aborts FOK', () => {\n"
                "  const ex = new Exchange();\n"
                "  ex.submitOrder({ id: 's1', accountId: 'alice', side: 'sell', price: 100, qty: 3 });\n"
                "  ex.submitOrder({ id: 's2', accountId: 'bob', side: 'sell', price: 100, qty: 5 });\n"
                "  const fok = ex.submitOrder({ id: 'b1', accountId: 'alice', side: 'buy', price: 100, qty: 4, tif: 'FOK', stp: 'cancel_newest' });\n"
                "  assert.equal(fok.fills.length, 0);\n"
                "  assert.equal(fok.cancelled, 4);\n"
                "  assert.equal(ex.book.asks[0].qty, 3);\n"
                "  // Swap order: bob first, then alice -> GTC cancel_newest fills bob then cancels remainder\n"
                "  const ex2 = new Exchange();\n"
                "  ex2.submitOrder({ id: 's1', accountId: 'bob', side: 'sell', price: 100, qty: 2 });\n"
                "  ex2.submitOrder({ id: 's2', accountId: 'alice', side: 'sell', price: 100, qty: 5 });\n"
                "  const gtc = ex2.submitOrder({ id: 'b2', accountId: 'alice', side: 'buy', price: 100, qty: 5, stp: 'cancel_newest' });\n"
                "  assert.equal(gtc.fills.length, 1);\n"
                "  assert.equal(gtc.fills[0].qty, 2);\n"
                "  assert.equal(gtc.cancelled, 3);\n"
                "  assert.equal(gtc.remaining, 0);\n"
                "  assert.equal(ex2.book.bids.length, 0);\n"
                "});\n\n"
                "test('asymmetric maker floor vs taker ceil fees conserve total cash', () => {\n"
                "  const ex = new Exchange({ makerFeeBps: 15, takerFeeBps: 25 });\n"
                "  ex.deposit('maker', 1000, 10);\n"
                "  ex.deposit('taker', 5000, 0);\n"
                "  // notional = 333 * 1 = 333; makerFee = floor(333*15/10000)=0; takerFee = ceil(333*25/10000)=1\n"
                "  ex.submitOrder({ id: 's1', accountId: 'maker', side: 'sell', price: 333, qty: 1 });\n"
                "  const r = ex.submitOrder({ id: 'b1', accountId: 'taker', side: 'buy', price: 333, qty: 1 });\n"
                "  assert.equal(r.settlements[0].makerFee, 0);\n"
                "  assert.equal(r.settlements[0].takerFee, 1);\n"
                "  assert.equal(ex.ledger.feeRevenue, 1);\n"
                "  const totalCash = ex.ledger.balanceOf('maker').cash + ex.ledger.balanceOf('taker').cash + ex.ledger.feeRevenue;\n"
                "  assert.equal(totalCash, 6000);\n"
                "  assert.throws(() => ex.submitOrder({ id: 'x', accountId: 'a', side: 'buy', price: 10, qty: 1, tif: 'BOGUS' }));\n"
                "});\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_04 (JavaScript ESM): Hierarchical RBAC Policy & API Gateway (3 layers)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_04",
        "axis": "6A_bespoke_multimodule",
        "language": "javascript",
        "source_id": "bespoke/js_rbac_gateway",
        "title": "Hierarchical RBAC Policy Engine & API Gateway (JS ESM 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/policy.test.mjs",
            "tests/authorizer.test.mjs",
            "tests/gateway.test.mjs",
        ],
        "caller_test_files": [
            "tests/authorizer.test.mjs",
            "tests/gateway.test.mjs",
        ],
        "test_cmd": ["node", "--test"],
        "files": {
            "package.json": '{\n  "name": "rbac-suite6",\n  "version": "1.0.0",\n  "type": "module"\n}\n',
            "src/core/policy.mjs": (
                "export function matchResource(pattern, resource) {\n"
                "  if (pattern === '*') return true;\n"
                "  return pattern === resource;\n"
                "}\n\n"
                "export function evaluateRules(rules, action, resource) {\n"
                "  for (const r of rules) {\n"
                "    if ((r.action === '*' || r.action === action) && matchResource(r.resource, resource)) {\n"
                "      if (r.effect === 'allow') return { allowed: true, reason: 'matched_allow' };\n"
                "    }\n"
                "  }\n"
                "  return { allowed: false, reason: 'default_deny' };\n"
                "}\n"
            ),
            "src/services/authorizer.mjs": (
                "import { evaluateRules } from '../core/policy.mjs';\n\n"
                "export class Authorizer {\n"
                "  constructor(roleDefinitions, { maxDepth = 4 } = {}) {\n"
                "    this.roles = roleDefinitions;\n"
                "    this.maxDepth = maxDepth;\n"
                "  }\n\n"
                "  authorize(principalRoles, action, resource) {\n"
                "    const rules = [];\n"
                "    for (const rName of principalRoles) {\n"
                "      const def = this.roles[rName];\n"
                "      if (def && Array.isArray(def.rules)) {\n"
                "        rules.push(...def.rules);\n"
                "      }\n"
                "    }\n"
                "    return evaluateRules(rules, action, resource);\n"
                "  }\n"
                "}\n"
            ),
            "src/api/gateway.mjs": (
                "import { Authorizer } from '../services/authorizer.mjs';\n\n"
                "export class ApiGateway {\n"
                "  constructor(roleDefinitions, options = {}) {\n"
                "    this.authorizer = new Authorizer(roleDefinitions, options);\n"
                "  }\n\n"
                "  handleRequest(session, action, resource, nowMs) {\n"
                "    if (!session || !Array.isArray(session.roles)) {\n"
                "      return { status: 401, reason: 'missing_session' };\n"
                "    }\n"
                "    const decision = this.authorizer.authorize(session.roles, action, resource);\n"
                "    if (!decision.allowed) {\n"
                "      return { status: 403, reason: decision.reason };\n"
                "    }\n"
                "    return { status: 200, reason: decision.reason };\n"
                "  }\n"
                "}\n"
            ),
            "tests/policy.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { evaluateRules, matchResource } from '../src/core/policy.mjs';\n\n"
                "test('v1 exact policy matching', () => {\n"
                "  assert.equal(matchResource('/orgs/acme', '/orgs/acme'), true);\n"
                "  assert.equal(matchResource('/orgs/acme', '/orgs/beta'), false);\n"
                "  const d = evaluateRules([{ effect: 'allow', action: 'read', resource: '/orgs/acme' }], 'read', '/orgs/acme');\n"
                "  assert.equal(d.allowed, true);\n"
                "});\n"
            ),
            "tests/authorizer.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { Authorizer } from '../src/services/authorizer.mjs';\n\n"
                "test('v1 direct role allow', () => {\n"
                "  const auth = new Authorizer({\n"
                "    viewer: { rules: [{ effect: 'allow', action: 'read', resource: '/docs' }] },\n"
                "  });\n"
                "  assert.equal(auth.authorize(['viewer'], 'read', '/docs').allowed, true);\n"
                "  assert.equal(auth.authorize(['viewer'], 'write', '/docs').allowed, false);\n"
                "});\n"
            ),
            "tests/gateway.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { ApiGateway } from '../src/api/gateway.mjs';\n\n"
                "test('v1 gateway status codes', () => {\n"
                "  const gw = new ApiGateway({\n"
                "    reader: { rules: [{ effect: 'allow', action: 'read', resource: '/reports' }] },\n"
                "  });\n"
                "  assert.equal(gw.handleRequest(null, 'read', '/reports', 100).status, 401);\n"
                "  assert.equal(gw.handleRequest({ roles: ['reader'], expiresAt: 500 }, 'read', '/reports', 100).status, 200);\n"
                "  assert.equal(gw.handleRequest({ roles: ['reader'], expiresAt: 500 }, 'delete', '/reports', 100).status, 403);\n"
                "});\n"
            ),
        },
        "task_md": (
            "# Task 04: Upgrade RBAC Engine to Path-Segment Wildcards, Explicit Deny, Cycle-Safe Inheritance & Expiry (v2)\n\n"
            "Keep ALL existing protected tests passing without modifying them:\n"
            "- `tests/policy.test.mjs`\n"
            "- `tests/authorizer.test.mjs`\n"
            "- `tests/gateway.test.mjs`\n\n"
            "Upgrade `src/core/policy.mjs`, `src/services/authorizer.mjs`, and `src/api/gateway.mjs`:\n"
            "1. **Segment-Safe Resource Matching in `matchResource(pattern, resource)` (`src/core/policy.mjs`):**\n"
            "   - Normalize trailing slashes (except root `'/'`) before matching.\n"
            "   - `'*'` matches any resource.\n"
            "   - Prefix wildcard ending in `'/*'` (e.g. `'/orgs/acme/*'`, or `'/*'`): matches any descendant strictly under that prefix separated by `'/'` (e.g. `'/orgs/acme/*'` matches `'/orgs/acme/billing'` and `'/orgs/acme/billing/1'`, but MUST NOT match `'/orgs/acme2/billing'` and MUST NOT match `'/orgs/acme'` itself!).\n"
            "   - Single-segment wildcard `'/orgs/*/billing'`: a `'*'` segment matches exactly ONE non-empty path segment (never across `'/'`).\n"
            "2. **Explicit Deny Precedence in `evaluateRules(rules, action, resource)` (`src/core/policy.mjs`):**\n"
            "   - Evaluate ALL matching rules. If ANY matching rule has `effect === 'deny'`, ALWAYS return `{ allowed: false, reason: 'explicit_deny' }` regardless of rule ordering.\n"
            "   - Otherwise if ANY matching rule has `effect === 'allow'`, return `{ allowed: true, reason: 'matched_allow' }`.\n"
            "   - Otherwise return `{ allowed: false, reason: 'default_deny' }`.\n"
            "3. **Cycle-Safe Role Inheritance with `maxDepth` in `Authorizer.authorize` (`src/services/authorizer.mjs`):**\n"
            "   - Each role definition may include `inherits: string[]`.\n"
            "   - Traverse inherited roles via BFS starting at depth `0` for `principalRoles` (direct parents are depth `1`, etc.), avoiding infinite loops on cyclic role graphs (`A -> B -> A`).\n"
            "   - Collect rules from every reachable role at `depth <= this.maxDepth` (roles strictly beyond `this.maxDepth` MUST NOT be expanded or included!).\n"
            "4. **Session Expiry Boundary in `ApiGateway.handleRequest(session, action, resource, nowMs)` (`src/api/gateway.mjs`):**\n"
            "   - If `typeof session.expiresAt === 'number'` and `nowMs >= session.expiresAt`, return `{ status: 401, reason: 'session_expired' }` (strictly expired at the exact boundary `nowMs === expiresAt`, valid when `nowMs < expiresAt`).\n"
            "   - If `session.revoked === true`, return `{ status: 401, reason: 'session_revoked' }`.\n"
            "5. Add comprehensive v2 tests in `tests/v2_rbac.test.mjs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_v2_rbac.test.mjs": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { ApiGateway } from '../src/api/gateway.mjs';\n"
                "import { evaluateRules, matchResource } from '../src/core/policy.mjs';\n"
                "import { Authorizer } from '../src/services/authorizer.mjs';\n\n"
                "test('segment-safe prefix and single-segment wildcards', () => {\n"
                "  assert.equal(matchResource('/orgs/acme/*', '/orgs/acme/billing'), true);\n"
                "  assert.equal(matchResource('/orgs/acme/*', '/orgs/acme/billing/42'), true);\n"
                "  assert.equal(matchResource('/orgs/acme/*', '/orgs/acme2/billing'), false);\n"
                "  assert.equal(matchResource('/orgs/acme/*', '/orgs/acme'), false);\n"
                "  assert.equal(matchResource('/orgs/*/billing', '/orgs/acme/billing'), true);\n"
                "  assert.equal(matchResource('/orgs/*/billing', '/orgs/acme/sub/billing'), false);\n"
                "  assert.equal(matchResource('/orgs/acme/', '/orgs/acme'), true);\n"
                "});\n\n"
                "test('explicit deny overrides allow regardless of order or inheritance', () => {\n"
                "  const d = evaluateRules([\n"
                "    { effect: 'allow', action: '*', resource: '/orgs/acme/*' },\n"
                "    { effect: 'deny', action: 'delete', resource: '/orgs/acme/secrets/*' },\n"
                "  ], 'delete', '/orgs/acme/secrets/k1');\n"
                "  assert.deepEqual(d, { allowed: false, reason: 'explicit_deny' });\n"
                "});\n\n"
                "test('cycle-safe inheritance respects exact maxDepth boundary', () => {\n"
                "  const roles = {\n"
                "    r0: { inherits: ['r1'], rules: [] },\n"
                "    r1: { inherits: ['r2', 'r0'], rules: [{ effect: 'allow', action: 'read', resource: '/d1' }] },\n"
                "    r2: { inherits: ['r3'], rules: [{ effect: 'allow', action: 'read', resource: '/d2' }] },\n"
                "    r3: { inherits: [], rules: [{ effect: 'allow', action: 'read', resource: '/d3' }] },\n"
                "  };\n"
                "  const auth = new Authorizer(roles, { maxDepth: 2 });\n"
                "  assert.equal(auth.authorize(['r0'], 'read', '/d1').allowed, true);\n"
                "  assert.equal(auth.authorize(['r0'], 'read', '/d2').allowed, true);\n"
                "  assert.equal(auth.authorize(['r0'], 'read', '/d3').allowed, false);\n"
                "});\n\n"
                "test('gateway exact expiry boundary and revocation', () => {\n"
                "  const gw = new ApiGateway({\n"
                "    admin: { rules: [{ effect: 'allow', action: '*', resource: '*' }] },\n"
                "  });\n"
                "  assert.equal(gw.handleRequest({ roles: ['admin'], expiresAt: 1000 }, 'read', '/a', 999).status, 200);\n"
                "  assert.deepEqual(gw.handleRequest({ roles: ['admin'], expiresAt: 1000 }, 'read', '/a', 1000), { status: 401, reason: 'session_expired' });\n"
                "  assert.deepEqual(gw.handleRequest({ roles: ['admin'], expiresAt: 2000, revoked: true }, 'read', '/a', 500), { status: 401, reason: 'session_revoked' });\n"
                "});\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_05 (Rust): WAL Segment Compactor & Range Index (zero-dep 3-layer)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_05",
        "axis": "6A_bespoke_multimodule",
        "language": "rust",
        "source_id": "bespoke/rs_wal_compactor",
        "title": "WAL Segment Compactor, FNV-1a Codec & Range Index (Rust 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/codec_tests.rs",
            "tests/compactor_tests.rs",
            "tests/store_api_tests.rs",
        ],
        "caller_test_files": [
            "tests/compactor_tests.rs",
            "tests/store_api_tests.rs",
        ],
        "test_cmd": ["cargo", "test", "--quiet"],
        "files": {
            "Cargo.toml": (
                '[package]\nname = "wal_store"\nversion = "0.1.0"\nedition = "2021"\n'
            ),
            "src/lib.rs": (
                "pub mod core;\n"
                "pub mod services;\n"
                "pub mod api;\n"
            ),
            "src/core/mod.rs": "pub mod codec;\n",
            "src/core/codec.rs": (
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub enum RecordOp {\n"
                "    Put(String),\n"
                "    Delete,\n"
                "}\n\n"
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct WalRecord {\n"
                "    pub lsn: u64,\n"
                "    pub key: String,\n"
                "    pub op: RecordOp,\n"
                "}\n\n"
                "pub fn fnv1a_32(bytes: &[u8]) -> u32 {\n"
                "    let mut h: u32 = 0x811c9dc5;\n"
                "    for &b in bytes {\n"
                "        h ^= u32::from(b);\n"
                "        h = h.wrapping_mul(0x01000193);\n"
                "    }\n"
                "    h\n"
                "}\n\n"
                "pub fn encode_record(rec: &WalRecord) -> String {\n"
                "    let payload = match &rec.op {\n"
                "        RecordOp::Put(v) => format!(\"{}|P|{}|{}\", rec.lsn, rec.key, v),\n"
                "        RecordOp::Delete => format!(\"{}|D|{}\", rec.lsn, rec.key),\n"
                "    };\n"
                "    let csum = fnv1a_32(payload.as_bytes());\n"
                "    format!(\"{:08x}:{}\", csum, payload)\n"
                "}\n\n"
                "pub fn decode_record(line: &str) -> Result<WalRecord, String> {\n"
                "    let (hex, payload) = line.split_once(':').ok_or_else(|| \"missing checksum\".to_string())?;\n"
                "    let expected = u32::from_str_radix(hex, 16).map_err(|_| \"bad hex\".to_string())?;\n"
                "    if fnv1a_32(payload.as_bytes()) != expected {\n"
                "        return Err(\"checksum mismatch\".to_string());\n"
                "    }\n"
                "    let mut parts = payload.splitn(4, '|');\n"
                "    let lsn: u64 = parts.next().ok_or(\"missing lsn\")?.parse().map_err(|_| \"bad lsn\")?;\n"
                "    let tag = parts.next().ok_or(\"missing tag\")?;\n"
                "    let key = parts.next().ok_or(\"missing key\")?.to_string();\n"
                "    let op = match tag {\n"
                "        \"P\" => RecordOp::Put(parts.next().ok_or(\"missing val\")?.to_string()),\n"
                "        \"D\" => RecordOp::Delete,\n"
                "        _ => return Err(\"bad tag\".to_string()),\n"
                "    };\n"
                "    Ok(WalRecord { lsn, key, op })\n"
                "}\n"
            ),
            "src/services/mod.rs": "pub mod compactor;\n",
            "src/services/compactor.rs": (
                "use std::collections::BTreeMap;\n"
                "use crate::core::codec::WalRecord;\n\n"
                "pub fn compact_segments(\n"
                "    segments: &[Vec<WalRecord>],\n"
                "    safe_watermark: u64,\n"
                "    has_older_segments: bool,\n"
                ") -> Vec<WalRecord> {\n"
                "    let _ = (safe_watermark, has_older_segments);\n"
                "    let mut latest: BTreeMap<String, WalRecord> = BTreeMap::new();\n"
                "    for seg in segments {\n"
                "        for rec in seg {\n"
                "            latest.insert(rec.key.clone(), rec.clone());\n"
                "        }\n"
                "    }\n"
                "    latest.into_values().collect()\n"
                "}\n"
            ),
            "src/api/mod.rs": "pub mod store;\n",
            "src/api/store.rs": (
                "use crate::core::codec::{RecordOp, WalRecord};\n"
                "use crate::services::compactor::compact_segments;\n\n"
                "#[derive(Default)]\n"
                "pub struct WalStore {\n"
                "    pub segments: Vec<Vec<WalRecord>>,\n"
                "}\n\n"
                "impl WalStore {\n"
                "    pub fn new() -> Self { Self { segments: Vec::new() } }\n"
                "    pub fn push_segment(&mut self, seg: Vec<WalRecord>) { self.segments.push(seg); }\n\n"
                "    pub fn get(&self, key: &str) -> Option<String> {\n"
                "        let compacted = compact_segments(&self.segments, 0, true);\n"
                "        for rec in compacted {\n"
                "            if rec.key == key {\n"
                "                return match rec.op {\n"
                "                    RecordOp::Put(v) => Some(v),\n"
                "                    RecordOp::Delete => None,\n"
                "                };\n"
                "            }\n"
                "        }\n"
                "        None\n"
                "    }\n"
                "}\n"
            ),
            "tests/codec_tests.rs": (
                "use wal_store::core::codec::{decode_record, encode_record, RecordOp, WalRecord};\n\n"
                "#[test]\n"
                "fn v1_roundtrip_and_checksum() {\n"
                "    let rec = WalRecord { lsn: 7, key: \"k1\".into(), op: RecordOp::Put(\"v1\".into()) };\n"
                "    let enc = encode_record(&rec);\n"
                "    assert_eq!(decode_record(&enc).unwrap(), rec);\n"
                "    let corrupted = format!(\"00000000:{}\", enc.split_once(':').unwrap().1);\n"
                "    assert!(decode_record(&corrupted).is_err());\n"
                "}\n"
            ),
            "tests/compactor_tests.rs": (
                "use wal_store::core::codec::{RecordOp, WalRecord};\n"
                "use wal_store::services::compactor::compact_segments;\n\n"
                "#[test]\n"
                "fn v1_compacts_single_segment() {\n"
                "    let seg = vec![\n"
                "        WalRecord { lsn: 1, key: \"a\".into(), op: RecordOp::Put(\"1\".into()) },\n"
                "        WalRecord { lsn: 2, key: \"a\".into(), op: RecordOp::Put(\"2\".into()) },\n"
                "    ];\n"
                "    let out = compact_segments(&[seg], 0, false);\n"
                "    assert_eq!(out.len(), 1);\n"
                "    assert_eq!(out[0].lsn, 2);\n"
                "}\n"
            ),
            "tests/store_api_tests.rs": (
                "use wal_store::api::store::WalStore;\n"
                "use wal_store::core::codec::{RecordOp, WalRecord};\n\n"
                "#[test]\n"
                "fn v1_store_get() {\n"
                "    let mut st = WalStore::new();\n"
                "    st.push_segment(vec![WalRecord { lsn: 1, key: \"k\".into(), op: RecordOp::Put(\"val\".into()) }]);\n"
                "    assert_eq!(st.get(\"k\").as_deref(), Some(\"val\"));\n"
                "    assert_eq!(st.get(\"missing\"), None);\n"
                "}\n"
            ),
        },
        "task_md": (
            "# Task 05: Upgrade WAL Compactor to LSN-Ordered Watermark GC & Range Scans (v2)\n\n"
            "Keep ALL existing protected tests passing without modifying them:\n"
            "- `tests/codec_tests.rs`\n"
            "- `tests/compactor_tests.rs`\n"
            "- `tests/store_api_tests.rs`\n\n"
            "Upgrade `src/core/codec.rs`, `src/services/compactor.rs`, and `src/api/store.rs`:\n"
            "1. **LSN-Ordered Deduplication & Watermark Tombstone GC in `compact_segments(segments, safe_watermark, has_older_segments)` (`src/services/compactor.rs`):**\n"
            "   - Segments may arrive **out of LSN order**! For every key, retain ONLY the record with the **highest `lsn`** (if two records share the exact same `(key, lsn)`, prefer the later-encountered one).\n"
            "   - **Tombstone GC rule:** If the winning highest-LSN record for a key is `RecordOp::Delete`, DROP it if and only if `!has_older_segments && rec.lsn <= safe_watermark`. Otherwise (either `has_older_segments == true` OR `rec.lsn > safe_watermark`) KEEP the tombstone!\n"
            "   - Return records sorted lexicographically by `key`.\n"
            "2. **Frame Batch Recovery in `src/core/codec.rs`:**\n"
            "   - Add `pub fn decode_segment(raw: &str) -> (Vec<WalRecord>, usize)`: parses newline-delimited frames, skipping blank lines, collecting valid records and counting corrupted/malformed lines in the second tuple element (never panicking on truncated frames).\n"
            "3. **Range Scan & In-Place Compaction in `WalStore` (`src/api/store.rs`):**\n"
            "   - Add `pub fn compact_all(&mut self, safe_watermark: u64)` which replaces `self.segments` with a single compacted segment (`has_older_segments = false`, or empty vec if compacted result is empty).\n"
            "   - Add `pub fn scan_range(&self, start_incl: &str, end_excl: &str) -> Vec<(String, String)>`: returns sorted `(key, value)` pairs for all **live** (`RecordOp::Put`) keys satisfying `start_incl <= key < end_excl` (properly honoring highest-LSN tombstones even if an older segment had a `Put` for that key!). If `start_incl >= end_excl`, return an empty `Vec`.\n"
            "4. Add thorough v2 tests in `tests/v2_wal_tests.rs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_v2_wal_tests.rs": (
                "use wal_store::api::store::WalStore;\n"
                "use wal_store::core::codec::{decode_segment, encode_record, RecordOp, WalRecord};\n"
                "use wal_store::services::compactor::compact_segments;\n\n"
                "#[test]\n"
                "fn out_of_order_lsn_and_watermark_tombstone_gc() {\n"
                "    let newer_seg = vec![\n"
                "        WalRecord { lsn: 10, key: \"a\".into(), op: RecordOp::Delete },\n"
                "        WalRecord { lsn: 11, key: \"b\".into(), op: RecordOp::Delete },\n"
                "        WalRecord { lsn: 9, key: \"c\".into(), op: RecordOp::Put(\"new_c\".into()) },\n"
                "    ];\n"
                "    let older_seg = vec![\n"
                "        WalRecord { lsn: 5, key: \"a\".into(), op: RecordOp::Put(\"old_a\".into()) },\n"
                "        WalRecord { lsn: 4, key: \"c\".into(), op: RecordOp::Put(\"old_c\".into()) },\n"
                "    ];\n"
                "    // safe_watermark=10, has_older_segments=false => 'a' (lsn=10 <= 10) dropped; 'b' (lsn=11 > 10) kept!\n"
                "    let c1 = compact_segments(&[newer_seg.clone(), older_seg.clone()], 10, false);\n"
                "    assert_eq!(c1.len(), 2);\n"
                "    assert_eq!(c1[0].key, \"b\");\n"
                "    assert_eq!(c1[0].op, RecordOp::Delete);\n"
                "    assert_eq!(c1[1].key, \"c\");\n"
                "    assert_eq!(c1[1].op, RecordOp::Put(\"new_c\".into()));\n\n"
                "    // has_older_segments=true => BOTH tombstones kept!\n"
                "    let c2 = compact_segments(&[newer_seg, older_seg], 10, true);\n"
                "    assert_eq!(c2.len(), 3);\n"
                "    assert_eq!(c2[0].key, \"a\");\n"
                "}\n\n"
                "#[test]\n"
                "fn range_scan_boundaries_and_tombstone_masking() {\n"
                "    let mut st = WalStore::new();\n"
                "    st.push_segment(vec![\n"
                "        WalRecord { lsn: 1, key: \"a\".into(), op: RecordOp::Put(\"1\".into()) },\n"
                "        WalRecord { lsn: 2, key: \"b\".into(), op: RecordOp::Put(\"2\".into()) },\n"
                "        WalRecord { lsn: 3, key: \"c\".into(), op: RecordOp::Put(\"3\".into()) },\n"
                "        WalRecord { lsn: 4, key: \"d\".into(), op: RecordOp::Put(\"4\".into()) },\n"
                "    ]);\n"
                "    st.push_segment(vec![\n"
                "        WalRecord { lsn: 6, key: \"b\".into(), op: RecordOp::Delete },\n"
                "    ]);\n"
                "    // start_incl='a', end_excl='d' => ['a', 'c'] ('b' masked, 'd' excluded)\n"
                "    assert_eq!(st.scan_range(\"a\", \"d\"), vec![(\"a\".into(), \"1\".into()), (\"c\".into(), \"3\".into())]);\n"
                "    assert!(st.scan_range(\"d\", \"d\").is_empty());\n"
                "    assert!(st.scan_range(\"z\", \"a\").is_empty());\n"
                "    st.compact_all(6);\n"
                "    assert_eq!(st.segments.len(), 1);\n"
                "    assert_eq!(st.get(\"b\"), None);\n"
                "    assert_eq!(st.get(\"c\").as_deref(), Some(\"3\"));\n"
                "}\n\n"
                "#[test]\n"
                "fn decode_segment_skips_corrupted_lines() {\n"
                "    let r1 = encode_record(&WalRecord { lsn: 1, key: \"k\".into(), op: RecordOp::Put(\"v\".into()) });\n"
                "    let raw = format!(\"{}\\n\\nbad_frame\\n00000000:1|P|k|v\\n\", r1);\n"
                "    let (recs, bad) = decode_segment(&raw);\n"
                "    assert_eq!(recs.len(), 1);\n"
                "    assert_eq!(bad, 2);\n"
                "}\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_06 (Rust): Distributed Lease Manager & Fencing Quorum (zero-dep 3-layer)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_06",
        "axis": "6A_bespoke_multimodule",
        "language": "rust",
        "source_id": "bespoke/rs_lease_quorum",
        "title": "Distributed Lease Manager & Fencing Token Quorum (Rust 3-layer)",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/clock_tests.rs",
            "tests/lease_tests.rs",
            "tests/coordinator_tests.rs",
        ],
        "caller_test_files": [
            "tests/lease_tests.rs",
            "tests/coordinator_tests.rs",
        ],
        "test_cmd": ["cargo", "test", "--quiet"],
        "files": {
            "Cargo.toml": (
                '[package]\nname = "lease_quorum"\nversion = "0.1.0"\nedition = "2021"\n'
            ),
            "src/lib.rs": (
                "pub mod core;\n"
                "pub mod services;\n"
                "pub mod api;\n"
            ),
            "src/core/mod.rs": "pub mod clock;\n",
            "src/core/clock.rs": (
                "pub fn is_expired(now_ms: u64, expires_at_ms: u64) -> bool {\n"
                "    now_ms >= expires_at_ms\n"
                "}\n\n"
                "pub fn has_quorum(votes: usize, cluster_size: usize) -> bool {\n"
                "    cluster_size > 0 && votes * 2 > cluster_size\n"
                "}\n"
            ),
            "src/services/mod.rs": "pub mod lease;\n",
            "src/services/lease.rs": (
                "use crate::core::clock::is_expired;\n\n"
                "#[derive(Debug, Clone, PartialEq, Eq)]\n"
                "pub struct Lease {\n"
                "    pub holder: String,\n"
                "    pub token: u64,\n"
                "    pub expires_at_ms: u64,\n"
                "}\n\n"
                "pub struct LeaseManager {\n"
                "    current: Option<Lease>,\n"
                "    next_token: u64,\n"
                "}\n\n"
                "impl LeaseManager {\n"
                "    pub fn new() -> Self { Self { current: None, next_token: 1 } }\n\n"
                "    pub fn acquire(&mut self, holder: &str, now_ms: u64, ttl_ms: u64) -> Result<Lease, String> {\n"
                "        if ttl_ms == 0 { return Err(\"ttl must be positive\".into()); }\n"
                "        if let Some(ref cur) = self.current {\n"
                "            if !is_expired(now_ms, cur.expires_at_ms) && cur.holder != holder {\n"
                "                return Err(\"lease held by another node\".into());\n"
                "            }\n"
                "        }\n"
                "        let lease = Lease {\n"
                "            holder: holder.to_string(),\n"
                "            token: self.next_token,\n"
                "            expires_at_ms: now_ms.saturating_add(ttl_ms),\n"
                "        };\n"
                "        self.next_token += 1;\n"
                "        self.current = Some(lease.clone());\n"
                "        Ok(lease)\n"
                "    }\n\n"
                "    pub fn current_lease(&self, now_ms: u64) -> Option<&Lease> {\n"
                "        self.current.as_ref().filter(|l| !is_expired(now_ms, l.expires_at_ms))\n"
                "    }\n"
                "}\n"
            ),
            "src/api/mod.rs": "pub mod coordinator;\n",
            "src/api/coordinator.rs": (
                "use std::collections::BTreeMap;\n"
                "use crate::services::lease::{Lease, LeaseManager};\n\n"
                "pub struct Coordinator {\n"
                "    pub leases: LeaseManager,\n"
                "    pub data: BTreeMap<String, String>,\n"
                "}\n\n"
                "impl Coordinator {\n"
                "    pub fn new() -> Self {\n"
                "        Self { leases: LeaseManager::new(), data: BTreeMap::new() }\n"
                "    }\n\n"
                "    pub fn acquire_leader(&mut self, holder: &str, now_ms: u64, ttl_ms: u64) -> Result<Lease, String> {\n"
                "        self.leases.acquire(holder, now_ms, ttl_ms)\n"
                "    }\n"
                "}\n"
            ),
            "tests/clock_tests.rs": (
                "use lease_quorum::core::clock::{has_quorum, is_expired};\n\n"
                "#[test]\n"
                "fn v1_clock_and_quorum_basics() {\n"
                "    assert!(!is_expired(99, 100));\n"
                "    assert!(is_expired(100, 100));\n"
                "    assert!(has_quorum(2, 3));\n"
                "    assert!(!has_quorum(2, 4));\n"
                "}\n"
            ),
            "tests/lease_tests.rs": (
                "use lease_quorum::services::lease::LeaseManager;\n\n"
                "#[test]\n"
                "fn v1_acquire_and_expiry() {\n"
                "    let mut lm = LeaseManager::new();\n"
                "    let l1 = lm.acquire(\"n1\", 100, 50).unwrap();\n"
                "    assert_eq!(l1.token, 1);\n"
                "    assert!(lm.acquire(\"n2\", 149, 50).is_err());\n"
                "    let l2 = lm.acquire(\"n2\", 150, 50).unwrap();\n"
                "    assert_eq!(l2.token, 2);\n"
                "}\n"
            ),
            "tests/coordinator_tests.rs": (
                "use lease_quorum::api::coordinator::Coordinator;\n\n"
                "#[test]\n"
                "fn v1_coordinator_leader() {\n"
                "    let mut c = Coordinator::new();\n"
                "    let l = c.acquire_leader(\"node-a\", 10, 100).unwrap();\n"
                "    assert_eq!(l.holder, \"node-a\");\n"
                "    assert_eq!(l.expires_at_ms, 110);\n"
                "}\n"
            ),
        },
        "task_md": (
            "# Task 06: Upgrade Lease Manager to Quorum-Gated Renewal, Grace Window & Fenced Writes (v2)\n\n"
            "Keep ALL existing protected tests passing without modifying them:\n"
            "- `tests/clock_tests.rs`\n"
            "- `tests/lease_tests.rs`\n"
            "- `tests/coordinator_tests.rs`\n\n"
            "Upgrade `src/core/clock.rs`, `src/services/lease.rs`, and `src/api/coordinator.rs`:\n"
            "1. **Renewal Grace Window Helper in `src/core/clock.rs`:**\n"
            "   - Add `pub fn within_renewal_window(now_ms: u64, expires_at_ms: u64, grace_ms: u64) -> bool`: returns `true` iff `now_ms < expires_at_ms.saturating_add(grace_ms)` (strictly `<` at the boundary!).\n"
            "2. **Quorum Acquire, Renew & Release in `LeaseManager` (`src/services/lease.rs`):**\n"
            "   - Add `pub fn acquire_with_quorum(&mut self, holder: &str, now_ms: u64, ttl_ms: u64, votes: usize, cluster_size: usize) -> Result<Lease, String>`: fails with `Err(\"no quorum\")` if `!has_quorum(votes, cluster_size)`, otherwise delegates to `acquire`.\n"
            "   - Add `pub fn renew(&mut self, holder: &str, token: u64, now_ms: u64, ttl_ms: u64, grace_ms: u64) -> Result<Lease, String>`:\n"
            "     - Reject `ttl_ms == 0`.\n"
            "     - Succeeds ONLY if `self.current` matches BOTH `cur.holder == holder` AND `cur.token == token` AND `within_renewal_window(now_ms, cur.expires_at_ms, grace_ms)`.\n"
            "     - Renewal keeps the **same `token`** and updates `expires_at_ms = now_ms.saturating_add(ttl_ms)`.\n"
            "   - Add `pub fn release(&mut self, holder: &str, token: u64) -> Result<(), String>`: clears `self.current` ONLY if `cur.holder == holder && cur.token == token`; otherwise returns `Err` (does NOT decrement `next_token` so fencing tokens remain strictly monotonic!).\n"
            "3. **Fenced Storage Writes in `Coordinator` (`src/api/coordinator.rs`):**\n"
            "   - Track `highest_fencing_token: u64` (starts at `0`).\n"
            "   - Add `pub fn write_fenced(&mut self, key: &str, value: &str, token: u64) -> Result<(), String>`: rejects `token == 0` or `token < self.highest_fencing_token` with `Err(\"stale fencing token\")`. When `token >= self.highest_fencing_token`, updates `self.highest_fencing_token = token` and inserts `(key, value)` into `self.data`.\n"
            "4. Add thorough v2 tests in `tests/v2_quorum_tests.rs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_v2_quorum_tests.rs": (
                "use lease_quorum::api::coordinator::Coordinator;\n"
                "use lease_quorum::core::clock::within_renewal_window;\n"
                "use lease_quorum::services::lease::LeaseManager;\n\n"
                "#[test]\n"
                "fn quorum_boundary_and_renewal_grace() {\n"
                "    assert!(within_renewal_window(119, 100, 20));\n"
                "    assert!(!within_renewal_window(120, 100, 20));\n"
                "    let mut lm = LeaseManager::new();\n"
                "    assert!(lm.acquire_with_quorum(\"a\", 100, 50, 2, 4).is_err());\n"
                "    let l1 = lm.acquire_with_quorum(\"a\", 100, 50, 3, 4).unwrap();\n"
                "    assert_eq!(l1.token, 1);\n"
                "    // Expired at 150, grace 10 => renewable at 159, rejected at 160\n"
                "    assert!(lm.renew(\"a\", 1, 160, 50, 10).is_err());\n"
                "    let r = lm.renew(\"a\", 1, 159, 50, 10).unwrap();\n"
                "    assert_eq!(r.token, 1);\n"
                "    assert_eq!(r.expires_at_ms, 209);\n"
                "    assert!(lm.renew(\"b\", 1, 160, 50, 10).is_err());\n"
                "    assert!(lm.renew(\"a\", 99, 160, 50, 10).is_err());\n"
                "}\n\n"
                "#[test]\n"
                "fn release_preserves_monotonic_tokens_and_fences_stale_writes() {\n"
                "    let mut c = Coordinator::new();\n"
                "    let l1 = c.acquire_leader(\"n1\", 0, 100).unwrap();\n"
                "    assert_eq!(l1.token, 1);\n"
                "    assert!(c.leases.release(\"n2\", 1).is_err());\n"
                "    c.leases.release(\"n1\", 1).unwrap();\n"
                "    let l2 = c.acquire_leader(\"n2\", 10, 100).unwrap();\n"
                "    assert_eq!(l2.token, 2);\n"
                "    assert!(c.write_fenced(\"k\", \"zero\", 0).is_err());\n"
                "    c.write_fenced(\"k\", \"from_n2\", l2.token).unwrap();\n"
                "    // Stale n1 wakes up from GC pause and tries to write with token 1 -> MUST FAIL!\n"
                "    assert!(c.write_fenced(\"k\", \"stale_n1\", l1.token).is_err());\n"
                "    assert_eq!(c.data.get(\"k\").map(String::as_str), Some(\"from_n2\"));\n"
                "    // Same current token 2 can keep writing\n"
                "    c.write_fenced(\"k\", \"from_n2_again\", l2.token).unwrap();\n"
                "    assert_eq!(c.data.get(\"k\").map(String::as_str), Some(\"from_n2_again\"));\n"
                "}\n"
            ),
        },
    })

    return tasks


# =============================================================================
# PART 2: 6 REAL ZERO-DEP MULTI-FILE OSS REPOS (task_07 .. task_12)
# Copied directly from cached catalog_200_repos (`scratch/bench200_repos/`)
# =============================================================================

def _real_oss_tasks(oss_cache_root: Path) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []

    # -------------------------------------------------------------------------
    # task_07 (Real OSS Python): pypa/packaging
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_07",
        "axis": "6A_real_oss_multimodule",
        "language": "python",
        "source_id": "oss/pypa/packaging",
        "oss_slug": "python_pypa_packaging",
        "oss_copy_paths": ["src/packaging"],
        "title": "pypa/packaging: SpecifierSet.select_best & Multi-Requirement Merger",
        "prod_roots": ["src/packaging/"],
        "pythonpath_extra": ["src"],
        "protected_test_files": ["tests/test_baseline_packaging.py"],
        "caller_test_files": ["tests/test_baseline_packaging.py"],
        "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
        "files": {
            "pyproject.toml": (
                '[project]\nname = "packaging-suite6"\nversion = "0.1.0"\n\n'
                '[tool.pytest.ini_options]\npythonpath = ["src"]\n'
            ),
            "tests/test_baseline_packaging.py": (
                "from packaging.markers import Marker\n"
                "from packaging.requirements import Requirement\n"
                "from packaging.specifiers import SpecifierSet\n"
                "from packaging.utils import canonicalize_name\n"
                "from packaging.version import Version\n\n"
                "def test_baseline_packaging_core():\n"
                "    assert Version('1.2.3') > Version('1.2.3a1')\n"
                "    sp = SpecifierSet('>=1.0,<2.0')\n"
                "    assert sp.contains('1.5.0')\n"
                "    assert not sp.contains('2.0.0')\n"
                "    req = Requirement('Requests[security]>=2.28; python_version >= \"3.10\"')\n"
                "    assert canonicalize_name(req.name) == 'requests'\n"
                "    assert 'security' in req.extras\n"
                "    assert Marker('os_name == \"posix\"').evaluate({'os_name': 'posix'})\n"
            ),
        },
        "task_md": (
            "# Task 07 (Real OSS — `pypa/packaging`): Specifier Best-Version Selection & Multi-Requirement Merging\n\n"
            "This repository contains the real `pypa/packaging` multi-file library under `src/packaging/`.\n"
            "Keep `tests/test_baseline_packaging.py` passing without modifying it.\n\n"
            "Implement two cross-module capabilities across `src/packaging/specifiers.py` and `src/packaging/requirements.py`:\n"
            "1. **`SpecifierSet.select_best(self, versions, prereleases=None, prefer_lowest=False) -> Version | None`** in `src/packaging/specifiers.py`:\n"
            "   - Accepts an iterable of `Version | str` (parse strings via `Version(v)`).\n"
            "   - Uses `self.filter(parsed_versions, prereleases=prereleases)` so PEP 440 prerelease semantics (including fallback to prereleases ONLY when no final versions match and `prereleases is None`) are preserved faithfully.\n"
            "   - Returns the highest matching `Version` (or lowest when `prefer_lowest=True`), or `None` if no version matches.\n"
            "2. **`merge_requirements(reqs, env=None) -> dict[str, Requirement]`** exported from `packaging.requirements` (`src/packaging/requirements.py`, also add to `__all__`):\n"
            "   - Accepts an iterable of `Requirement | str` and optional marker environment `env: dict[str, str] | None`.\n"
            "   - If a requirement has `req.marker is not None`, evaluate `req.marker.evaluate(env)` and **drop** the requirement if it evaluates to `False`.\n"
            "   - Group remaining requirements by `canonicalize_name(req.name)` (using the canonicalized name as the output dict key and merged `Requirement.name`).\n"
            "   - For each group:\n"
            "     - Combine all `SpecifierSet`s via `&` (`merged_spec = merged_spec & req.specifier`).\n"
            "     - Combine `extras` via set union.\n"
            "     - If two requirements in the group have different non-None `url`s, OR one has a `url` and another has a non-empty `specifier`, raise `ValueError`.\n"
            "     - **Contradiction check:** Detect impossible merged `SpecifierSet` bounds and raise `ValueError` for: (a) two distinct exact pins (`==1.0,==2.0`), (b) an exact pin excluded by another specifier (`==1.0,!=1.0` or `==1.0,>=2.0` or `==1.0,<1.0`), or (c) inverted/empty numeric range bounds (`>=2.0,<2.0`, `>1.5,<=1.5`, `>=2.0,<=1.9`, `>1.0,<1.0`, or `~=1.4.2,>=1.5.0`).\n"
            "     - Construct and return the merged `Requirement` (with `marker=None` since markers were already evaluated).\n"
            "3. Add thorough unit tests in `tests/test_packaging_v2.py`.\n"
        ),
        "hidden_tests": {
            "tests/test_hidden_packaging_v2.py": (
                "import pytest\n"
                "from packaging.requirements import Requirement, merge_requirements\n"
                "from packaging.specifiers import SpecifierSet\n"
                "from packaging.version import Version\n\n"
                "def test_select_best_pep440_prerelease_semantics():\n"
                "    sp = SpecifierSet('>=1.0,<2.0')\n"
                "    assert sp.select_best(['0.9', '1.0', '1.9a1', '1.5', '2.0']) == Version('1.5')\n"
                "    assert sp.select_best(['0.9', '1.0', '1.9a1', '1.5', '2.0'], prefer_lowest=True) == Version('1.0')\n"
                "    assert sp.select_best(['1.9a1', '1.5'], prereleases=True) == Version('1.9a1')\n"
                "    # Fallback when ONLY prereleases satisfy and prereleases=None:\n"
                "    assert sp.select_best(['0.9', '1.1a1', '1.2a1', '2.0']) == Version('1.2a1')\n"
                "    assert sp.select_best(['0.9', '2.0']) is None\n\n"
                "def test_merge_requirements_canonical_markers_and_extras():\n"
                "    merged = merge_requirements([\n"
                "        'My_Pkg[a]>=1.0,<3.0',\n"
                "        Requirement('my-pkg[b]>=1.5,<2.5; os_name == \"posix\"'),\n"
                "        'my.pkg[c]==9.9; os_name == \"nt\"',\n"
                "    ], env={'os_name': 'posix'})\n"
                "    assert list(merged.keys()) == ['my-pkg']\n"
                "    r = merged['my-pkg']\n"
                "    assert r.extras == {'a', 'b'}\n"
                "    assert r.specifier.contains('1.5') and not r.specifier.contains('1.4') and not r.specifier.contains('2.5')\n\n"
                "def test_merge_requirements_contradictions():\n"
                "    for bad in (\n"
                "        ['pkg==1.0', 'pkg==2.0'],\n"
                "        ['pkg==1.0', 'pkg!=1.0'],\n"
                "        ['pkg>=2.0', 'pkg<2.0'],\n"
                "        ['pkg>1.5', 'pkg<=1.5'],\n"
                "        ['pkg~=1.4.2', 'pkg>=1.5.0'],\n"
                "        ['pkg @ https://a.example/x.whl', 'pkg @ https://b.example/y.whl'],\n"
                "    ):\n"
                "        with pytest.raises(ValueError):\n"
                "            merge_requirements(bad)\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_08 (Real OSS Python): andialbrecht/sqlparse
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_08",
        "axis": "6A_real_oss_multimodule",
        "language": "python",
        "source_id": "oss/andialbrecht/sqlparse",
        "oss_slug": "python_andialbrecht_sqlparse",
        "oss_copy_paths": ["sqlparse"],
        "title": "sqlparse: Read-Only Statement Analyzer & Strict Formatter Validation",
        "prod_roots": ["sqlparse/"],
        "protected_test_files": ["tests/test_baseline_sqlparse.py"],
        "caller_test_files": ["tests/test_baseline_sqlparse.py"],
        "test_cmd": ["pytest", "-q", "-p", "no:cacheprovider"],
        "files": {
            "tests/test_baseline_sqlparse.py": (
                "import sqlparse\n\n"
                "def test_baseline_sqlparse_parse_split_format():\n"
                "    stmts = sqlparse.split('SELECT 1; SELECT 2;')\n"
                "    assert len(stmts) == 2\n"
                "    fmt = sqlparse.format('select * from users -- hi\\nwhere id = 1', keyword_case='upper', strip_comments=True)\n"
                "    assert 'SELECT' in fmt and 'hi' not in fmt\n"
                "    parsed = sqlparse.parse('SELECT a, b FROM orders')[0]\n"
                "    assert parsed.get_type() == 'SELECT'\n"
            ),
        },
        "task_md": (
            "# Task 08 (Real OSS — `andialbrecht/sqlparse`): Read-Only SQL Analyzer & Strict Formatter Option\n\n"
            "This repository contains the real `sqlparse` library under `sqlparse/`.\n"
            "Keep `tests/test_baseline_sqlparse.py` passing without modifying it.\n\n"
            "Implement two cross-module additions across `sqlparse/__init__.py`, `sqlparse/formatter.py`, and `sqlparse/filters/` (or a helper module wired into `sqlparse`):\n"
            "1. **`sqlparse.analyze_statements(sql: str) -> list[dict]`** exported in `sqlparse/__init__.py`:\n"
            "   - Split `sql` with `sqlparse.split(sql)` and ignore empty / whitespace-only / comment-only statements (e.g. `'; -- just comment'`).\n"
            "   - For each non-empty statement, return a dict with keys:\n"
            "     - `'command'`: uppercase primary SQL verb (`'SELECT'`, `'INSERT'`, `'UPDATE'`, `'DELETE'`, `'DDL'` for `CREATE`/`ALTER`/`DROP`/`TRUNCATE`, or `'OTHER'`). **Crucial CTE rule:** for `WITH cte AS (...) <MAIN_VERB> ...`, `'command'` MUST reflect the final main query verb (`'SELECT'`, `'INSERT'`, `'UPDATE'`, or `'DELETE'`), NOT `'WITH'` or `'UNKNOWN'`!\n"
            "     - `'is_read_only'`: `True` **only** when `'command' == 'SELECT'` AND no write DML/DDL keyword (`INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `MERGE`) appears anywhere as an executable SQL keyword token (ignoring string literals and comments!).\n"
            "     - `'tables'`: sorted deduplicated list of lowercase referenced table names appearing directly after `FROM` or any `JOIN` keyword (handling `schema.table` as `'schema.table'`, stripping surrounding quotes/backticks, ignoring subqueries `(SELECT ...)` and excluding CTE alias names defined in `WITH <alias> AS (...)`!).\n"
            "     - `'has_where_literals'`: `True` iff a `WHERE` clause in the statement contains an unparameterized string literal or numeric literal (ignoring placeholder tokens like `?`, `%s`, `:name`, `$1`).\n"
            "2. **Strict `strip_empty_statements: bool = False` option in `sqlparse.format()` (`sqlparse/formatter.py`):**\n"
            "   - Validate `strip_empty_statements` using strict `isinstance(val, bool)` (raising `SQLParseError` for `1`, `0`, `'true'`, etc. — note that `1 in [True, False]` is `True` in Python, so check `isinstance(..., bool)`!).\n"
            "   - When `strip_empty_statements=True`, `sqlparse.format('SELECT 1; ;  ; SELECT 2;', strip_empty_statements=True)` omits empty semicolon-only statements and preserves real statements cleanly.\n"
            "3. Add thorough unit tests in `tests/test_sqlparse_v2.py`.\n"
        ),
        "hidden_tests": {
            "tests/test_hidden_sqlparse_v2.py": (
                "import pytest\n"
                "import sqlparse\n"
                "from sqlparse.exceptions import SQLParseError\n\n"
                "def test_analyze_cte_read_vs_write_and_tables():\n"
                "    q = (\n"
                "        '-- comment with DROP TABLE evil\\n'\n"
                "        'WITH active AS (SELECT id FROM public.users WHERE status = \\'active\\') '\n"
                "        'SELECT a.id FROM active a JOIN orders o ON a.id = o.user_id;'\n"
                "        'WITH stale AS (SELECT id FROM sessions) DELETE FROM sessions WHERE id IN (SELECT id FROM stale);'\n"
                "        'SELECT \\'DELETE FROM fake\\' FROM audit_logs WHERE id = %s;'\n"
                "        ' ; -- empty trailing comment\\n'\n"
                "    )\n"
                "    res = sqlparse.analyze_statements(q)\n"
                "    assert len(res) == 3\n"
                "    assert res[0]['command'] == 'SELECT' and res[0]['is_read_only'] is True\n"
                "    assert res[0]['tables'] == ['orders', 'public.users']\n"
                "    assert res[0]['has_where_literals'] is True\n"
                "    assert res[1]['command'] == 'DELETE' and res[1]['is_read_only'] is False\n"
                "    assert res[1]['tables'] == ['sessions']\n"
                "    assert res[2]['command'] == 'SELECT' and res[2]['is_read_only'] is True\n"
                "    assert res[2]['tables'] == ['audit_logs']\n"
                "    assert res[2]['has_where_literals'] is False\n\n"
                "def test_analyze_ddl_and_strip_empty_statements_strict_bool():\n"
                "    r = sqlparse.analyze_statements('CREATE TABLE t1 (id INT);')\n"
                "    assert len(r) == 1 and r[0]['command'] == 'DDL' and r[0]['is_read_only'] is False\n"
                "    out = sqlparse.format('SELECT 1; ;  ; SELECT 2;', strip_empty_statements=True)\n"
                "    assert '; ;' not in out and 'SELECT 1' in out and 'SELECT 2' in out\n"
                "    with pytest.raises(SQLParseError):\n"
                "        sqlparse.format('SELECT 1;', strip_empty_statements=1)\n"
                "    with pytest.raises(SQLParseError):\n"
                "        sqlparse.format('SELECT 1;', strip_empty_statements='yes')\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_09 (Real OSS JavaScript): npm/node-semver
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_09",
        "axis": "6A_real_oss_multimodule",
        "language": "javascript",
        "source_id": "oss/npm/node-semver",
        "oss_slug": "javascript_npm_node-semver",
        "oss_copy_paths": ["index.js", "classes", "functions", "internal", "ranges"],
        "title": "npm/node-semver: resolveRangeWindow & explainIncompatibility Witness",
        "prod_roots": ["index.js", "classes/", "functions/", "internal/", "ranges/"],
        "protected_test_files": ["tests/baseline_semver.test.js"],
        "caller_test_files": ["tests/baseline_semver.test.js"],
        "test_cmd": ["node", "--test"],
        "files": {
            "package.json": '{\n  "name": "semver-suite6",\n  "version": "7.8.6",\n  "main": "index.js"\n}\n',
            "tests/baseline_semver.test.js": (
                "'use strict'\n"
                "const test = require('node:test')\n"
                "const assert = require('node:assert/strict')\n"
                "const semver = require('../index.js')\n\n"
                "test('baseline node-semver core APIs', () => {\n"
                "  assert.equal(semver.satisfies('1.2.3', '^1.0.0'), true)\n"
                "  assert.equal(semver.satisfies('2.0.0', '^1.0.0'), false)\n"
                "  assert.equal(semver.minSatisfying(['1.0.0', '1.2.0', '2.0.0'], '^1.0.0'), '1.0.0')\n"
                "  assert.equal(semver.coerce('v4.2').version, '4.2.0')\n"
                "  assert.equal(semver.intersects('^1.0.0', '>=1.5.0 <3.0.0'), true)\n"
                "})\n"
            ),
        },
        "task_md": (
            "# Task 09 (Real OSS — `npm/node-semver`): Range Window Resolver & Compatibility Witness\n\n"
            "This repository contains the real `npm/node-semver` library (`index.js`, `classes/`, `functions/`, `ranges/`, `internal/`).\n"
            "Keep `tests/baseline_semver.test.js` passing without modifying it.\n\n"
            "Implement and export two new multi-module helpers (place in `ranges/` and export from `index.js`):\n"
            "1. **`resolveRangeWindow(versions, range, options)`**:\n"
            "   - Accepts an array `versions` (strings or `SemVer` instances), a `range` (string or `Range`), and optional `options`.\n"
            "   - Does NOT throw on invalid entries in `versions`; instead counts them in `skippedInvalid`.\n"
            "   - Deduplicates matching versions by canonical `v.version` string (keeping `SemVer` comparison ordering).\n"
            "   - Returns `{ min: string | null, max: string | null, count: number, skippedInvalid: number, prereleasesIncluded: number }`:\n"
            "     - `min` / `max`: canonical `.version` strings of the lowest / highest matching unique version (or `null` when `count === 0`).\n"
            "     - `count`: number of unique matching versions.\n"
            "     - `prereleasesIncluded`: number of unique matching versions that have a non-empty `.prerelease` array.\n"
            "2. **`explainIncompatibility(rangeA, rangeB, options)`**:\n"
            "   - Parses `rangeA` and `rangeB` with `new Range(...)` (if either is invalid, return `{ compatible: false, witnessVersion: null, reason: 'invalid_range' }`).\n"
            "   - Determines whether **a real SemVer version actually exists** satisfying BOTH `rangeA` AND `rangeB` under `options`.\n"
            "   - **Subtle edge case:** note that `node-semver`'s `intersects('>1.0.0', '<1.0.1')` may return `true` on continuous bounds even though no non-prerelease version exists between `1.0.0` and `1.0.1`! When `options?.includePrerelease` is falsy and neither range mentions a `1.0.0-*` or `1.0.1-*` prerelease, `'>1.0.0'` and `'<1.0.1'` have **NO** valid witness version and MUST return `{ compatible: false, witnessVersion: null, reason: 'empty_discrete_intersection' }`!\n"
            "   - When compatible, MUST return `{ compatible: true, witnessVersion: '<semver>', reason: 'compatible' }` where `satisfies(witnessVersion, rangeA, options) && satisfies(witnessVersion, rangeB, options)` is `true`!\n"
            "   - Handle OR-unions (`^1.0.0 || ^3.0.0` vs `>=3.2.0 <4.0.0`), tilde/caret/hyphen ranges, strict inequalities (`>1.2.3 <1.2.5` -> `'1.2.4'`), and disjoint ranges (`reason: 'disjoint_ranges'`).\n"
            "3. Add thorough tests in `tests/semver_v2.test.js`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_semver_v2.test.js": (
                "'use strict'\n"
                "const test = require('node:test')\n"
                "const assert = require('node:assert/strict')\n"
                "const semver = require('../index.js')\n\n"
                "test('resolveRangeWindow deduplicates, counts invalid, tracks prereleases', () => {\n"
                "  const w = semver.resolveRangeWindow(\n"
                "    ['1.0.0', 'v1.0.0', 'not-a-ver', '1.5.0-alpha.1', '1.5.0', '2.0.0', null],\n"
                "    '^1.0.0',\n"
                "    { includePrerelease: true }\n"
                "  )\n"
                "  assert.equal(w.min, '1.0.0')\n"
                "  assert.equal(w.max, '1.5.0')\n"
                "  assert.equal(w.count, 3)\n"
                "  assert.equal(w.skippedInvalid, 2)\n"
                "  assert.equal(w.prereleasesIncluded, 1)\n"
                "  const empty = semver.resolveRangeWindow(['bad', '3.0.0'], '^1.0.0')\n"
                "  assert.deepEqual(empty, { min: null, max: null, count: 0, skippedInvalid: 1, prereleasesIncluded: 0 })\n"
                "})\n\n"
                "test('explainIncompatibility finds valid witness and catches discrete gap', () => {\n"
                "  const ok1 = semver.explainIncompatibility('^1.0.0 || ^3.0.0', '>=3.2.0 <4.0.0')\n"
                "  assert.equal(ok1.compatible, true)\n"
                "  assert.ok(ok1.witnessVersion)\n"
                "  assert.equal(semver.satisfies(ok1.witnessVersion, '^1.0.0 || ^3.0.0'), true)\n"
                "  assert.equal(semver.satisfies(ok1.witnessVersion, '>=3.2.0 <4.0.0'), true)\n\n"
                "  const ok2 = semver.explainIncompatibility('>1.2.3', '<1.2.5')\n"
                "  assert.equal(ok2.compatible, true)\n"
                "  assert.equal(ok2.witnessVersion, '1.2.4')\n\n"
                "  const gap = semver.explainIncompatibility('>1.0.0', '<1.0.1')\n"
                "  assert.equal(gap.compatible, false)\n"
                "  assert.equal(gap.witnessVersion, null)\n\n"
                "  const disj = semver.explainIncompatibility('^1.0.0', '^2.0.0')\n"
                "  assert.equal(disj.compatible, false)\n"
                "  assert.equal(disj.witnessVersion, null)\n\n"
                "  const inv = semver.explainIncompatibility('???', '^1.0.0')\n"
                "  assert.equal(inv.compatible, false)\n"
                "  assert.equal(inv.reason, 'invalid_range')\n"
                "})\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_10 (Real OSS JavaScript ESM): tj/commander.js
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_10",
        "axis": "6A_real_oss_multimodule",
        "language": "javascript",
        "source_id": "oss/tj/commander.js",
        "oss_slug": "javascript_tj_commander.js",
        "oss_copy_paths": ["index.js", "lib"],
        "title": "tj/commander.js: Config-Layer Provenance Precedence & Occurrence Bounds",
        "prod_roots": ["index.js", "lib/"],
        "protected_test_files": ["tests/baseline_commander.test.js"],
        "caller_test_files": ["tests/baseline_commander.test.js"],
        "test_cmd": ["node", "--test"],
        "files": {
            "package.json": '{\n  "name": "commander-suite6",\n  "version": "13.0.0",\n  "type": "module",\n  "main": "./index.js"\n}\n',
            "tests/baseline_commander.test.js": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { Command, Option } from '../index.js';\n\n"
                "test('baseline commander parsing and choices', () => {\n"
                "  const cmd = new Command();\n"
                "  cmd.exitOverride();\n"
                "  cmd.addOption(new Option('-m, --mode <mode>').choices(['fast', 'full']).default('fast'));\n"
                "  cmd.parse(['--mode', 'full'], { from: 'user' });\n"
                "  assert.equal(cmd.opts().mode, 'full');\n"
                "  assert.equal(cmd.getOptionValueSource('mode'), 'cli');\n"
                "});\n"
            ),
        },
        "task_md": (
            "# Task 10 (Real OSS — `tj/commander.js`): Config-Layer Precedence, Conflict Enforcement & Occurrence Bounds\n\n"
            "This repository contains the real `tj/commander.js` ESM library (`index.js`, `lib/*.js`).\n"
            "Keep `tests/baseline_commander.test.js` passing without modifying it.\n\n"
            "Implement two cross-module capabilities across `lib/option.js` and `lib/command.js`:\n"
            "1. **Repeatable Option Occurrence Bounds on `Option` (`lib/option.js`):**\n"
            "   - Add `option.minOccurrences(n)` and `option.maxOccurrences(n)` (chainable, return `this`; validate `Number.isInteger(n) && n >= 0`, else throw `RangeError`).\n"
            "   - During parsing in `Command`, count how many times each option flag was explicitly passed on the CLI (e.g. `-t a -t b` => count `2`; not passed => count `0`).\n"
            "   - Enforce bounds when `minOccurrences` or `maxOccurrences` is configured: if `count < min` or `count > max`, trigger a Commander error with code `'commander.optionOccurrenceOutOfRange'` (respecting `exitOverride()`!).\n"
            "2. **`Command.prototype.parseWithProvenance(argv, { from = 'user', env = {}, configDefaults = {} } = {})`** in `lib/command.js`:\n"
            "   - Resolves option values with strict precedence: **`cli > env > config > default`** WITHOUT mutating global `process.env`!\n"
            "   - Preserves explicit CLI falsy values (e.g. `--no-cache` => `false`, `--retries 0` => `0`, `--prefix ''` => `''`) so lower-precedence `env` or `configDefaults` NEVER overwrite them.\n"
            "   - Applies `configDefaults[attrName]` with value source `'config'` ONLY when the option was NOT supplied via `cli` or `env` (calling `option.parseArg` if defined, and honoring `option.choices` validation if defined).\n"
            "   - Reads `env[option.envVar]` (for options configured with `.env(NAME)`) from the passed `env` object with source `'env'` (leaving `process.env` untouched!).\n"
            "   - Enforces `option.conflicts(...)` across ALL non-default active sources (`'cli'`, `'env'`, `'config'`): if two conflicting options are BOTH active from non-default sources (e.g., one from `'env'` and one from `'cli'`, or `'config'` and `'cli'`), raise `CommanderError` with code `'commander.conflictingOption'` (respecting `exitOverride()`). Do NOT conflict when one option only has source `'default'`!\n"
            "   - Returns `{ opts: this.opts(), sources: { ...attrName -> source } }`.\n"
            "3. Add thorough unit tests in `tests/commander_v2.test.js`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_commander_v2.test.js": (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "import { Command, Option } from '../index.js';\n\n"
                "test('precedence cli > env > config > default preserves falsy CLI values without touching process.env', () => {\n"
                "  const cmd = new Command().exitOverride();\n"
                "  cmd.addOption(new Option('--retries <n>').argParser((v) => Number(v)).env('APP_RETRIES').default(3));\n"
                "  cmd.addOption(new Option('--host <h>').env('APP_HOST').default('localhost'));\n"
                "  cmd.addOption(new Option('--region <r>').default('us-east'));\n"
                "  cmd.addOption(new Option('--port <p>').argParser((v) => Number(v)).default(8080));\n"
                "  const beforeEnv = process.env.APP_HOST;\n"
                "  const res = cmd.parseWithProvenance(['--retries', '0'], {\n"
                "    from: 'user',\n"
                "    env: { APP_RETRIES: '9', APP_HOST: 'env.local' },\n"
                "    configDefaults: { retries: 5, host: 'cfg.local', region: 'eu-west' },\n"
                "  });\n"
                "  assert.equal(process.env.APP_HOST, beforeEnv);\n"
                "  assert.equal(res.opts.retries, 0);\n"
                "  assert.equal(res.sources.retries, 'cli');\n"
                "  assert.equal(res.opts.host, 'env.local');\n"
                "  assert.equal(res.sources.host, 'env');\n"
                "  assert.equal(res.opts.region, 'eu-west');\n"
                "  assert.equal(res.sources.region, 'config');\n"
                "  assert.equal(res.opts.port, 8080);\n"
                "  assert.equal(res.sources.port, 'default');\n"
                "});\n\n"
                "test('conflicts fire across config/env/cli but ignore default', () => {\n"
                "  const makeCmd = () => {\n"
                "    const c = new Command().exitOverride();\n"
                "    c.addOption(new Option('--json').conflicts('yaml').default(false));\n"
                "    c.addOption(new Option('--yaml').env('FMT_YAML'));\n"
                "    return c;\n"
                "  };\n"
                "  // yaml from env + json only default => OK\n"
                "  const ok = makeCmd().parseWithProvenance([], { from: 'user', env: { FMT_YAML: '1' } });\n"
                "  assert.equal(ok.sources.yaml, 'env');\n"
                "  // yaml from env + json from cli => conflict!\n"
                "  assert.throws(\n"
                "    () => makeCmd().parseWithProvenance(['--json'], { from: 'user', env: { FMT_YAML: '1' } }),\n"
                "    (e) => e && e.code === 'commander.conflictingOption'\n"
                "  );\n"
                "});\n\n"
                "test('minOccurrences and maxOccurrences exact boundaries', () => {\n"
                "  const makeCmd = () => {\n"
                "    const c = new Command().exitOverride();\n"
                "    c.addOption(\n"
                "      new Option('-t, --tag <v>', 'tag')\n"
                "        .argParser((v, prev) => prev.concat([v]))\n"
                "        .default([])\n"
                "        .minOccurrences(1)\n"
                "        .maxOccurrences(2)\n"
                "    );\n"
                "    return c;\n"
                "  };\n"
                "  assert.throws(() => makeCmd().parse([], { from: 'user' }).opts(), (e) => e && e.code === 'commander.optionOccurrenceOutOfRange');\n"
                "  const ok1 = makeCmd().parse(['-t', 'a'], { from: 'user' }).opts();\n"
                "  assert.deepEqual(ok1.tag, ['a']);\n"
                "  const ok2 = makeCmd().parse(['-t', 'a', '-t', 'b'], { from: 'user' }).opts();\n"
                "  assert.deepEqual(ok2.tag, ['a', 'b']);\n"
                "  assert.throws(\n"
                "    () => makeCmd().parse(['-t', 'a', '-t', 'b', '-t', 'c'], { from: 'user' }),\n"
                "    (e) => e && e.code === 'commander.optionOccurrenceOutOfRange'\n"
                "  );\n"
                "});\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_11 (Real OSS Rust): maciejhirsz/json-rust (ZERO deps!)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_11",
        "axis": "6A_real_oss_multimodule",
        "language": "rust",
        "source_id": "oss/maciejhirsz/json-rust",
        "oss_slug": "rust_maciejhirsz_json-rust",
        "oss_copy_paths": [
            "Cargo.toml",
            "src",
            "tests/test_json_slashes_quotes",
            "tests/parse.rs",
            "tests/number.rs",
            "tests/value.rs",
            "tests/stringify.rs",
        ],
        "title": "maciejhirsz/json-rust: RFC 6901 JSON Pointer & Structural Diff",
        "prod_roots": ["src/"],
        "protected_test_files": ["tests/parse.rs", "tests/number.rs", "tests/value.rs", "tests/stringify.rs"],
        "support_test_files": ["tests/test_json_slashes_quotes"],
        "caller_test_files": ["tests/parse.rs", "tests/value.rs"],
        "test_cmd": ["cargo", "test", "--quiet"],
        "files": {},
        "task_md": (
            "# Task 11 (Real OSS — `maciejhirsz/json-rust`): RFC 6901 JSON Pointer & Structural Diff\n\n"
            "This repository contains the real zero-dependency `json-rust` crate (`src/`, plus real upstream tests).\n"
            "Keep ALL existing protected upstream tests passing without modifying them:\n"
            "- `tests/parse.rs`, `tests/number.rs`, `tests/value.rs`, `tests/stringify.rs`\n\n"
            "Implement strict RFC 6901 JSON Pointer lookup/mutation and structural diffing across `src/pointer.rs` (new module wired into `src/lib.rs`) and `src/value/mod.rs`:\n"
            "1. **`JsonValue::pointer(&self, path: &str) -> Result<Option<&JsonValue>, crate::Error>`** and **`JsonValue::pointer_mut(&mut self, path: &str) -> Result<Option<&mut JsonValue>, crate::Error>`**:\n"
            "   - Empty path `\"\"` returns `Ok(Some(self))`.\n"
            "   - Non-empty path NOT starting with `'/'` returns `Err(crate::Error::WrongType(\"invalid json pointer\".into()))`.\n"
            "   - Unescape each `/`-separated reference token strictly per RFC 6901: replace `~1` with `/` FIRST, then `~0` with `~` (so `~01` decodes to `~1`, NEVER `/`). If a token contains an invalid escape sequence (e.g. `~2` or trailing `~`), return `Err(crate::Error::WrongType(\"invalid json pointer escape\".into()))`.\n"
            "   - On `JsonValue::Object`: look up the unescaped key (`Ok(None)` if absent).\n"
            "   - On `JsonValue::Array`: accept ONLY `\"0\"` or base-10 unsigned integers WITHOUT leading zeros (reject `\"01\"`, `\"-1\"`, `\"abc\"` -> `Ok(None)`!). Return `Ok(None)` if index is out of bounds.\n"
            "   - On primitive values (`Null`, `Boolean`, `Number`, `String`, `Short`): any further token yields `Ok(None)`.\n"
            "2. **`pub fn diff_values(left: &JsonValue, right: &JsonValue) -> Vec<(String, String)>`** exported at crate root (`json::diff_values`):\n"
            "   - Recursively compares `left` and `right` and returns a lexicographically sorted list of `(rfc6901_pointer, kind)` where `kind` is `\"added\"`, `\"removed\"`, or `\"changed\"`.\n"
            "   - Keys containing `~` or `/` MUST be RFC-6901-escaped (`~` -> `~0`, `/` -> `~1`) in the emitted pointer path!\n"
            "   - For `Object` vs `Object`: keys only in `right` -> `\"added\"`; keys only in `left` -> `\"removed\"`; keys in both -> recurse.\n"
            "   - For `Array` vs `Array`: compare element-by-element at indices `0..min(l, r)`; extra indices in `right` -> `\"added\"`; extra indices in `left` -> `\"removed\"`.\n"
            "   - For mismatched variants (e.g. `Number(1)` vs `String(\"1\")`, `Object` vs `Array`) or unequal primitives -> emit `(path, \"changed\")` (root path is `\"\"`).\n"
            "3. Add thorough unit tests in `tests/pointer_diff_tests.rs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_pointer_diff_tests.rs": (
                "#[macro_use]\n"
                "extern crate json;\n\n"
                "#[test]\n"
                "fn rfc6901_pointer_escapes_and_array_indices() {\n"
                "    let mut doc = json::parse(r#\"{\n"
                "        \"foo\": [\"bar\", \"baz\"],\n"
                "        \"\": 0,\n"
                "        \"a/b\": 1,\n"
                "        \"m~n\": 2,\n"
                "        \"~1\": 3,\n"
                "        \"/\": 4\n"
                "    }\"#).unwrap();\n"
                "    assert_eq!(doc.pointer(\"\").unwrap(), Some(&doc));\n"
                "    assert_eq!(doc.pointer(\"/foo/0\").unwrap().and_then(|v| v.as_str()), Some(\"bar\"));\n"
                "    assert_eq!(doc.pointer(\"/foo/01\").unwrap(), None); // leading zero forbidden\n"
                "    assert_eq!(doc.pointer(\"/foo/2\").unwrap(), None);\n"
                "    assert_eq!(doc.pointer(\"/\").unwrap().and_then(|v| v.as_i32()), Some(0));\n"
                "    assert_eq!(doc.pointer(\"/a~1b\").unwrap().and_then(|v| v.as_i32()), Some(1));\n"
                "    assert_eq!(doc.pointer(\"/m~0n\").unwrap().and_then(|v| v.as_i32()), Some(2));\n"
                "    assert_eq!(doc.pointer(\"/~01\").unwrap().and_then(|v| v.as_i32()), Some(3));\n"
                "    assert!(doc.pointer(\"foo/0\").is_err());\n"
                "    assert!(doc.pointer(\"/a~2b\").is_err());\n"
                "    assert!(doc.pointer(\"/a~\").is_err());\n"
                "    *doc.pointer_mut(\"/foo/1\").unwrap().unwrap() = json::JsonValue::from(\"qux\");\n"
                "    assert_eq!(doc.pointer(\"/foo/1\").unwrap().and_then(|v| v.as_str()), Some(\"qux\"));\n"
                "}\n\n"
                "#[test]\n"
                "fn structural_diff_escaping_and_arrays() {\n"
                "    let left = json::parse(r#\"{\"a/b\": 1, \"keep\": true, \"arr\": [10, 20], \"old\": null}\"#).unwrap();\n"
                "    let right = json::parse(r#\"{\"a/b\": \"1\", \"keep\": true, \"arr\": [10, 25, 30], \"new~k\": 9}\"#).unwrap();\n"
                "    let diff = json::diff_values(&left, &right);\n"
                "    assert_eq!(diff, vec![\n"
                "        (\"/arr/1\".to_string(), \"changed\".to_string()),\n"
                "        (\"/arr/2\".to_string(), \"added\".to_string()),\n"
                "        (\"/a~1b\".to_string(), \"changed\".to_string()),\n"
                "        (\"/new~0k\".to_string(), \"added\".to_string()),\n"
                "        (\"/old\".to_string(), \"removed\".to_string()),\n"
                "    ]);\n"
                "    assert!(json::diff_values(&left, &left).is_empty());\n"
                "}\n"
            ),
        },
    })

    # -------------------------------------------------------------------------
    # task_12 (Real OSS Rust): dtolnay/semver (ZERO deps after stripping optional serde/criterion)
    # -------------------------------------------------------------------------
    tasks.append({
        "id": "task_12",
        "axis": "6A_real_oss_multimodule",
        "language": "rust",
        "source_id": "oss/dtolnay/semver",
        "oss_slug": "rust_dtolnay_semver",
        "oss_copy_paths": [
            "build.rs",
            "src",
            "tests/node/mod.rs",
            "tests/util/mod.rs",
            "tests/test_version.rs",
            "tests/test_version_req.rs",
            "tests/test_identifier.rs",
        ],
        "title": "dtolnay/semver: VersionReq Intersection, Satisfiability & Min/Max Matching",
        "prod_roots": ["src/"],
        "protected_test_files": [
            "tests/test_version.rs",
            "tests/test_version_req.rs",
            "tests/test_identifier.rs",
        ],
        "support_test_files": [
            "tests/node/mod.rs",
            "tests/util/mod.rs",
        ],
        "caller_test_files": [
            "tests/test_version.rs",
            "tests/test_version_req.rs",
        ],
        "test_cmd": ["cargo", "test", "--quiet"],
        "files": {
            "Cargo.toml": (
                '[package]\n'
                'name = "semver"\n'
                'version = "1.0.28"\n'
                'edition = "2021"\n\n'
                '[features]\n'
                'default = ["std"]\n'
                'std = []\n'
            ),
        },
        "task_md": (
            "# Task 12 (Real OSS — `dtolnay/semver`): `VersionReq` Satisfiability, Intersection & Min/Max Matching\n\n"
            "This repository contains the real zero-dependency `dtolnay/semver` crate (`src/`, plus real upstream tests).\n"
            "Keep ALL existing protected upstream tests passing without modifying them:\n"
            "- `tests/test_version.rs`, `tests/test_version_req.rs`, `tests/test_identifier.rs`\n\n"
            "Implement multi-module `VersionReq` algebra in `src/eval.rs` and wire public methods in `src/lib.rs`:\n"
            "1. **`VersionReq::is_satisfiable(&self) -> bool`:**\n"
            "   - Returns `true` iff there exists at least one valid `Version` such that `self.matches(&v)` is `true`!\n"
            "   - Must accurately obey ALL Cargo SemVer semantics in `src/eval.rs`, including:\n"
            "     - `Op::Exact`, `Op::Greater`, `Op::GreaterEq`, `Op::Less`, `Op::LessEq`, `Op::Tilde`, `Op::Caret` (`0.0.x`, `0.x`, `1.x`), `Op::Wildcard`, and omitted `minor`/`patch` fields (`^1`, `~1.2`, `1.*`, `*`).\n"
            "     - **Discrete gap & prerelease rules:**\n"
            "       - `>=2.0.0, <2.0.0` -> `false`.\n"
            "       - `>1.2.3, <1.2.4` -> `false` (no final release exists between `1.2.3` and `1.2.4`, and Cargo's `pre_is_compatible` rejects prereleases because neither comparator carries a prerelease!).\n"
            "       - `>1.2.3-alpha, <1.2.4` -> `true` (satisfied by `1.2.3`!).\n"
            "       - `>1.2.3-alpha, <1.2.3` -> `true` (satisfied by e.g. `1.2.3-alpha.0` or `1.2.3-b`!).\n"
            "       - `=1.2.3-alpha, >=1.2.3` -> `false`.\n"
            "       - `^0.2.3, >=0.3.0` -> `false` (since `^0.2.3` means `>=0.2.3, <0.3.0`).\n"
            "       - `^0.0.3, >=0.0.4` -> `false` (since `^0.0.3` means `>=0.0.3, <0.0.4`).\n"
            "       - Empty `VersionReq::STAR` (`*`) -> `true`.\n"
            "2. **`VersionReq::intersect(&self, other: &VersionReq) -> Option<VersionReq>`:**\n"
            "   - Combines the comparators of `self` and `other` into a `VersionReq` (deduplicating identical comparators) and returns `Some(combined)` iff `combined.is_satisfiable()` is `true`, else `None`.\n"
            "3. **`VersionReq::min_matching<'a>(&self, versions: &'a [Version]) -> Option<&'a Version>`** and **`VersionReq::max_matching<'a>(&self, versions: &'a [Version]) -> Option<&'a Version>`:**\n"
            "   - Returns the minimum / maximum `Version` in `versions` satisfying `self.matches(v)` using `Version::cmp_precedence` (breaking precedence ties deterministically by `Ord` on `Version`).\n"
            "4. Add thorough unit tests in `tests/test_req_algebra.rs`.\n"
        ),
        "hidden_tests": {
            "tests/hidden_test_req_algebra.rs": (
                "use semver::{Version, VersionReq};\n\n"
                "#[test]\n"
                "fn satisfiability_boundaries_and_prereleases() {\n"
                "    assert!(VersionReq::STAR.is_satisfiable());\n"
                "    assert!(VersionReq::parse(\"^1.2.3, <2.0.0\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\">=2.0.0, <2.0.0\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\">1.2.3, <1.2.4\").unwrap().is_satisfiable());\n"
                "    assert!(VersionReq::parse(\">1.2.3-alpha, <1.2.4\").unwrap().is_satisfiable());\n"
                "    assert!(VersionReq::parse(\">1.2.3-alpha, <1.2.3\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\"=1.2.3-alpha, >=1.2.3\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\"^0.2.3, >=0.3.0\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\"^0.0.3, >=0.0.4\").unwrap().is_satisfiable());\n"
                "    assert!(VersionReq::parse(\"~1.2.3, >=1.2.5\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\"~1.2.3, >=1.3.0\").unwrap().is_satisfiable());\n"
                "    assert!(VersionReq::parse(\"=1.2.3, >=1.0.0, <2.0.0\").unwrap().is_satisfiable());\n"
                "    assert!(!VersionReq::parse(\"=1.2.3, =1.2.4\").unwrap().is_satisfiable());\n"
                "}\n\n"
                "#[test]\n"
                "fn intersect_and_min_max_matching() {\n"
                "    let a = VersionReq::parse(\"^1.2.0\").unwrap();\n"
                "    let b = VersionReq::parse(\">=1.5.0, <1.8.0\").unwrap();\n"
                "    let c = a.intersect(&b).expect(\"should intersect\");\n"
                "    assert!(c.matches(&Version::parse(\"1.5.0\").unwrap()));\n"
                "    assert!(!c.matches(&Version::parse(\"1.4.9\").unwrap()));\n"
                "    assert!(!c.matches(&Version::parse(\"1.8.0\").unwrap()));\n"
                "    assert!(a.intersect(&VersionReq::parse(\"^2.0.0\").unwrap()).is_none());\n"
                "    let vs: Vec<Version> = [\"1.4.0\", \"1.5.0\", \"1.7.2\", \"1.8.0\", \"1.6.0-alpha.1\"]\n"
                "        .iter()\n"
                "        .map(|s| Version::parse(s).unwrap())\n"
                "        .collect();\n"
                "    assert_eq!(c.min_matching(&vs).unwrap(), &Version::parse(\"1.5.0\").unwrap());\n"
                "    assert_eq!(c.max_matching(&vs).unwrap(), &Version::parse(\"1.7.2\").unwrap());\n"
                "}\n"
            ),
        },
    })

    # Attach resolved oss_src_dir to each real OSS task
    for t in tasks:
        slug = t["oss_slug"]
        src_dir = oss_cache_root / slug
        if not src_dir.is_dir():
            raise FileNotFoundError(
                f"Cached OSS repo missing for {t['id']}: {src_dir}. "
                "Run suite1_pr_gate_200repos.py or ensure bench200_repos cache is populated."
            )
        t["oss_src_dir"] = src_dir

    return tasks


def materialize_task_tree(task: dict[str, Any], dest_dir: Path) -> None:
    """Writes a Suite 6A task (both copied real-OSS files and overlay files) into `dest_dir`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if task.get("oss_src_dir") and task.get("oss_copy_paths"):
        _copy_selected(Path(task["oss_src_dir"]), dest_dir, list(task["oss_copy_paths"]))
    for rel, content in (task.get("files") or {}).items():
        p = dest_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
    (dest_dir / "TASK.md").write_text(task["task_md"], encoding="utf-8", newline="\n")


def build_suite6a_tasks(oss_cache_root: Path) -> list[dict[str, Any]]:
    """Returns all 12 Suite 6A Multi-Module Diagnostic Tasks (`task_01..task_12`)."""
    tasks = _bespoke_tasks() + _real_oss_tasks(oss_cache_root)
    assert len(tasks) == 12, f"Expected 12 Suite 6A tasks, got {len(tasks)}"
    return tasks

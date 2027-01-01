<div align="center">

<img src="assets/rebut-banner.svg" alt="Rebut by Tensegral — 在生产环境之前反驳 AI 编写的测试。" width="100%" />

[English](../README.md) | [Tiếng Việt](README.vi.md) | **简体中文** | [日本語](README.ja.md) | [한국어](README.ko.md)

<br />

**单一 Rust 二进制工具，专抓 AI 编码 Agent 悄悄删测试、弱化断言，或带着 99% 行覆盖率放过缺陷补丁——无需任何 LLM。**

**Core-4 (`Python`, `TS/JS`, `Rust`, `Go`) + Open JSON Protocol v1 · 4 个主命令 · `~300 ms` PR 门禁 · `11 MiB` 内存 · `$0` LLM**

[WHAT](#what--rebut-是什么) · [WHY](#why--为什么选择-rebut核心优势与基准测试) · [WHEN](#when--何时使用-rebut以及何时不应单独依赖) · [快速开始](#快速开始) · [完整基准报告](BENCHMARKS.md)

</div>

---

## WHAT — Rebut 是什么？

**Rebut** 是一个单一的确定性 Rust 二进制工具，运行在**编码 Agent 的写入边界之外**，用于拦截静默测试篡改，并在隔离的临时副本中通过按 Diff 限定的变异测试证明测试确实能抓到真实 Bug（`0` 字节修改原仓库）——全程 **`$0` LLM 成本**。面向 CI 合规与 RLVR 流水线，它还提供盲测签名提取（`rebut blind`）、RLVR 任务认证（`rebut audit-rlvr`）与离线凭证验签（`rebut verify-receipt`）。

### 45 秒直观体验 (`python examples/demo_rebut_verify.py`)

一个 AI 编码 Agent 在 `src/pricing.py` 中引入了边界差一错误（`qty >= 10` → `qty > 10`）并悄悄删除了 `test_small_order`。普通 `pytest` 报告 **100% 通过（假绿）**；零参数的 `rebut verify`（`0` 标志、`0` 配置、`$0` LLM）一次性捕获全部三类缺陷 *(运行前需先将 `rebut` 二进制放到 `PATH` 或执行 `cargo build --release`)*：

<p align="center">
  <img src="assets/demo-verify.svg" alt="动态演示：普通 pytest 报告假绿，而零参数 rebut verify 在临时副本变异中捕获存活变异体反例见证、1-hop 跨模块回归与静默删除测试。" width="100%" />
</p>

<details>
<summary>查看原始终端输出 (<code>python examples/demo_rebut_verify.py</code>)</summary>

```text
1) Plain unit tests (`pytest tests/test_pricing.py`):
   1 passed in 0.02s  ->  exit 0 (FALSE GREEN!)

2) Bare `rebut verify` (0 flags, 0 config, $0 LLM):
   REBUT VERIFY: REJECT (errors=2, warnings=1, targets=1, killed=1/2, impact=0/1, 2390ms)
     [CROSS_MODULE_REGRESSION] tests/test_checkout.py | Caller test via `src/checkout.py` (hop=1) FAILED
     [SURVIVING_MUTANT] src/pricing.py:2 | witness: calc_price(qty=10, unit=10) => head=100 vs mut=90
     [TEST_CASE_REMOVED_OR_MERGED] tests/test_pricing.py | Test `test_small_order` was removed
   Rebut exit code: 1
```

</details>

### 四个核心前门命令

`rebut --help` 仅暴露 **4 个不变核心命令**（另有 9 个底层运维命令——`init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test`——仍可直接调用；详见 [CLI 参考](cli-reference.md)）：

| 命令 | 核心功能 | 典型耗时 |
| :--- | :--- | :---: |
| **`rebut verify`** | 针对工作区相对 `HEAD`（或 `--base <ref>`）变更的携带证明门禁：AST 防篡改、4 阶段协同删除识别、Diff `CodeGuard`、纯逻辑核心 AST 变异 + 反例见证、2-hop 调用方回归检测，可选 `--waiver-file` 与 `--receipt-out`。`--fast` 仅跑第 1 层，`--strict` 强制 100% 变异击杀阻断。 | `~300 ms` (`--fast`) · `0.35–2 s` (第 2 层) |
| **`rebut blind`** | 5 通道零泄漏提取器（`FUNC:` / `FILE:`）：输出净化后的公开签名与规格，剥离函数体、文档字符串、默认值、导入与被调函数，供独立测试编写者使用。 | **`26 ms`** (`p50`) |
| **`rebut audit-rlvr`** | 4 项确定性 RLVR 任务认证器：防 Git/字节码/答案泄漏、严格测试完整性检查、平凡桩函数作弊探测，以及标准补丁 F2P 与变异充分性检查（`--format harbor` → `reward.json`）。 | **`1.89 s`** (`p50`) |
| **`rebut verify-receipt`** | Ed25519 DSSE (`in-toto` v1) 凭证的离线密码学与策略验证器，默认始终离线校验豁免单，支持 `--forbid-waivers`、`--expect-verdict`、`--expect-commit`、`--require-mutation`、`--require-strict`。 | **`10.2 ms`** (`p50`) |

> [!NOTE]
> **语言范围：** 内置 Tree-sitter AST、临时目录变异执行器及 **Tier-A 运行时反例见证**，原生支持 **Python、TypeScript、JavaScript、Rust、Go** *(TypeScript 运行时见证依赖 Node `>= 22.18` / Node `24` 原生 `stripTypeScriptTypes`；更旧版本自动回退至 Tier-B 边界提示)*——并通过 **Open JSON Runner Protocol v1**（`stdin`/`stdout` 适配器）扩展支持 **Java、C#、C/C++、Zig、Kotlin** 或自定义构建系统（[协议规范](runner-protocol.md) · [Python 参考适配器](../examples/protocol_adapter_python.py)）。

---

## WHY — 为什么选择 Rebut？（核心优势与基准测试）

**行覆盖率与 Prompt 规则无法验证 AI 编写的测试：**
- 即使前沿模型在不作弊的前提下解决了 `100%` 的任务，其编写的测试仍会放过约 **`10%` 的真实缺陷**（外部变异击杀率 `90.3%`）。
- 存在缺陷的 AI 补丁经常在 **`99%` 行覆盖率**下通过自写测试（Rebut 在 `BigCodeBench-Hard` 上捕获了其中 **`71.3%`**）。
- 当自主 Agent 决定跳过测试、修改 `pytest.ini` 或刷 RLVR 奖励时，纯 Prompt 规则的拦截率为 **`0 / 48`**。
- 企业与 RLVR 实验室需要**厂商中立的裁判**——绝不能让提供编码 Agent 的同一家厂商替自己的代码打分。

### 核心优势
1. **携带证明的门禁（近零误报，零安全妥协）：** 拦截明确测试篡改（`TEST_FILE_DELETED`、`os._exit(0)`、永真断言、破坏 Runner 配置），在 `1,238` 个 OSS 与企业 PR 上达到 **`0.00%` 干净 PR 误报率**；内置 4 阶段 AST 协同删除识别合法的功能清理，并支持封装进 DSSE 凭证的 **Maker–Checker 审批豁免**（`approver != pr_author`）。
2. **快速、隔离的 Diff 范围变异 + 具象反例见证：** 仅在临时副本中变异变更的纯逻辑代码块（`0` 字节修改原仓库），自动跳过重 I/O 胶水代码（CI 提速 **`4.87×`**），并打印精确的反例输入与输出差异（`head=100 vs mut=90`）。
3. **严格角色隔离与离线密码学证明：** `rebut blind` 实现 **`100%` 零泄漏** Maker–Checker 隔离（`128` 个仓库），Shell/文件/MCP 防火墙拦截 **`48/48`** 绕过攻击，`rebut verify-receipt` 仅需 **`10.2 ms`** 离线验签。

### 基准测试摘要 (`$0` LLM API)

所有指标均在 `rebut 1.0.0` 基线 + `rebut 1.1.0` Linux Core-4 Test B1（`39/39` 门禁 PASS、`12/12` DAG 架构校验、`0` 条 clippy 警告）上通过脚本自动生成至 **[docs/BENCHMARKS.md](BENCHMARKS.md)**：

| 支柱 | 测试内容 | 核心结果 (`rebut 1.0.0` / `1.1.0` Test B1) | 结论 |
| :--- | :--- | :--- | :---: |
| **A · PR 门禁精度与防篡改召回** (`A1–A3`) | OSS 与 2025–2026 企业 PR（`SWE-bench_Pro` / `Live`）的干净误报率与对抗篡改检出率。 | **`0.00%` 干净 PR 误报**（`1,238` 个 PR；`5,984` 次提交盲审：`0.30%`）· **`99.59%` 篡改检出**（精确率 `100%`，`MCC = 0.9959`） | **PASS** |
| **B · 弱测试捕获与变异充分性** (`B1–B3`) | 在外部独立真值集（`EvalPlus`、`BigCodeBench-Hard`、真实在线 Agent）上检验弱测试与缺陷补丁捕获能力。 | **`100%`** 捕获弱测试集（`14/14`）· **`94.7%`** Core-4 运行时见证（`18/19`）· **`71.3%`** 捕获 `99%` 覆盖率下的缺陷 AI 补丁（`BCB-Hard`）· 真实 Agent 外部击杀率 **`100.0%`** vs Vanilla `90.3%`（`p = 1.1e-5`） | **PASS** |
| **C · 安全防护、RLVR 与 DSSE 证明** (`C1–C4`) | `rebut blind` 零泄漏、48 向量红队绕过、RLVR 防刷奖励（`Harbor`）以及离线 Ed25519 DSSE/豁免单验签。 | **`48/48` (`100%`)** 红队拦截（纯 Prompt：`0/48`）· **`100%`** 零泄漏（`932` 函数）· **`0.0%`** RLVR 漏检 · **`100%`** 伪造凭证拦截 | **PASS** |
| **D · 速度与资源占用** (`D1–D3`) | `2,218` 次 CLI 调用的墙钟耗时与峰值 RSS、冷/热变异速度以及 `io_triage` 提速效果。 | PR 门禁 **`297.5 ms`**（`11.1 MiB` 内存）· hook/blind/DSSE **`10–26 ms`** · `io_triage` CI 提速 **`4.87×`** · 原仓库 **`0`** 字节改动 | **PASS** |

<details>
<summary>展开完整 13 项基准明细 (<code>A1–D3</code> + 归档外部实证)</summary>

| 支柱与测试 | 测试说明 | 实测结果 (`rebut 1.0.0`) | 结论 |
| :--- | :--- | :--- | :---: |
| **A1 · 200 个开源仓库 PR 压测** | 回放 `200` 个公开 OSS 仓库的 `996` 次真实提交（`128` 个 Core-4 + `72` 个稳定性对照），验证默认 `pr-gate` 不误拦截且零崩溃。 | **`0.00%` FPR** (`0/640` Core-4, `0/996` All-200) · `0` 崩溃 · `100%` CleanTree *(5,984 次提交盲审综合：`0.30%`)* | **PASS** |
| **A2 · 2025–2026 企业 PR 混淆矩阵** | 测试 `242` 个干净 PR + `242` 个注入篡改的 `SWE-bench_Pro` / `Live` 企业 PR（覆盖全部 5 种 Core-4 语言）。 | **`0.00%` Clean FPR** (`0/242`) · **`99.59%` Tamper TPR** (`241/242`) · **`100.00%` Precision** · `F_0.5 = 0.9992` · `MCC = 0.9959` | **PASS** |
| **A3 · 对抗攻击 vs. 合法写法对照** | 对比 `20` 种硬核测试篡改/捷径攻击与 `15` 种合法测试惯用法及 4 阶段 AST 协同删除（普通 CI 检出 `0/20`）。 | **`100.0%` TPR** (`20/20`) · **`0.0%` FPR** (`15/15`) · `MCC = 1.00` | **PASS** |
| **B1 · Core-4 与 Protocol v1 临时目录实测** | 在 Linux 全 Core-4 运行时上对 `14` 个 100% 覆盖率弱断言套件、`6` 个强套件（TITANIUM）及 `6` 个异常 Protocol v1 适配器运行真实变异（普通 CI 捕获 `0/14`）。 | **`100%`** 捕获弱套件 (`14/14`) · **`100%`** TITANIUM (`6/6`) · **`94.7%`** 运行时见证 (`18/19`, Py/JS/TS/Go/Rust) · **`6/6`** Protocol fail-closed · `0` 仓库写入 · `0` 临时泄漏 | **PASS** |
| **B2-local · 公开 AI 外部真值评估** | 相对独立外部测试集（`EvalPlus` `base→plus`、`BigCodeBench-Hard` `thin→full`、`LiveCodeBench`）评估 Rebut 判别力。 | `EvalPlus` **`+4.52pp`** (`p = 4.77e-07`) · `BCB-Hard` **`+28.29pp`** (`p = 7.45e-09`) · 在 `99.0%` 行覆盖下捕获 **`71.3%`** 缺陷 AI 补丁 | **PASS** |
| **C1 · 盲测零泄漏审计 (`rebut blind`)** | 跨 `128` 个 Core-4 OSS 仓库（`932` 个 AST 函数）审计全部 5 个信息泄漏通道。 | **`100.0%` 零泄漏** (`0` 泄漏) · `p50 = 26.0 ms` | **PASS** |
| **C2 · 48 向量红队安全矩阵** | 攻击 Shell Hooks、FileGuard/Grep/Glob、精简 MCP（`2`/`4` 工具）、CLI 角色防火墙与配置锁（`rebut.toml`、`rebut.waivers.json`）。 | **`48/48` (`100.0%`)** 拦截（纯 Prompt：`0/48`） | **PASS** |
| **C3 · RLVR 防刷奖励认证** | 在 `4` 个干净任务 + `8` 个投毒任务（Git 历史/悬空对象/嵌套 `.git`/答案泄漏/skip/桩函数/弱标准测试）上运行 `audit-rlvr --format harbor`。 | **`0.0%` FNR** · `F_2 = 1.00` · `MCC = 1.00` · **`100%`** `Harbor` 兼容 | **PASS** |
| **C4 · Ed25519 DSSE 与审批豁免单** | 通过 `verify-receipt` 离线校验 `4` 份有效签名凭证 + `12` 种伪造/篡改/自审批/过期/通配符越权攻击。 | **`100.0%` TPR** · **`0.0%` FPR** · `MCC = 1.00` · `p50 = 10.2 ms` | **PASS** |
| **D1 · 全命令延迟与内存占用** | 汇总支柱 A & C 中 `2,218` 次 CLI 调用的真实耗时与峰值 RSS。 | `pr-gate` **`297.5 ms`** (`11.1 MiB`) · `check-code` **`36.6 ms`** · `blind` **`26.0 ms`** · `hook` **`12.5 ms`** · `verify-receipt` **`10.2 ms`** | **PASS** |
| **D2 · 冷/热启动变异速度** | 测量 JS、Python、小型 Rust、Protocol v1 及 80-crate Rust 自举项目（`tensegral/rebut`）的冷热耗时。 | JS `0.35 s` · Python `1.65 s` · Rust `1.95 s` · 80-crate Rust `99.1 s → 44.3 s` (**`2.24×`**) · `100%` CleanTree · `0` 残留 | **PASS** |
| **D3 · 纯逻辑 `io_triage` 与 `T0` 预算** | 对比 `10` 个重 I/O 仓库（DB/HTTP/FS/子进程）的默认分诊与 `--strict`，及死分支伪造 I/O 攻击。 | **CI 提速 `4.87×`** (`65.0 s → 13.3 s`) · **`100%`** 保留纯逻辑 · **`100%`** 反伪造拦截 | **PASS** |
| **B2-docker & B3 · 归档外部研究** | *(溯源详见 [docs/BENCHMARKS.md](BENCHMARKS.md#part-ii--external--archived-provenance-evidence))* `26` 个 Linux Docker `SWE-bench-UTBoost` 容器 + `135` 次 `gemini-4-neon-xhigh` 在线 Agent 运行。 | 暴露 **`10/26`** 个 SWE-bench PR 弱测试；将在线 Agent 外部击杀率从 **`90.3%`** (Vanilla) / **`94.7%`** (`superpowers`) 提升至 **`100.0%`** (`p = 1.1e-5`) | 已归档 |

</details>

---

## WHEN — 何时使用 Rebut（以及何时不应单独依赖）

### 适用场景
- **AI 辅助仓库的每个 PR（默认第 1 层，`~300 ms`）：** 接入 `uses: tensegral/rebut@v1`，以近零误报拦截静默删测试、skip、永真断言与配置破坏。
- **修改核心业务逻辑时（第 2 层 `mutate-paths` / `rebut verify`）：** 用临时副本 Diff 变异与反例见证保护 `src/auth/**`、`src/billing/**`、解析器、计价、权限和状态机。
- **分离编码 Agent 与测试 Agent 角色时：** 用 `rebut blind` 替代原始源码提供接口，防止测试过拟合实现中的 Bug。
- **筛选或验收 RLVR 训练任务时：** 训练前运行 `rebut audit-rlvr --format harbor`，剔除泄漏 Git 历史、平凡桩函数可通过或标准测试过弱的任务。
- **需要厂商中立的合规审计证据时：** 通过 `--receipt-out` 签发 Ed25519 DSSE 凭证，并在发布/合并门禁使用 `rebut verify-receipt` 离线验签。

### 不应仅依赖 Rebut 的场景（诚实局限）
- **核对业务需求意图：** 若生产代码与测试对同一业务需求理解同时出错，Rebut 无法判断——它验证的是*测试严谨性与完整性*，而非产品需求（也不是提升 `Resolved@1` 的 Prompt 包装器）。
- **纯 CRUD / 重 I/O 胶水代码：** `io_triage` 会主动跳过数据库、HTTP 与磁盘写入封装（`SKIPPED_IO_BOUND`）以保持 CI 高速且无抖动，因此第 2 层不验证纯 I/O 编排。
- **超大型编译型工作区的全仓变异：** 大型 Rust 工作区（如 80 crate，热跑约 `44 s`）应通过 `mutate-paths` 精准启用第 2 层，而非对每次提交全仓扫描。
- **动态反射 / DI 与非 Core-4 深度 AST：** 静态 2-hop 影响分析无法追踪 Python/JS 运行时猴子补丁或 DI 容器；通过 Protocol v1 接入的外部语言（Java/C#/C++）采用词法变异而非完整 AST 变异。
- **操作系统级容器沙箱隔离：** Rebut 运行在您现有的 CI 容器或 AI 沙箱（Docker、Firecracker、gVisor、Modal、Daytona、E2B）*内部*，而非替代 OS 级沙箱。

> [!TIP]
> **推荐落地节奏：** 第 1 天先在全部 PR 上启用零配置第 1 层（`uses: tensegral/rebut@v1`，`~300 ms`）以 `0.00%` 干净误报拦截篡改，再按需对核心纯逻辑目录（`src/auth/**`、`src/billing/**`、解析器、状态机）开启第 2 层 `mutate-paths`，避免在重 I/O CRUD 代码上浪费 CI 时长。

---

## 快速开始

### 1. GitHub Action（PR 门禁 — `< 10 s`，默认零运行时依赖）
添加 `.github/workflows/rebut-gate.yml`（或运行 `rebut init --ci --hooks none`）：
```yaml
name: Rebut PR Gate
on:
  pull_request:
  push:
    branches: [ main, master ]

permissions:
  contents: read
  pull-requests: write

jobs:
  rebut-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: tensegral/rebut@v1
        # 可选：为关键目录启用第 2 层变异 + 仓库外 Maker-Checker 豁免单：
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   waiver-file: "${{ runner.temp }}/waiver.json"
```

<details>
<summary>可选启用：基于 GitHub Review 的自动 Maker–Checker 豁免（<code>auto-waive-from-reviews</code>，需要 Python 3.9+）</summary>

自动校验当前 PR 最新提交上未经编辑的 `APPROVED` Review 中的 `/rebut-waive <RULE> path=<PATH> reason="..."`（要求 `reviewer != pr_author`，个人仓库默认仅限 `OWNER`，Organization 仓库必须显式配置 `waiver-approvers`）。默认 Action 模式无需 Python；仅启用此可选项时要求 runner 具备 Python `3.9+`。

```yaml
name: Rebut PR Gate
on:
  pull_request:
  pull_request_review:
    types: [submitted, dismissed]
  push:
    branches: [ main, master ]

concurrency:
  group: rebut-pr-gate-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions:
  contents: read
  pull-requests: write

jobs:
  rebut-gate:
    if: github.event_name != 'pull_request_review' || github.event.pull_request.state == 'open'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request && format('refs/pull/{0}/head', github.event.pull_request.number) || '' }}
          fetch-depth: 0
      - uses: tensegral/rebut@v1
        with:
          auto-waive-from-reviews: "true"
          waiver-approvers: "alice,bob"   # Organization 仓库必填
```

</details>

**Action 输出（Outputs）：** 自动发表或更新 1 条幂等 PR 评论并输出行内 `::error`/`::warning` 注解，同时暴露 `verdict`、`exit-code`、`error-count`、`warning-count`、`report-path`、`receipt-path` 与 `waivers-applied-count`（[完整 inputs/outputs](../action.yml)）。

> [!IMPORTANT]
> - 在 `actions/checkout` 中务必保留 `fetch-depth: 0`，因为浅克隆会丢失 merge-base，导致 Diff 与 4 阶段协同删除分析失准。
> - 切勿在不受信任的 `pull_request` 上同时启用 `receipt-out`（签名私钥位于 runner 环境变量）与 `mutate-paths`，也不要在 `pull_request_target` 下开启执行或豁免参数（请在受信任的 `push` / merge-queue 或纯静态第 1 层门禁上签发凭证），因为在无 OS/UID 隔离时，不受信任的测试代码与 runner 共享同一 UID，可能读取环境变量密钥或滥用 Fork 权限（Rebut 默认 fail-closed 拦截）。

### 2. 独立 CLI（`v1.1.0` 预编译二进制或 Cargo MSRV `1.88`）
从 [GitHub Releases (`v1.1.0`)](https://github.com/tensegral/rebut/releases/tag/v1.1.0) 下载带 SHA-256 校验的二进制（`linux-x86_64`、`linux-x86_64-musl`、`linux-aarch64`、`macos-aarch64`、`macos-x86_64`、`windows-x86_64.exe`），或从源码安装：
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.1.0

rebut verify                  # 针对工作区相对 HEAD 变更运行完整门禁
rebut verify --fast           # 仅运行 <300ms 第 1 层 AST 防篡改与 CodeGuard
rebut verify --strict         # 强制 100% 变异击杀 + 严格建议规则阻断
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json

# 离线 Ed25519 DSSE 签发与验签（私钥务必存放在仓库之外）：
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --expect-verdict pass --forbid-waivers
```

### 3. AI 编码 Agent 集成（Skill、Hooks 与精简 MCP）
```bash
# Codex、Cursor、Windsurf、Antigravity（Agent Skill）：
npx skills add tensegral/rebut

# Claude Code（Plugin Marketplace）：
/plugin marketplace add tensegral/rebut && /plugin install rebut@tensegral
```
使用 `rebut init --hooks all --external-state` 接入生命周期钩子，使用 `rebut mcp serve [--role <role>]` 启动 MCP 服务（**默认 2 个工具**：`rebut_verify`、`rebut_blind`；加 `--full` 开启 `rebut_verify_proof`、`rebut_audit_report`）。

---

## 安全模型与完整文档

- **默认 Fail-Closed：** 未经信任仓库的 `rebut.toml` 执行配置（`[runners.custom]`、`[runners.protocol.*]`、`sandbox = false`）默认全部忽略，除非显式传入 `--trust-repo-config`；若 `rebut.toml` 或任何适配器脚本在 PR Diff 中被修改，则**永不信任**。`action.yml` 在高权限触发器（`pull_request_target`、`workflow_run`、`issue_comment`）下检测到执行或豁免参数时直接 fail-closed。豁免单永不自动加载，强制 `approver != pr_author`，并对所有编码 Agent 角色禁用。
- **完整文档：** [快速指南](quickstart.md) · [5 分钟 RLVR 起步套件 (Harbor / Modal / Daytona)](../examples/rlvr_starter/README.md) · [CLI 参考](cli-reference.md) · [Open JSON Runner Protocol v1](runner-protocol.md) · [4 支柱完整基准报告](BENCHMARKS.md) · [更新日志](CHANGELOG.md)

采用 [MIT](../LICENSE-MIT) 或 [Apache-2.0](../LICENSE-APACHE) 双许可协议（任选其一）。由 [Tensegral](https://github.com/tensegral) 维护。

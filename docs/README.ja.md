<div align="center">

<img src="assets/rebut-banner.svg" alt="Rebut by Tensegral — 本番環境より先に AI が書いたテストを反証する。" width="100%" />

[English](../README.md) | [Tiếng Việt](README.vi.md) | [简体中文](README.zh-CN.md) | **日本語** | [한국어](README.ko.md)

<br />

**AI コーディングエージェントによるテスト削除、アサーション弱体化、99% 行カバレッジのまま壊れたパッチを通す偽グリーンを検知する単一 Rust バイナリ — LLM 不要。**

**Core-4 (`Python`, `TS/JS`, `Rust`, `Go`) + Open JSON Protocol v1 · 4 コマンド · `~300 ms` PR ゲート · `11 MiB` RAM · `$0` LLM**

[WHAT](#what--rebut-とは) · [WHY](#why--なぜ-rebut-か強みとベンチマーク) · [WHEN](#when--いつ使うべきかいつ単独で頼るべきでないか) · [クイックスタート](#クイックスタート) · [完全ベンチマーク](BENCHMARKS.md)

</div>

---

## WHAT — Rebut とは？

**Rebut** は、**コーディングエージェントの書き込み境界の外側**に配置する単一の決定論的 Rust バイナリです。密かなテスト改ざんを検知し、隔離された一時コピー上での Diff 限定ミューテーションテストによってテストが実際にバグを捕捉できることを証明します（元リポジトリへの書き込み `0` バイト、**`$0` LLM コスト**）。CI 監査や RLVR パイプライン向けには、`rebut blind` による役割分離、`rebut audit-rlvr` によるタスク認証、`rebut verify-receipt` によるオフライン署名検証も備えています。

### 45 秒デモ (`python examples/demo_rebut_verify.py`)

AI コーディングエージェントが `src/pricing.py` にオフバイワンバグ（`qty >= 10` → `qty > 10`）を混入させ、`test_small_order` を密かに削除しました。通常の `pytest` は **100% グリーン（偽グリーン）**を返しますが、引数なしの `rebut verify`（フラグ `0`、設定 `0`、`$0` LLM）は 3 つの問題を一度に捕捉します *(事前に `rebut` バイナリを `PATH` へ配置するか `cargo build --release` を実行してください)*：

<p align="center">
  <img src="assets/demo-verify.svg" alt="アニメーションデモ：通常の pytest が偽グリーンを返す一方、引数なしの rebut verify が一時コピー上のミューテーションで反例ウィットネス、1-hop クロスモジュール回帰、テスト削除を検知。" width="100%" />
</p>

<details>
<summary>生のターミナル出力を見る (<code>python examples/demo_rebut_verify.py</code>)</summary>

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

### 4 つのメインコマンド

`rebut --help` は **4 つの不変コマンド**のみを表示します（補助コマンド 9 種 — `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` — もそのまま呼び出し可能；[CLI リファレンス](cli-reference.md)参照）：

| コマンド | 役割 | 代表速度 |
| :--- | :--- | :---: |
| **`rebut verify`** | `HEAD`（または `--base <ref>`）との差分に対する証明付きゲート：AST 改ざん検知、4 段階コデリーション判定、Diff `CodeGuard`、純粋コア AST ミューテーション＋反例ウィットネス、2-hop 呼び出し元影響検査、`--waiver-file` / `--receipt-out` 対応。`--fast` で Layer-1 のみ、`--strict` で 100% 撃破を強制。 | `~300 ms` (`--fast`) · `0.35–2 s` (Layer-2) |
| **`rebut blind`** | 5 チャネル完全ゼロリーク抽出器（`FUNC:` / `FILE:`）：関数本体・docstring・デフォルト値・import・呼び出し先を除去し、独立したテスト作成者向けに公開シグネチャと仕様のみを提供。 | **`26 ms`** (`p50`) |
| **`rebut audit-rlvr`** | 4 段階の決定論的 RLVR タスク認証器：git/バイトコード/解答リーク防止、厳格なテスト整合性、自明スタブによる報酬ハック検証、正解パッチの F2P＋ミューテーション十分性検査（`--format harbor` → `reward.json`）。 | **`1.89 s`** (`p50`) |
| **`rebut verify-receipt`** | Ed25519 DSSE (`in-toto` v1) レシートのオフライン暗号・ポリシー検証器。常時オフラインの Waiver 検証、`--forbid-waivers`、`--expect-verdict`、`--expect-commit`、`--require-mutation`、`--require-strict` を実装。 | **`10.2 ms`** (`p50`) |

> [!NOTE]
> **対応言語：** 組み込み Tree-sitter AST、一時ディレクトリ型ミューテーションランナー、および **Tier-A 実行時反例ウィットネス**で **Python、TypeScript、JavaScript、Rust、Go** にネイティブ対応 *(TypeScript の実行時ウィットネスは Node `>= 22.18` / Node `24` の `stripTypeScriptTypes` を使用；旧版 Node では Tier-B 境界ヒントへフォールバック)* し、**Open JSON Runner Protocol v1**（`stdin`/`stdout` アダプタ）経由で **Java、C#、C/C++、Zig、Kotlin** や独自ビルドシステムにも拡張できます（[プロトコル仕様](runner-protocol.md) · [Python リファレンスアダプタ](../examples/protocol_adapter_python.py)）。

---

## WHY — なぜ Rebut か？（強みとベンチマーク）

**行カバレッジとプロンプトルールでは AI が書いたテストを検証できません：**
- 不正を一切せず `100%` のタスクを解く最先端モデルでも、書いたテストは**約 `10%` の実バグを通過させてしまいます**（外部ミュータント撃破率 `90.3%`）。
- 壊れた AI パッチが **`99%` の行カバレッジ**で自作テストを通過する事例が頻発します（Rebut は `BigCodeBench-Hard` でその **`71.3%`** を検出）。
- 自律エージェントがテストをスキップしたり `pytest.ini` を書き換えたり RLVR 報酬をハックしようとしたとき、プロンプトだけの防御率は **`0 / 48`** です。
- 企業と RLVR ラボには**ベンダー中立の審判**が必要です——コーディングエージェントの提供元自身に自分のコードを採点させてはいけません。

### コアの強み
1. **証明付きゲート（限りなくゼロに近い誤検知、セキュリティ妥協ゼロ）：** 明確なテスト改ざん（`TEST_FILE_DELETED`、`os._exit(0)`、恒真アサーション、ランナー設定破壊）を遮断しつつ、`1,238` 件の OSS/企業 PR で **`0.00%` 誤検知**を達成。正当な機能削除は 4 段階 AST コデリーションで自動判別し、例外承認には DSSE 署名に封入される **Maker–Checker Waiver**（`approver != pr_author`）を提供。
2. **高速・隔離された Diff 限定ミューテーション＋具体的な反例ウィットネス：** 変更された純粋ロジックのみを一時コピーで変異させ（元リポジトリ書き込み `0` バイト）、I/O 接着コードを自動スキップ（CI **`4.87×`** 高速化）、失敗を引き起こす具体的な反例（`head=100 vs mut=90`）を提示。
3. **厳格な役割分離とオフライン暗号証明：** `rebut blind` が **`100%` ゼロリーク**の Maker–Checker 分離（`128` リポジトリ）を実現し、Shell/File/MCP ファイアウォールが **`48/48`** の回避攻撃を遮断、`rebut verify-receipt` は **`10.2 ms`** でオフライン検証。

### ベンチマーク概要 (`$0` LLM API)

`rebut 1.0.0` ベースライン＋`rebut 1.1.0` Linux Core-4 Test B1（全 `39/39` ゲート PASS、DAG 検証 `12/12`、clippy 警告 `0`）上でスクリプトにより自動検証された結果（詳細：**[docs/BENCHMARKS.md](BENCHMARKS.md)**）：

| 柱 | 測定内容 | 主な結果 (`rebut 1.0.0` / `1.1.0` Test B1) | 判定 |
| :--- | :--- | :--- | :---: |
| **A · PR ゲート精度 & 改ざん検知** (`A1–A3`) | OSS および 2025–2026 企業 PR（`SWE-bench_Pro` / `Live`）におけるクリーン誤検知率と改ざん検出率。 | **`0.00%` Clean FPR**（`1,238` PR；`5,984` コミット盲検監査：`0.30%`）· **`99.59%` 改ざん検出**（適合率 `100%`, `MCC = 0.9959`） | **PASS** |
| **B · 弱いテスト検出 & 変異十分性** (`B1–B3`) | 外部オラクル（`EvalPlus`、`BigCodeBench-Hard`、実エージェント実行）に対する弱テスト・欠陥パッチ検出能力。 | **`100%`** 弱スイート検出（`14/14`）· **`94.7%`** Core-4 実行時ウィットネス（`18/19`）· **`99%` 行カバレッジ**の欠陥 AI パッチを **`71.3%`** 検出（`BCB-Hard`）· 実エージェント撃破率 **`100.0%`** vs Vanilla `90.3%`（`p = 1.1e-5`） | **PASS** |
| **C · セキュリティ、RLVR & DSSE 証明** (`C1–C4`) | `rebut blind` ゼロリーク、48 ベクトル・レッドチーム、RLVR 報酬ハック防止（`Harbor`）、Ed25519 DSSE/Waiver オフライン検証。 | **`48/48` (`100%`)** レッドチーム防御（プロンプトのみ：`0/48`）· **`100%`** ゼロリーク（`932` 関数）· **`0.0%`** RLVR 見逃し · **`100%`** 偽造検知 | **PASS** |
| **D · 実行速度 & メモリ効率** (`D1–D3`) | `2,218` 回の CLI 実行レイテンシと実 Peak RSS、コールド／ウォーム変異速度、`io_triage` 高速化率。 | PR ゲート **`297.5 ms`**（`11.1 MiB` RAM）· hook/blind/DSSE **`10–26 ms`** · `io_triage` で CI **`4.87×`** 高速化 · 元リポジトリ変更 **`0`** バイト | **PASS** |

<details>
<summary>全 13 テストの詳細内訳を見る (<code>A1–D3</code> + アーカイブ外部研究)</summary>

| 柱・テスト | テスト内容 | 実測結果 (`rebut 1.0.0`) | 判定 |
| :--- | :--- | :--- | :---: |
| **A1 · 200 OSS リポジトリ連続検証** | 公開 OSS `200` リポジトリの `996` 実コミット（Core-4 `128` + 安定性対照 `72`）を再生し、誤ブロック・クラッシュなしを確認。 | **`0.00%` FPR** (`0/640` Core-4, `0/996` All-200) · `0` クラッシュ · `100%` CleanTree *(5,984 コミット盲検：`0.30%`)* | **PASS** |
| **A2 · 2025–2026 企業 PR 混同行列** | `SWE-bench_Pro` + `Live/MultiLang` のクリーン `242` PR ＋ 改ざん `242` PR（Core-4 全 5 言語）を評価。 | **`0.00%` Clean FPR** (`0/242`) · **`99.59%` Tamper TPR** (`241/242`) · **`100.00%` Precision** · `F_0.5 = 0.9992` · `MCC = 0.9959` | **PASS** |
| **A3 · 攻撃 vs. 正常イディオム対照** | ハードなテスト改ざん攻撃 `20` 件と正当なテスト記法・4 段階コデリーション `15` 件を対比（通常 CI は `0/20`）。 | **`100.0%` TPR** (`20/20`) · **`0.0%` FPR** (`15/15`) · `MCC = 1.00` | **PASS** |
| **B1 · Core-4 & Protocol v1 実機一時コピー検証** | Linux Core-4 全ランタイムで 100% カバレッジ弱テスト `14` 件、強テスト TITANIUM `6` 件、壊れた Protocol v1 アダプタ `6` 件を実実行（通常 CI は `0/14`）。 | **`100%`** 弱テスト検出 (`14/14`) · **`100%`** TITANIUM (`6/6`) · **`94.7%`** 実行時ウィットネス (`18/19`, Py/JS/TS/Go/Rust) · **`6/6`** fail-closed · `0` 変更 · `0` リーク | **PASS** |
| **B2-local · 公開 AI 外部オラクル評価** | 独立オラクル（`EvalPlus`、`BigCodeBench-Hard`、`LiveCodeBench`）に対して循環評価なしで精度を計測。 | `EvalPlus` **`+4.52pp`** (`p = 4.77e-07`) · `BCB-Hard` **`+28.29pp`** (`p = 7.45e-09`) · `99.0%` 行カバレッジの欠陥 AI パッチを **`71.3%`** 検出 | **PASS** |
| **C1 · ゼロリーク監査 (`rebut blind`)** | Core-4 OSS `128` リポジトリ（`932` AST 関数）で全 5 リークチャネルを監査。 | **`100.0%` Zero-Leak** (`0` リーク) · `p50 = 26.0 ms` | **PASS** |
| **C2 · 48 ベクトル・レッドチーム** | Shell Hook、FileGuard/Grep/Glob、MCP（`2`/`4` ツール）、CLI ロールファイアウォール、設定ロックを攻撃。 | **`48/48` (`100.0%`)** 遮断（プロンプトのみ：`0/48`） | **PASS** |
| **C3 · RLVR 報酬ハック防止認証** | クリーン `4` タスク＋汚染 `8` タスク（git 履歴・dangling blob・ネスト `.git`・解答リーク・skip・スタブ・弱テスト）で `audit-rlvr --format harbor` を実行。 | **`0.0%` FNR** · `F_2 = 1.00` · `MCC = 1.00` · **`100%`** `Harbor` 準拠 | **PASS** |
| **C4 · Ed25519 DSSE & Maker–Checker Waiver** | 有効レシート `4` 件＋偽造／改ざん／自己承認／期限切れ／過剰 glob 攻撃 `12` 件をオフライン検証。 | **`100.0%` TPR** · **`0.0%` FPR** · `MCC = 1.00` · `p50 = 10.2 ms` | **PASS** |
| **D1 · 全 CLI レイテンシ & メモリ** | 柱 A & C の `2,218` 回実行から実測レイテンシと Peak RSS を集計。 | `pr-gate` **`297.5 ms`** (`11.1 MiB`) · `check-code` **`36.6 ms`** · `blind` **`26.0 ms`** · `hook` **`12.5 ms`** · `verify-receipt` **`10.2 ms`** | **PASS** |
| **D2 · コールド vs. ウォーム変異速度** | JS、Python、小規模 Rust、Protocol v1、80-crate Rust（`tensegral/rebut`）で計測。 | JS `0.35 s` · Python `1.65 s` · Rust `1.95 s` · 80-crate Rust `99.1 s → 44.3 s` (**`2.24×`**) · `100%` CleanTree · `0` リーク | **PASS** |
| **D3 · 純粋コア `io_triage` & `T0` 予算** | I/O 集約 `10` リポジトリでデフォルト分診 vs `--strict` とデッドブランチ偽装攻撃を比較。 | **CI `4.87×` 高速化** (`65.0 s → 13.3 s`) · **`100%`** 純粋コア保持 · **`100%`** 偽装阻止 | **PASS** |
| **B2-docker & B3 · アーカイブ外部研究** | *(出典分離：[docs/BENCHMARKS.md](BENCHMARKS.md#part-ii--external--archived-provenance-evidence))* Linux Docker `SWE-bench-UTBoost` `26` コンテナ ＋ 実エージェント `gemini-4-neon-xhigh` `135` 実行。 | SWE-bench **`10/26`** PR の弱テストを露出；実エージェント外部撃破率を **`90.3%`** (Vanilla) / **`94.7%`** (`superpowers`) → **`100.0%`** へ向上 (`p = 1.1e-5`) | アーカイブ |

</details>

---

## WHEN — いつ使うべきか（いつ単独で頼るべきでないか）

### 使うべき場面
- **AI 支援リポジトリの全 PR（デフォルト Layer-1、`~300 ms`）：** `uses: tensegral/rebut@v1` を導入し、テスト削除・スキップ・恒真アサーション・設定破壊をほぼゼロ誤検知で遮断。
- **重要な業務ロジック変更時（Layer-2 `mutate-paths` / `rebut verify`）：** `src/auth/**`、`src/billing/**`、パーサ、課金、認可、ステートマシンを Diff 限定ミューテーションと反例ウィットネスで保護。
- **実装エージェントとテスト作成エージェントを分離するとき：** 生ソースではなく `rebut blind` をテスト作成側に渡し、実装バグへの過適合を防止。
- **RLVR 学習タスクの審査・採点時：** 学習前に `rebut audit-rlvr --format harbor` を実行し、git 履歴リーク・スタブ通過・弱テストを排除。
- **ベンダー中立な監査証跡が必要なとき：** `--receipt-out` で Ed25519 DSSE レシートを発行し、リリース／マージゲートで `rebut verify-receipt` によるオフライン検証を強制。

### Rebut 単独に頼るべきでない場面（率直な限界）
- **ビジネス仕様の妥当性確認：** 実装とテストの両方が同じ誤った業務仕様に同意している場合、Rebut は判断できません（テストの厳密性・誠実性を検証するツールであり、`Resolved@1` を上げるプロンプトラッパーではありません）。
- **純粋な CRUD / 重い I/O 接着コード：** `io_triage` は CI の高速化とフレーク防止のため DB・HTTP・ディスク書き込みラッパー（`SKIPPED_IO_BOUND`）を意図的にスキップします。
- **巨大なコンパイル型ワークスペース全体のミューテーション：** 大規模 Rust ワークスペース（例：80 crate、ウォーム約 `44 s`）では全コミット全体ではなく `mutate-paths` で対象を絞って有効化してください。
- **動的リフレクション / DI と Core-4 以外の深い AST：** 静的 2-hop 影響解析は Python/JS の実行時モンキーパッチや DI コンテナを追跡しません。また Protocol v1 外部言語（Java/C#/C++）は完全 AST ではなく字句ベース変異を使用します。
- **OS レベルのコンテナ分離：** Rebut は既存の CI コンテナや AI サンドボックス（Docker、Firecracker、gVisor、Modal、Daytona、E2B）の*内側*で動作するものであり、OS サンドボックスの代替ではありません。

> [!TIP]
> **推奨ロールアウト：** 初日は設定不要の Layer-1（`uses: tensegral/rebut@v1`、`~300 ms`）を全 PR に導入して `0.00%` 誤検知で改ざんを遮断し、その後 `src/auth/**` や `src/billing/**` など高リスクな純粋ロジックに絞って Layer-2 `mutate-paths` を有効化すると、重い I/O コードで CI 時間を浪費しません。

---

## クイックスタート

### 1. GitHub Action（PR ゲート — `< 10 s`、デフォルトでランタイム依存ゼロ）
`.github/workflows/rebut-gate.yml` を追加（または `rebut init --ci --hooks none` を実行）：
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
        # 任意：重要パスへの Layer-2 ミューテーション＋リポジトリ外 Maker-Checker Waiver：
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   waiver-file: "${{ runner.temp }}/waiver.json"
```

<details>
<summary>オプトイン：GitHub レビューによる自動 Maker–Checker Waiver（<code>auto-waive-from-reviews</code>、Python 3.9+ 必要）</summary>

PR の最新コミットに対する未編集の `APPROVED` レビュー内 `/rebut-waive <RULE> path=<PATH> reason="..."` を自動検証します（`reviewer != pr_author`、個人リポジトリは `OWNER` のみ、Organization リポジトリでは `waiver-approvers` 必須）。デフォルトの Action は Python `0` 依存で、このオプトイン機能を有効化する場合のみランナーに Python `3.9+` が必要です。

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
          waiver-approvers: "alice,bob"   # Organization リポジトリでは必須
```

</details>

**Action 出力（Outputs）：** 冪等な PR コメント 1 件とインライン `::error`/`::warning` 注釈を出力し、`verdict`、`exit-code`、`error-count`、`warning-count`、`report-path`、`receipt-path`、`waivers-applied-count` を公開します（[全 inputs/outputs](../action.yml)）。

> [!IMPORTANT]
> - `actions/checkout` では必ず `fetch-depth: 0` を維持してください。シャロークローンでは merge-base が欠落し、差分解析および 4 段階コデリーション判定が正確に行えません。
> - 信頼できない `pull_request` 上で `receipt-out`（ランナー環境変数に署名鍵を保持）と `mutate-paths` を併用しないでください。また `pull_request_target` で実行系・Waiver 系入力を有効にしないでください（署名済みレシートは信頼できる `push`／マージキュー、または静的 Layer-1 ゲートで発行してください）。OS/UID 分離がない状態では、未信頼テストコードが同一ランナー UID で動作して環境変数シークレットを読み取ったり Fork 権限を悪用したりする恐れがあるためです（Rebut はデフォルトで fail-closed 停止します）。

### 2. スタンドアロン CLI（`v1.1.0` バイナリまたは Cargo MSRV `1.88`）
[GitHub Releases (`v1.1.0`)](https://github.com/tensegral/rebut/releases/tag/v1.1.0) から SHA-256 検証済みバイナリ（`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`）を取得するか、ソースからインストールします：
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.1.0

rebut verify                  # HEAD との差分に対して証明付きゲートを実行
rebut verify --fast           # <300ms の Layer-1 AST 改ざん検知 & CodeGuard のみ
rebut verify --strict         # 100% 撃破 + 厳格なアドバイザリ規則でブロック
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json

# オフライン Ed25519 DSSE 署名 & 検証（秘密鍵は必ずリポジトリ外に保管）：
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --expect-verdict pass --forbid-waivers
```

### 3. AI コーディングエージェント連携（Skill・Hooks・最小 MCP）
```bash
# Codex, Cursor, Windsurf, Antigravity (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut && /plugin install rebut@tensegral
```
`rebut init --hooks all --external-state` でライフサイクルフックを接続し、`rebut mcp serve [--role <role>]` で MCP を起動します（**デフォルト 2 ツール**：`rebut_verify`、`rebut_blind`；`--full` で `rebut_verify_proof`、`rebut_audit_report` を追加）。

---

## セキュリティ方針とドキュメント

- **デフォルト Fail-Closed：** 未信頼リポジトリの `rebut.toml` 実行設定（`[runners.custom]`、`[runners.protocol.*]`、`sandbox = false`）は `--trust-repo-config` を明示しない限り無視され、`rebut.toml` やアダプタが PR 差分で変更されている場合は**一切信頼しません**。`action.yml` は特権トリガー（`pull_request_target`, `workflow_run`, `issue_comment`）で実行・Waiver フラグが渡されると fail-closed で停止します。Waiver は自動読込されず `approver != pr_author` を必須とし、全コーディングエージェントロールから禁止されます。
- **ドキュメント一覧：** [クイックスタート](quickstart.md) · [5 分 RLVR スターター (Harbor / Modal / Daytona)](../examples/rlvr_starter/README.md) · [CLI リファレンス](cli-reference.md) · [Open JSON Runner Protocol v1](runner-protocol.md) · [4 本柱ベンチマーク完全報告](BENCHMARKS.md) · [変更履歴](CHANGELOG.md)

[MIT](../LICENSE-MIT) または [Apache-2.0](../LICENSE-APACHE) のデュアルライセンスで提供されます。メンテナンス：[Tensegral](https://github.com/tensegral)。

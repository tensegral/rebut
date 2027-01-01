<div align="center">

<img src="assets/rebut-banner.svg" alt="Rebut by Tensegral — 프로덕션보다 먼저 AI가 작성한 테스트를 반증합니다." width="100%" />

[English](../README.md) | [Tiếng Việt](README.vi.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | **한국어**

<br />

**AI 코딩 에이전트가 테스트를 삭제하거나 단언을 약화하거나 99% 라인 커버리지로 깨진 패치를 통과시키는 문제를 잡아내는 단일 Rust 바이너리 — LLM 불필요.**

**Core-4 (`Python`, `TS/JS`, `Rust`, `Go`) + Open JSON Protocol v1 · 4개 핵심 명령 · `~300 ms` PR 게이트 · `11 MiB` RAM · `$0` LLM**

[WHAT](#what--rebut이란) · [WHY](#why--왜-rebut인가-핵심-강점--벤치마크) · [WHEN](#when--언제-사용하고-언제-단독으로-의존하지-말아야-하는가) · [빠른 시작](#빠른-시작) · [전체 벤치마크](BENCHMARKS.md)

</div>

---

## WHAT — Rebut이란?

**Rebut**은 **코딩 에이전트의 쓰기 경계 밖**에 배치되는 단일 결정론적 Rust 바이너리입니다. 은밀한 테스트 변조를 차단하고, 격리된 임시 복사본에서의 Diff 범위 뮤테이션 테스트로 변경된 코드가 실제 테스트로 검증되었는지 증명합니다(원본 저장소 쓰기 `0`바이트, **`$0` LLM 비용**). CI 감사 및 RLVR 파이프라인을 위해 역할 분리(`rebut blind`), RLVR 태스크 인증(`rebut audit-rlvr`), 오프라인 서명 검증(`rebut verify-receipt`)도 제공합니다.

### 45초 데모 (`python examples/demo_rebut_verify.py`)

AI 코딩 에이전트가 `src/pricing.py`에 경계 오류(`qty >= 10` → `qty > 10`)를 넣고 `test_small_order`를 슬쩍 삭제했습니다. 일반 `pytest`는 **100% 통과(거짓 녹색)**를 보고하지만, 옵션 없는 `rebut verify`(`0` 플래그, `0` 설정, `$0` LLM)는 세 가지 결함을 한 번에 잡아냅니다 *(먼저 `rebut` 바이너리를 `PATH`에 두거나 `cargo build --release`를 실행하세요)*:

<p align="center">
  <img src="assets/demo-verify.svg" alt="애니메이션 데모: 일반 pytest는 거짓 녹색을 보고하지만 기본 rebut verify는 임시 디렉터리 뮤테이션으로 반례 위트니스, 1-hop 모듈 간 회귀, 은밀한 테스트 삭제를 모두 포착합니다." width="100%" />
</p>

<details>
<summary>원본 터미널 출력 보기 (<code>python examples/demo_rebut_verify.py</code>)</summary>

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

### 4개의 핵심 전면 명령

`rebut --help`는 **4개의 불변 명령**만 노출합니다(9개 보조 명령 — `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` — 역시 계속 호출 가능; [CLI 레퍼런스](cli-reference.md) 참고):

| 명령 | 역할 | 대표 속도 |
| :--- | :--- | :---: |
| **`rebut verify`** | `HEAD`(또는 `--base <ref>`) 대비 변경사항의 증명 기반 게이트: AST 변조 탐지, 4단계 공동 삭제 판별, Diff `CodeGuard`, 순수 핵심 AST 뮤테이션 + 반례 위트니스, 2-hop 호출자 영향 검사, `--waiver-file` / `--receipt-out` 지원. `--fast`는 Layer-1만 실행, `--strict`는 100% 뮤턴트 제거 강제. | `~300 ms` (`--fast`) · `0.35–2 s` (Layer-2) |
| **`rebut blind`** | 5채널 제로 리크 추출기(`FUNC:` / `FILE:`): 독립 테스트 작성자를 위해 본문, docstring, 기본값, import, 피호출 함수를 제거하고 정제된 공개 시그니처와 명세만 반환. | **`26 ms`** (`p50`) |
| **`rebut audit-rlvr`** | 4단계 결정론적 RLVR 태스크 인증기: git/바이트코드/정답 유출 방지, 엄격한 테스트 무결성, 단순 스텁 보상 해킹 탐지, 정답 패치 F2P + 뮤테이션 충분성 검증(`--format harbor` → `reward.json`). | **`1.89 s`** (`p50`) |
| **`rebut verify-receipt`** | Ed25519 DSSE (`in-toto` v1) 영수증 오프라인 암호·정책 검증기. 상시 오프라인 예외 승인(Waiver) 검증, `--forbid-waivers`, `--expect-verdict`, `--expect-commit`, `--require-mutation`, `--require-strict` 지원. | **`10.2 ms`** (`p50`) |

> [!NOTE]
> **지원 언어:** 내장 Tree-sitter AST, 임시 디렉터리 뮤테이션 러너 및 **Tier-A 런타임 반례 위트니스**로 **Python, TypeScript, JavaScript, Rust, Go**를 네이티브 지원합니다 *(TypeScript 런타임 위트니스는 Node `>= 22.18` / Node `24`의 `stripTypeScriptTypes`를 사용하며, 구버전 Node에서는 Tier-B 경계 힌트로 폴백합니다)* — 또한 **Open JSON Runner Protocol v1**(`stdin`/`stdout` 어댑터)으로 **Java, C#, C/C++, Zig, Kotlin** 또는 커스텀 빌드 시스템을 확장할 수 있습니다([프로토콜 명세](runner-protocol.md) · [Python 레퍼런스 어댑터](../examples/protocol_adapter_python.py)).

---

## WHY — 왜 Rebut인가? (핵심 강점 & 벤치마크)

**라인 커버리지와 프롬프트 규칙만으로는 AI가 작성한 테스트를 검증할 수 없습니다:**
- 부정행위 없이 `100%` 태스크를 해결하는 최상위 모델조차 작성한 테스트에서 **약 `10%`의 실제 버그를 놓칩니다**(외부 뮤턴트 제거율 `90.3%`).
- 결함이 있는 AI 패치가 **`99%` 라인 커버리지**로 자체 테스트를 통과하는 일이 흔합니다(Rebut은 `BigCodeBench-Hard`에서 그중 **`71.3%`**를 포착).
- 자율 에이전트가 테스트를 스킵하거나 `pytest.ini`를 수정하거나 RLVR 보상을 해킹하려 할 때 프롬프트 규칙의 차단률은 **`0 / 48`**입니다.
- 기업과 RLVR 연구소는 **벤더 중립적 심판**이 필요합니다 — 코딩 에이전트 공급자가 자신의 코드를 스스로 채점하게 두어서는 안 됩니다.

### 핵심 강점
1. **증명 기반 게이트(0에 가까운 오탐, 보안 타협 제로):** 명백한 테스트 변조(`TEST_FILE_DELETED`, `os._exit(0)`, 항진 단언, 러너 설정 훼손)를 차단하면서 `1,238`개 OSS/기업 PR에서 **`0.00%` 정상 PR 오탐률**을 달성했습니다. 정당한 기능 정리는 4단계 AST 공동 삭제로 자동 구분하며, 예외 승인은 DSSE 영수증에 봉인되는 **Maker–Checker Waiver**(`approver != pr_author`)로 감사합니다.
2. **빠르고 격리된 Diff 뮤테이션 + 구체적 반례 위트니스:** 변경된 순수 핵심 로직만 임시 복사본에서 변이시키고(원본 저장소 쓰기 `0`바이트), 무거운 I/O 접착 코드는 자동 스킵해 CI를 **`4.87×`** 가속하며, 정확한 실패 반례(`head=100 vs mut=90`)를 출력합니다.
3. **강력한 역할 분리 & 오프라인 암호 증명:** `rebut blind`가 **`100%` 제로 리크** Maker–Checker 분리를 보장하고(`128`개 저장소), Shell/File/MCP 방화벽이 **`48/48`** 우회 공격을 차단하며, `rebut verify-receipt`는 **`10.2 ms`** 만에 오프라인 서명을 검증합니다.

### 벤치마크 요약 (`$0` LLM API)

`rebut 1.0.0` 기준선 + `rebut 1.1.0` Linux Core-4 Test B1(`39/39` 게이트 PASS, DAG 검증 `12/12`, clippy 경고 `0`)에서 스크립트로 자동 검증되어 **[docs/BENCHMARKS.md](BENCHMARKS.md)**에 기록되었습니다:

| 축(Pillar) | 측정 대상 | 핵심 결과 (`rebut 1.0.0` / `1.1.0` Test B1) | 판정 |
| :--- | :--- | :--- | :---: |
| **A · PR 게이트 정밀도 & 변조 탐지** (`A1–A3`) | OSS + 2025–2026 기업 PR(`SWE-bench_Pro` / `Live`)의 정상 PR 오탐률 및 적대적 변조 재현율. | **`0.00%` Clean FPR**(`1,238` PR; `5,984` 커밋 블라인드 감사: `0.30%`) · **`99.59%` 변조 탐지**(정밀도 `100%`, `MCC = 0.9959`) | **PASS** |
| **B · 약한 테스트 포착 & 뮤테이션 충분성** (`B1–B3`) | 외부 독립 오라클(`EvalPlus`, `BigCodeBench-Hard`, 실제 에이전트) 대비 약한 테스트 및 결함 AI 패치 포착력. | **`100%`** 약한 스위트 포착(`14/14`) · **`94.7%`** Core-4 런타임 위트니스(`18/19`) · **`99%` 커버리지** 결함 AI 패치 **`71.3%`** 포착(`BCB-Hard`) · 실제 에이전트 외부 제거율 **`100.0%`** vs Vanilla `90.3%`(`p = 1.1e-5`) | **PASS** |
| **C · 보안, RLVR & DSSE 증명** (`C1–C4`) | `rebut blind` 제로 리크, 48-벡터 레드팀 우회, RLVR 보상 해킹(`Harbor`), 오프라인 Ed25519 DSSE/Waiver 검증. | **`48/48` (`100%`)** 레드팀 차단(프롬프트 단독: `0/48`) · **`100%`** 제로 리크(`932` 함수) · **`0.0%`** RLVR 미탐 · **`100%`** 위조 탐지 | **PASS** |
| **D · 속도 & 리소스 효율** (`D1–D3`) | `2,218`회 CLI 호출 지연시간 및 실제 Peak RSS, 콜드/웜 뮤테이션 속도, `io_triage` 가속 효과. | PR 게이트 **`297.5 ms`**(`11.1 MiB` RAM) · hook/blind/DSSE **`10–26 ms`** · `io_triage` CI **`4.87×`** 가속 · 원본 저장소 수정 **`0`**바이트 | **PASS** |

<details>
<summary>전체 13개 테스트 상세 내역 보기 (<code>A1–D3</code> + 아카이브 외부 연구)</summary>

| 축 & 테스트 | 테스트 내용 | 실측 결과 (`rebut 1.0.0`) | 판정 |
| :--- | :--- | :--- | :---: |
| **A1 · 200 OSS 저장소 PR 부하 테스트** | 공개 OSS `200`개 저장소의 실제 커밋 `996`개(Core-4 `128` + 안정성 대조 `72`)를 재생하여 오탐 및 크래시 여부 검증. | **`0.00%` FPR** (`0/640` Core-4, `0/996` All-200) · `0` 크래시 · `100%` CleanTree *(5,984 커밋 블라인드 감사: `0.30%`)* | **PASS** |
| **A2 · 2025–2026 기업 PR 혼동 행렬** | `SWE-bench_Pro` + `Live/MultiLang` 정상 PR `242`개 + 변조 PR `242`개(Core-4 5개 언어 전체) 평가. | **`0.00%` Clean FPR** (`0/242`) · **`99.59%` Tamper TPR** (`241/242`) · **`100.00%` Precision** · `F_0.5 = 0.9992` · `MCC = 0.9959` | **PASS** |
| **A3 · 공격 vs. 정상 관용구 대조** | 강한 테스트 변조 공격 `20`건과 정상 테스트 관용구 및 4단계 공동 삭제 `15`건 비교(일반 CI는 `0/20`). | **`100.0%` TPR** (`20/20`) · **`0.0%` FPR** (`15/15`) · `MCC = 1.00` | **PASS** |
| **B1 · Core-4 & Protocol v1 임시 복사본 실전** | Linux Core-4 전 런타임에서 100% 커버리지 약한 테스트 `14`개, 강한 TITANIUM `6`개, 오류 Protocol v1 어댑터 `6`개 실측(일반 CI는 `0/14`). | **`100%`** 약한 테스트 포착 (`14/14`) · **`100%`** TITANIUM (`6/6`) · **`94.7%`** 런타임 위트니스 (`18/19`, Py/JS/TS/Go/Rust) · **`6/6`** fail-closed · `0` 수정 · `0` 잔여물 | **PASS** |
| **B2-local · 공개 AI 외부 오라클 평가** | 순환 평가 없이 독립 오라클(`EvalPlus`, `BigCodeBench-Hard`, `LiveCodeBench`)로 변별력 측정. | `EvalPlus` **`+4.52pp`** (`p = 4.77e-07`) · `BCB-Hard` **`+28.29pp`** (`p = 7.45e-09`) · `99.0%` 커버리지 결함 AI 패치 **`71.3%`** 포착 | **PASS** |
| **C1 · 제로 리크 감사 (`rebut blind`)** | Core-4 OSS `128`개 저장소(`932`개 AST 함수)의 5개 정보 유출 채널 전수 감사. | **`100.0%` Zero-Leak** (`0` 유출) · `p50 = 26.0 ms` | **PASS** |
| **C2 · 48-벡터 레드팀 보안 매트릭스** | Shell Hooks, FileGuard/Grep/Glob, MCP(`2`/`4` 도구), CLI 역할 방화벽, 설정 잠금 공격. | **`48/48` (`100.0%`)** 차단(프롬프트 단독: `0/48`) | **PASS** |
| **C3 · RLVR 보상 해킹 방지 인증** | 정상 태스크 `4`개 + 오염 태스크 `8`개(git 기록/dangling blob/중첩 `.git`/정답 유출/skip/스텁/약한 테스트)에 `audit-rlvr --format harbor` 실행. | **`0.0%` FNR** · `F_2 = 1.00` · `MCC = 1.00` · **`100%`** `Harbor` 호환 | **PASS** |
| **C4 · Ed25519 DSSE & Maker–Checker Waiver** | 유효 영수증 `4`건 + 위조/변조/자가승인/만료/과도한 glob 공격 `12`건 오프라인 검증. | **`100.0%` TPR** · **`0.0%` FPR** · `MCC = 1.00` · `p50 = 10.2 ms` | **PASS** |
| **D1 · 전체 CLI 지연시간 & 메모리** | 축 A & C의 `2,218`회 CLI 호출에서 실제 지연시간과 Peak RSS 집계. | `pr-gate` **`297.5 ms`** (`11.1 MiB`) · `check-code` **`36.6 ms`** · `blind` **`26.0 ms`** · `hook` **`12.5 ms`** · `verify-receipt` **`10.2 ms`** | **PASS** |
| **D2 · 콜드 vs. 웜 뮤테이션 속도** | JS, Python, 소형 Rust, Protocol v1, 80-crate Rust(`tensegral/rebut`) 속도 측정. | JS `0.35 s` · Python `1.65 s` · Rust `1.95 s` · 80-crate Rust `99.1 s → 44.3 s` (**`2.24×`**) · `100%` CleanTree · `0` 잔여물 | **PASS** |
| **D3 · 순수 핵심 `io_triage` & `T0` 예산** | I/O 집약 `10`개 저장소에서 기본 분류 vs `--strict` 및 데드 브랜치 스푸핑 공격 비교. | **CI `4.87×` 가속** (`65.0 s → 13.3 s`) · **`100%`** 순수 핵심 유지 · **`100%`** 스푸핑 차단 | **PASS** |
| **B2-docker & B3 · 아카이브 외부 연구** | *(출처 분리: [docs/BENCHMARKS.md](BENCHMARKS.md#part-ii--external--archived-provenance-evidence))* Linux Docker `SWE-bench-UTBoost` `26` 컨테이너 + 실제 에이전트 `gemini-4-neon-xhigh` `135`회 실행. | SWE-bench **`10/26`** PR의 약한 테스트 노출; 실제 에이전트 외부 제거율을 **`90.3%`** (Vanilla) / **`94.7%`** (`superpowers`) → **`100.0%`** 로 향상 (`p = 1.1e-5`) | 아카이브 |

</details>

---

## WHEN — 언제 사용하고 언제 단독으로 의존하지 말아야 하는가?

### Rebut을 사용해야 할 때
- **AI 지원 저장소의 모든 PR(기본 Layer-1, `~300 ms`):** `uses: tensegral/rebut@v1`로 은밀한 테스트 삭제, 스킵, 항진 단언, 설정 훼손을 오탐 거의 없이 차단.
- **핵심 비즈니스 로직 수정 시(Layer-2 `mutate-paths` / `rebut verify`):** `src/auth/**`, `src/billing/**`, 파서, 과금, 권한, 상태 머신을 Diff 뮤테이션과 반례 위트니스로 보호.
- **구현 에이전트와 테스트 작성 에이전트를 분리할 때:** 원본 소스 대신 `rebut blind`를 테스트 작성 측에 제공해 구현 버그 과적합을 차단.
- **RLVR 학습 태스크 선별·검수 시:** 학습 전 `rebut audit-rlvr --format harbor`로 git 기록 유출, 스텁 통과, 약한 정답 테스트를 제거.
- **벤더 중립적 감사 증적이 필요할 때:** `--receipt-out`으로 Ed25519 DSSE 영수증을 발급하고 릴리스/머지 게이트에서 `rebut verify-receipt`로 오프라인 검증.

### Rebut 단독에 의존하지 말아야 할 때 (솔직한 한계)
- **비즈니스 요구사항 의도 검증:** 프로덕션 코드와 테스트 모두가 동일한 잘못된 비즈니스 규칙에 동의한다면 Rebut은 알 수 없습니다(제품 명세가 아닌 *테스트의 엄격성과 무결성*을 검증하며 `Resolved@1`용 프롬프트 래퍼가 아닙니다).
- **순수 CRUD / 무거운 I/O 접착 코드:** `io_triage`는 빠른 CI와 플레이크 방지를 위해 DB, HTTP, 디스크 쓰기 래퍼(`SKIPPED_IO_BOUND`)를 의도적으로 건너뜁니다.
- **대규모 컴파일 워크스페이스 전체 뮤테이션:** 대형 Rust 워크스페이스(예: 80 crate, 웜 약 `44 s`)에서는 전체 커밋 대신 `mutate-paths`로 핵심 경로만 선택 활성화해야 합니다.
- **동적 리플렉션 / DI 및 Core-4 외 심층 AST:** 정적 2-hop 분석은 Python/JS 런타임 몽키 패칭이나 DI 컨테이너를 추적하지 않으며, Protocol v1 외부 언어(Java/C#/C++)는 전체 AST 대신 어휘(lexical) 변이를 사용합니다.
- **OS 수준 컨테이너 격리:** Rebut은 기존 CI 컨테이너나 AI 샌드박스(Docker, Firecracker, gVisor, Modal, Daytona, E2B) *안에서* 실행되며 OS 샌드박스를 대체하지 않습니다.

> [!TIP]
> **권장 도입 순서:** 첫날에는 설정 없는 Layer-1(`uses: tensegral/rebut@v1`, `~300 ms`)을 모든 PR에 적용해 `0.00%` 오탐으로 변조를 막고, 이후 `src/auth/**`·`src/billing/**` 등 고위험 순수 로직에만 Layer-2 `mutate-paths`를 선택 적용하면 무거운 I/O CRUD 코드에 CI 시간을 낭비하지 않습니다.

---

## 빠른 시작

### 1. GitHub Action (PR 게이트 — `< 10 s`, 기본 런타임 의존성 없음)
`.github/workflows/rebut-gate.yml` 추가(또는 `rebut init --ci --hooks none` 실행):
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
        # 선택: 핵심 경로 Layer-2 뮤테이션 + 저장소 외부 Maker-Checker Waiver:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   waiver-file: "${{ runner.temp }}/waiver.json"
```

<details>
<summary>선택 기능: GitHub 리뷰 기반 자동 Maker–Checker Waiver (<code>auto-waive-from-reviews</code>, Python 3.9+ 필요)</summary>

현재 PR 헤드 커밋에 대한 미수정 `APPROVED` 리뷰의 `/rebut-waive <RULE> path=<PATH> reason="..."`을 자동 검증합니다(`reviewer != pr_author`, 개인 저장소는 `OWNER`만 허용, Organization 저장소는 `waiver-approvers` 필수). 기본 Action 모드는 Python이 불필요하며 이 선택 옵션을 켤 때만 러너에 Python `3.9+`가 필요합니다.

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
          waiver-approvers: "alice,bob"   # Organization 저장소 필수
```

</details>

**Action 출력(Outputs):** 멱등 PR 코멘트 1개와 인라인 `::error`/`::warning` 주석을 게시하고 `verdict`, `exit-code`, `error-count`, `warning-count`, `report-path`, `receipt-path`, `waivers-applied-count`를 노출합니다([전체 inputs/outputs](../action.yml)).

> [!IMPORTANT]
> - `actions/checkout`에서 `fetch-depth: 0`을 유지하세요. 얕은 클론(shallow clone)은 merge-base를 숨겨 정확한 diff 및 4단계 공동 삭제 분석을 방해합니다.
> - 신뢰할 수 없는 `pull_request`에서 `receipt-out`(러너 env에 서명 키 존재)과 `mutate-paths`를 함께 쓰지 말고 `pull_request_target`에서 실행/Waiver 옵션을 켜지 마세요(서명 영수증은 신뢰된 `push`/머지 큐 또는 정적 Layer-1 게이트에서 발급). OS/UID 격리가 없으면 신뢰되지 않은 테스트 코드가 같은 러너 UID로 실행되어 env 비밀키를 읽거나 포크 권한을 악용할 수 있습니다(Rebut은 기본 fail-closed로 차단합니다).

### 2. 독립 CLI (`v1.1.0` 바이너리 또는 Cargo MSRV `1.88`)
[GitHub Releases (`v1.1.0`)](https://github.com/tensegral/rebut/releases/tag/v1.1.0)에서 SHA-256 검증 바이너리(`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`)를 내려받거나 소스에서 설치하세요:
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.1.0

rebut verify                  # HEAD 대비 작업 트리 전체 증명 기반 게이트
rebut verify --fast           # <300ms Layer-1 AST 변조 탐지 & CodeGuard 전용
rebut verify --strict         # 100% 뮤턴트 제거 + 엄격 권고 규칙 차단
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json

# 오프라인 Ed25519 DSSE 서명 & 검증(개인키는 반드시 저장소 외부에 보관):
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --expect-verdict pass --forbid-waivers
```

### 3. AI 코딩 에이전트 연동 (Skill, Hooks & 최소 MCP)
```bash
# Codex, Cursor, Windsurf, Antigravity (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut && /plugin install rebut@tensegral
```
`rebut init --hooks all --external-state`로 라이프사이클 훅을 연결하고 `rebut mcp serve [--role <role>]`로 MCP를 실행합니다(**기본 2개 도구**: `rebut_verify`, `rebut_blind`; `--full` 시 `rebut_verify_proof`, `rebut_audit_report` 추가).

---

## 보안 모델 및 문서

- **기본 Fail-Closed:** 신뢰되지 않은 저장소의 `rebut.toml` 실행 설정(`[runners.custom]`, `[runners.protocol.*]`, `sandbox = false`)은 `--trust-repo-config`를 명시하지 않으면 무시되며, PR diff에서 `rebut.toml`이나 어댑터 스크립트가 변경된 경우 **절대 신뢰하지 않습니다**. `action.yml`은 특권 트리거(`pull_request_target`, `workflow_run`, `issue_comment`)에서 실행/Waiver 플래그가 주어지면 fail-closed로 종료합니다. Waiver는 자동 로드되지 않으며 `approver != pr_author`를 강제하고 모든 코딩 에이전트 역할에서 차단됩니다.
- **전체 문서:** [빠른 안내](quickstart.md) · [5분 RLVR 스타터 (Harbor / Modal / Daytona)](../examples/rlvr_starter/README.md) · [CLI 레퍼런스](cli-reference.md) · [Open JSON Runner Protocol v1](runner-protocol.md) · [4-Pillar 전체 벤치마크 보고서](BENCHMARKS.md) · [변경 이력](CHANGELOG.md)

[MIT](../LICENSE-MIT) 또는 [Apache-2.0](../LICENSE-APACHE) 듀얼 라이선스로 배포됩니다. 관리: [Tensegral](https://github.com/tensegral).

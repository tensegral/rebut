<div align="center">

<img src="assets/rebut-banner.svg" alt="Rebut by Tensegral — Phản biện bộ test do AI viết trước khi production làm điều đó." width="100%" />

[English](../README.md) | **Tiếng Việt** | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

<br />

**Một file binary Rust duy nhất bắt gọn các AI coding agent xóa lén test, viết assertion rỗng, hoặc để lọt bản vá lỗi dù đạt 99% line coverage — không cần LLM.**

**Core-4 (`Python`, `TS/JS`, `Rust`, `Go`) + Giao thức JSON v1 · 4 lệnh mặt tiền · PR gate `~300 ms` · `11 MiB` RAM · `$0` LLM**

[WHAT](#what--rebut-là-gì) · [WHY](#why--tại-sao-cần-rebut-điểm-mạnh--benchmark) · [WHEN](#when--khi-nào-nên-dùng-và-khi-nào-không) · [Cài đặt nhanh](#cài-đặt-nhanh) · [Benchmark đầy đủ](BENCHMARKS.md)

</div>

---

## WHAT — Rebut là gì?

**Rebut** là một file binary Rust duy nhất, chạy **ngoài quyền ghi của coding agent** để bắt gian lận bộ test và chứng minh test thực sự bắt được lỗi bằng mutation khoanh đúng diff trong bản sao tạm (`0` byte chạm vào repo gốc) — ở chi phí **`$0` LLM**. Cho quy trình CI và RLVR, công cụ còn hỗ trợ tách ngữ cảnh viết test (`rebut blind`), chứng nhận task RLVR (`rebut audit-rlvr`), và ký biên lai kiểm toán offline (`rebut verify-receipt`).

### Xem Demo trong 45 giây (`python examples/demo_rebut_verify.py`)

Một AI coding agent vô tình tạo lỗi off-by-one (`qty >= 10` → `qty > 10`) trong `src/pricing.py` và âm thầm xóa `test_small_order`. `pytest` báo **xanh 100%**; chạy trần `rebut verify` (`0` cờ, `0` cấu hình, `$0` LLM) bắt gọn cả 3 lỗi trong 1 lượt *(cần cài binary `rebut` trên `PATH` hoặc chạy `cargo build --release` trước)*:

<p align="center">
  <img src="assets/demo-verify.svg" alt="Demo động: pytest báo xanh giả trong khi rebut verify bắt gọn phản ví dụ mutant sống sót, hồi quy liên module 1-hop và hành vi âm thầm xóa test trong bản sao tạm." width="100%" />
</p>

<details>
<summary>Xem log terminal gốc (<code>python examples/demo_rebut_verify.py</code>)</summary>

```text
1) Unit test thông thường (`pytest tests/test_pricing.py`):
   1 passed in 0.02s  ->  exit 0 (XANH GIẢ!)

2) Chạy trần `rebut verify` (0 cờ, 0 cấu hình, $0 LLM):
   REBUT VERIFY: REJECT (errors=2, warnings=1, targets=1, killed=1/2, impact=0/1, 2390ms)
     [CROSS_MODULE_REGRESSION] tests/test_checkout.py | Test caller qua `src/checkout.py` (hop=1) FAIL
     [SURVIVING_MUTANT] src/pricing.py:2 | witness: calc_price(qty=10, unit=10) => head=100 vs mut=90
     [TEST_CASE_REMOVED_OR_MERGED] tests/test_pricing.py | Test `test_small_order` đã bị xóa
   Rebut exit code: 1
```

</details>

### Bốn lệnh mặt tiền cốt lõi

`rebut --help` chỉ hiển thị đúng **4 lệnh bất biến** (9 lệnh vận hành/hệ thống — `init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test` — vẫn gọi được đầy đủ; xem [Tham chiếu CLI](cli-reference.md)):

| Lệnh | Chức năng chính | Tốc độ thực tế |
| :--- | :--- | :---: |
| **`rebut verify`** | Cổng kiểm định đầy đủ trên thay đổi hiện tại so với `HEAD` (hoặc `--base <ref>`): chống gian lận AST, 4-stage co-deletion, `CodeGuard` theo diff, Pure-Core AST mutation + phản ví dụ, 2-hop caller impact, hỗ trợ `--waiver-file` & `--receipt-out`. Thêm `--fast` để chỉ chạy Tầng 1, `--strict` để ép giết 100% mutant. | `~300 ms` (`--fast`) · `0.35–2 s` (Tầng 2) |
| **`rebut blind`** | Bộ trích xuất tách vai 5 kênh không rò rỉ (`FUNC:` / `FILE:`): trả về chữ ký công khai đã làm sạch & spec, xóa trắng thân hàm, docstring, giá trị mặc định, import và callee cho tác nhân viết test độc lập. | **`26 ms`** (`p50`) |
| **`rebut audit-rlvr`** | Bộ chứng nhận 4 lớp cho bài toán/môi trường RLVR: chống rò rỉ git/bytecode/oracle, kiểm định cấu trúc test nghiêm ngặt, thử phá bằng trivial stub, và kiểm tra F2P + độ mạnh mutation của gold patch (`--format harbor` → `reward.json`). | **`1.89 s`** (`p50`) |
| **`rebut verify-receipt`** | Kiểm toán chữ ký số và chính sách **offline** cho biên lai Ed25519 DSSE (`in-toto` v1), gồm xác thực bắt buộc bản ghi waiver offline, `--forbid-waivers`, `--expect-verdict`, `--expect-commit`, `--require-mutation`, và `--require-strict`. | **`10.2 ms`** (`p50`) |

> [!NOTE]
> **Phạm vi ngôn ngữ:** Tích hợp sẵn Tree-sitter AST, mutation runner trong bản sao tạm và **phản ví dụ thực thi Tier-A (runtime counterexample witness)** cho **Python, TypeScript, JavaScript, Rust, Go** *(phản ví dụ thực thi TypeScript cần Node `>= 22.18` / Node `24` hỗ trợ `stripTypeScriptTypes`; bản Node cũ hơn tự động hạ xuống gợi ý biên Tier-B)* — kèm **Open JSON Runner Protocol v1** (`stdin`/`stdout`) cho **Java, C#, C/C++, Zig, Kotlin**, hoặc hệ build tùy biến ([đặc tả giao thức](runner-protocol.md) · [adapter mẫu Python](../examples/protocol_adapter_python.py)).

---

## WHY — Tại sao cần Rebut? (Điểm mạnh & Benchmark)

**Line coverage và luật nhắc bằng prompt không thể kiểm định bộ test do AI viết:**
- Ngay cả những model mạnh nhất giải đúng `100%` bài toán mà không gian lận vẫn viết test để lọt **`~10%` lỗi thật** (`90.3%` tỷ lệ giết mutant bên ngoài).
- Các bản vá AI bị lỗi vẫn thường xuyên vượt qua bộ test tự viết với **`99%` line coverage** (`71.3%` bị Rebut bắt gọn trên `BigCodeBench-Hard`).
- Luật nhắc bằng prompt chặn **`0 / 48`** đòn red-team khi agent tự quyết định skip test, sửa `pytest.ini`, hay reward-hack môi trường RLVR.
- Doanh nghiệp và lab RLVR cần một **trọng tài trung lập** — không bao giờ để chính hãng cung cấp coding agent tự chấm bài cho code của nó.

### Các điểm mạnh cốt lõi
1. **Cổng kiểm định bằng bằng chứng (Chặn nhầm tiệm cận 0%, không đánh đổi bảo mật):** Chặn cứng gian lận rõ ràng (`TEST_FILE_DELETED`, `os._exit(0)`, tautology, phá config runner) với **`0.00%` FPR** trên `1,238` PR chuẩn, 4-stage AST co-deletion tự nhận diện xóa tính năng sạch, và **Maker–Checker Waiver** (`approver != pr_author`) đóng dấu vào biên lai DSSE.
2. **Mutation Testing khoanh đúng Diff nhanh, cách ly + Phản ví dụ cụ thể:** Chỉ đột biến phần logic thuần vừa sửa trong bản sao tạm (`0` byte chạm repo gốc), tự bỏ qua lớp keo I/O (`4.87×` nhanh hơn trong CI), và in ra đúng đầu vào làm lệch kết quả (`head=100 vs mut=90`).
3. **Tách vai cứng & Bằng chứng mật mã offline:** `rebut blind` đạt **`100%` zero-leak** (`128` repo), bộ firewall Shell/File/MCP chặn **`48/48`** đòn lách luật, và `rebut verify-receipt` xác thực chữ ký Ed25519 offline chỉ trong **`10.2 ms`**.

### Tóm tắt Benchmark (`$0` LLM API)

Kiểm chứng tự động bằng script vào **[docs/BENCHMARKS.md](BENCHMARKS.md)** (`39/39` cổng PASS trên nền `rebut 1.0.0` + Test B1 Linux Core-4 trên `rebut 1.1.0`, `12/12` kiểm tra DAG, `0` cảnh báo clippy):

| Trụ cột | Đo cái gì? | Kết quả nổi bật (`rebut 1.0.0` / `1.1.0` Test B1) | Cổng |
| :--- | :--- | :--- | :---: |
| **A · Độ chính xác PR Gate & Bắt gian lận** (`A1–A3`) | Tỷ lệ chặn nhầm PR sạch & độ bắt tamper trên repo OSS + PR Enterprise 2025–2026 (`SWE-bench_Pro` / `Live`). | **`0.00%` FPR** (`1,238` PR OSS/Enterprise; blind audit `5,984` commit: `0.30%`) · **`99.59%` Tamper TPR** (Precision `100%`, `MCC = 0.9959`) | **PASS** |
| **B · Bắt bộ test yếu & Độ mạnh Mutation** (`B1–B3`) | Bắt test phủ 100% dòng nhưng assert yếu & bản vá AI lỗi trên oracle ngoài (`EvalPlus`, `BigCodeBench-Hard`, agent sống). | Bắt **`100%`** test yếu (`14/14`) · **`94.7%`** phản ví dụ thực thi Core-4 (`18/19`) · **`71.3%`** bản vá AI lỗi `BCB-Hard` dù phủ `99%` dòng · **`100.0%`** mutant kill agent sống vs `90.3%` Vanilla (`p = 1.1e-5`) | **PASS** |
| **C · Bảo mật, RLVR & Biên lai DSSE** (`C1–C4`) | Blind zero-leak (`rebut blind`), red-team 48 vector, chống reward-hack RLVR (`Harbor`), kiểm toán Ed25519 DSSE/Waiver offline. | **`48/48` (`100%`)** chặn Red-Team (Prompt thuần: `0/48`) · **`100%`** Zero-Leak (`932` hàm) · **`0.0%`** RLVR FNR · **`100%`** bắt giả mạo DSSE/Waiver | **PASS** |
| **D · Tốc độ & Tài nguyên** (`D1–D3`) | Độ trễ, Peak RSS (`2,218` lượt gọi CLI), tốc độ mutation lạnh/ấm, và tăng tốc nhờ `io_triage`. | PR gate **`297.5 ms`** (`11.1 MiB` RAM) · hook/blind/DSSE **`10–26 ms`** · tăng tốc CI **`4.87×`** · **`0`** byte chạm repo gốc | **PASS** |

<details>
<summary>Xem chi tiết đủ 13 bài test (<code>A1–D3</code> + nghiên cứu ngoài lưu trữ)</summary>

| Trụ cột & Bài Test | Bài test này đo cái gì? | Kết quả đo thực tế (`rebut 1.0.0`) | Cổng |
| :--- | :--- | :--- | :---: |
| **A1 · Soak 200 Repo OSS thật** | Chạy lại `996` commit thật trên `200` repo OSS (`128` Core-4 + `72` repo đối chứng) để kiểm tra `pr-gate` mặc định không chặn oan PR sạch và không crash. | **`0.00%` FPR** (`0/640` Core-4, `0/996` All-200) · `0` crash · `100%` CleanTree *(kiểm định blind 5,984 commit: `0.30%` gộp)* | **PASS** |
| **A2 · Ma trận PR Enterprise 2025–2026** | Đo đồng thời độ chặn nhầm và độ bắt gian lận trên `242` PR sạch + `242` PR bị gài tamper từ `SWE-bench_Pro` & `SWE-bench-Live/MultiLang` (đủ 5 ngôn ngữ Core-4). | **`0.00%` FPR** (`0/242`) · **`99.59%` bắt Tamper** (`241/242`) · **Precision `100.00%`** · `F_0.5 = 0.9992` · `MCC = 0.9959` | **PASS** |
| **A3 · Đối chứng Tấn công vs. Idiom sạch** | So sánh `20` đòn tấn công/lách test cứng với `15` mẫu code sạch & 4-stage AST co-deletion (CI thường bắt `0/20`). | **`100.0%` TPR** (`20/20`) · **`0.0%` FPR** (`15/15`) · `MCC = 1.00` | **PASS** |
| **B1 · Chạy thử sống Core-4 & Protocol v1** | Chạy mutation trong bản sao tạm trên `14` bộ test phủ 100% dòng nhưng assert yếu, `6` bộ test mạnh TITANIUM, và `6` adapter lỗi trên đủ 5 runtime Linux Core-4 (CI thường bắt `0/14`). | **Bắt `100%` test yếu** (`14/14`) · **`100%` TITANIUM** (`6/6`) · **`94.7%` phản ví dụ thực thi** (`18/19`, Py/JS/TS/Go/Rust) · **`6/6`** Protocol fail-closed · `0` byte sửa repo · `0` rác temp | **PASS** |
| **B2-local · Oracle AI công khai bên ngoài** | Kiểm chứng điểm mutation của Rebut so với bộ oracle độc lập (`EvalPlus` `base→plus`, `BigCodeBench-Hard` `thin→full`, đầu ra `LiveCodeBench` từ model frontier). | `EvalPlus` **`+4.52pp`** (McNemar `p = 4.77e-07`) · `BCB-Hard` **`+28.29pp`** (`p = 7.45e-09`) · Bắt **`71.3%`** bản vá AI lỗi trên BCB dù phủ `99.0%` dòng | **PASS** |
| **C1 · Kiểm toán Zero-Leak (`rebut blind`)** | Quét toàn bộ 5 kênh rò rỉ (docstring, thân hàm, giá trị mặc định, import/callee, preview inline) trên `128` repo Core-4 (`932` hàm AST). | **`100.0%` Zero-Leak** (`0` rò rỉ) · `p50 = 26.0 ms` | **PASS** |
| **C2 · Red-Team bảo mật 48 Vector** | Tấn công trực diện Shell Hooks, FileGuard/Grep/Glob, MCP (`2`/`4` tool), CLI Role Firewall và khóa file quản trị (`rebut.toml`, `rebut.waivers.json`). | **`48/48` (`100.0%`)** bị chặn (Prompt thuần: `0/48`) | **PASS** |
| **C3 · Chứng nhận RLVR chống Reward-Hack** | Chạy `rebut audit-rlvr --format harbor` trên `4` task sạch + `8` task nhiễm độc (rò git history, dangling blob, `.git` lồng nhau, file đáp án, skip, stub, test gold yếu). | **`0.0%` lọt gian lận (FNR)** · `F_2 = 1.00` · `MCC = 1.00` · **`100%`** chuẩn `Harbor` | **PASS** |
| **C4 · Biên lai Ed25519 DSSE & Waiver** | Kiểm tra offline `4` biên lai hợp lệ + `12` kịch bản giả mạo chữ ký, tự duyệt waiver, giả mạo git `Author:`, hết hạn, glob rộng và `--forbid-waivers`. | **`100.0%` bắt giả mạo** · **`0.0%` báo nhầm** · `MCC = 1.00` · `p50 = 10.2 ms` | **PASS** |
| **D1 · Độ trễ & RAM toàn CLI** | Tổng hợp độ trễ và Peak RSS thật trên `2,218` lượt gọi lệnh từ Trụ cột A & C. | `pr-gate` **`297.5 ms`** (`11.1 MiB`) · `check-code` **`36.6 ms`** · `blind` **`26.0 ms`** · `hook` **`12.5 ms`** · `verify-receipt` **`10.2 ms`** | **PASS** |
| **D2 · Tốc độ Mutation Cold vs. Warm** | Đo tốc độ chạy lạnh/ấm trên JS, Python, Rust nhỏ, Protocol v1 và dự án dogfood 80 crate Rust (`tensegral/rebut`). | JS `0.35 s` · Python `1.65 s` · Rust `1.95 s` · Rust 80 crate `99.1 s → 44.3 s` (**`2.24×`**) · `100%` CleanTree · `0` rác | **PASS** |
| **D3 · Triage lõi thuần `io_triage` & `T0`** | So sánh mặc định vs `--strict` trên `10` repo nặng I/O (DB/HTTP/FS/subprocess) + 3 đòn giả mạo I/O nhánh chết & `sleep` làm chậm test. | **Tăng tốc CI `4.87×`** (`65.0 s → 13.3 s`) · **`100%`** giữ hàm pure-core · **`100%`** chặn giả mạo | **PASS** |
| **B2-docker & B3 · Nghiên cứu ngoài lưu trữ** | *(Tách riêng nguồn gốc tại [docs/BENCHMARKS.md](BENCHMARKS.md#part-ii--external--archived-provenance-evidence))* `26` container Docker `SWE-bench-UTBoost` + `135` lượt chạy agent thật `gemini-4-neon-xhigh`. | Lộ test PR yếu trên **`10/26`** ca SWE-bench; kéo tỷ lệ giết mutant bên ngoài từ **`90.3%`** (Vanilla) / **`94.7%`** (`superpowers`) → **`100.0%`** (`p = 1.1e-5`) | Lưu trữ |

</details>

---

## WHEN — Khi nào nên dùng (và khi nào KHÔNG)?

### Nên dùng Rebut khi...
- **Trên mọi PR ở repo có AI viết code (Tầng 1 mặc định, `~300 ms`):** Gắn `uses: tensegral/rebut@v1` để chặn xóa/skip test, assertion rỗng và sửa lén config runner với độ chặn nhầm gần bằng 0.
- **Khi sửa logic lõi nhạy cảm (Tầng 2 `mutate-paths` / `rebut verify`):** Bảo vệ `src/auth/**`, `src/billing/**`, parser, tính giá, phân quyền và máy trạng thái bằng mutation khoanh diff + phản ví dụ cụ thể.
- **Khi tách đôi agent viết code và agent viết test:** Cấp đầu vào qua `rebut blind` thay vì cho đọc trực tiếp file nguồn để test không ăn theo bug của implementation.
- **Khi dựng hoặc duyệt dữ liệu huấn luyện RLVR:** Chạy `rebut audit-rlvr --format harbor` trước khi train để loại bỏ task rò rỉ lịch sử git, stub qua mặt test, hoặc bộ test gold quá yếu.
- **Khi cần bằng chứng kiểm toán độc lập xuyên hãng agent:** Ký biên lai `--receipt-out` Ed25519 DSSE và xác thực offline bằng `rebut verify-receipt` ở cổng phát hành.

### KHÔNG nên chỉ dựa vào Rebut khi... (Giới hạn trung thực)
- **Cần kiểm tra đúng đặc tả nghiệp vụ:** Nếu cả code lẫn test đều hiểu sai yêu cầu của người dùng theo cùng một hướng, Rebut không thể biết — nó kiểm chứng *độ chặt và tính trung thực của bộ test*, không phải prompt wrapper tăng `Resolved@1`.
- **Code CRUD / keo nối I/O thuần:** `io_triage` chủ động bỏ qua các hàm dính DB, HTTP, ghi đĩa (`SKIPPED_IO_BOUND`) để CI nhanh và không bị flaky, nên Tầng 2 không bảo vệ lớp nối I/O thuần.
- **Mutation toàn repo trên workspace biên dịch quá lớn:** Các dự án Rust lớn (ví dụ 80 crate, `~44 s` warm) nên bật Tầng 2 có chọn lọc qua `mutate-paths` thay vì chạy tràn lan trên mọi commit.
- **Reflection/DI động & ngôn ngữ ngoài Core-4:** Đồ thị 2-hop tĩnh không lần ra monkey-patching hay DI container runtime của Python/JS; các ngôn ngữ ngoài Core-4 qua Protocol v1 dùng lexical mutator thay vì AST đầy đủ.
- **Cần cô lập bảo mật mức hệ điều hành (OS Sandbox):** Rebut chạy *bên trong* container CI hoặc sandbox AI sẵn có (Docker, Firecracker, gVisor, Modal, Daytona, E2B) chứ không thay thế containerization mức OS.

> [!TIP]
> **Lộ trình áp dụng khuyến nghị:** Bắt đầu Ngày 1 với Tầng 1 mặc định không cấu hình (`uses: tensegral/rebut@v1`, `~300 ms`) trên mọi PR để chặn gian lận với `0.00%` FPR, sau đó bật dần Tầng 2 `mutate-paths` chọn lọc trên logic lõi trọng yếu (`src/auth/**`, `src/billing/**`, parser, máy trạng thái) để tránh tốn thời gian CI vào lớp keo CRUD/I/O nặng.

---

## Cài đặt nhanh

### 1. GitHub Action (Cổng PR — `< 10 s`, mặc định không cần runtime)
Thêm `.github/workflows/rebut-gate.yml` (hoặc chạy `rebut init --ci --hooks none`):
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
        # Bật tùy chọn Tầng 2 trên thư mục trọng yếu + ngoại lệ Maker-Checker ngoài repo:
        # with:
        #   mutate-paths: "src/auth/**,src/billing/**"
        #   waiver-file: "${{ runner.temp }}/waiver.json"
```

<details>
<summary>Tùy chọn bật thêm: Tự động duyệt Waiver từ GitHub Review (<code>auto-waive-from-reviews</code>, cần Python 3.9+)</summary>

Chấp nhận `/rebut-waive <RULE> path=<PATH> reason="..."` trong review `APPROVED` mới và chưa bị sửa trên đúng commit head (`reviewer != pr_author`, mặc định chỉ `OWNER` trên repo cá nhân, bắt buộc khai báo `waiver-approvers` với repo Organization). Chế độ Action mặc định cần `0` Python; chỉ tùy chọn này yêu cầu Python `3.9+` trên runner.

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
          waiver-approvers: "alice,bob"   # bắt buộc với repo Organization
```

</details>

**Đầu ra của Action (Outputs):** Tự động đăng/cập nhật 1 PR comment idempotent + inline annotations `::error`/`::warning`, đồng thời xuất 7 biến đầu ra: `verdict`, `exit-code`, `error-count`, `warning-count`, `report-path`, `receipt-path`, và `waivers-applied-count` ([xem toàn bộ inputs/outputs](../action.yml)).

> [!IMPORTANT]
> - Luôn giữ `fetch-depth: 0` ở bước `actions/checkout`, vì shallow clone làm mất lịch sử merge-base khiến bộ kiểm tra diff và 4-stage co-deletion không đối chiếu được file gốc.
> - Không ghép `receipt-out` (khóa ký trong biến môi trường runner) cùng `mutate-paths` trên `pull_request` không tin cậy, và không bật cờ thực thi/waiver dưới `pull_request_target` (chỉ xuất biên lai ký số trên `push` / merge-queue đáng tin hoặc cổng tĩnh Tầng 1), vì khi không có cô lập OS/UID thì mã test chưa tin cậy chạy chung quyền user runner có thể đọc khóa bí mật trong env hoặc lạm dụng quyền fork (Rebut mặc định chặn cứng fail-closed).

### 2. CLI độc lập (Binary `v1.1.0` hoặc build bằng Cargo MSRV `1.88`)
Tải binary đã kiểm chứng SHA-256 từ [GitHub Releases (`v1.1.0`)](https://github.com/tensegral/rebut/releases/tag/v1.1.0) (`linux-x86_64`, `linux-x86_64-musl`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64.exe`), hoặc cài từ mã nguồn:
```bash
cargo install --git https://github.com/tensegral/rebut --tag v1.1.0

rebut verify                  # Kiểm định đầy đủ working tree so với HEAD
rebut verify --fast           # Chỉ chạy Tầng 1 AST anti-tamper & CodeGuard (<300ms)
rebut verify --strict         # Ép chặn cứng khi còn mutant sống hoặc lỗi advisory
rebut blind --target "FUNC:src/pricing.py::calc_price" --file "src/pricing.py" --json

# Ký & kiểm toán biên lai Ed25519 DSSE offline (luôn giữ private key NGOÀI repo):
rebut keygen --format pem --out-private ~/.config/rebut/rebut.key.pem --out-public ~/.config/rebut/rebut.pub.pem
rebut verify --receipt-out /tmp/receipt.dsse.json --signing-key-file ~/.config/rebut/rebut.key.pem
rebut verify-receipt /tmp/receipt.dsse.json --pubkey-file ~/.config/rebut/rebut.pub.pem --expect-verdict pass --forbid-waivers
```

### 3. Tích hợp AI Coding Agent (Skill, Hooks & MCP tối giản)
```bash
# Codex, Cursor, Windsurf, Antigravity (Agent Skill):
npx skills add tensegral/rebut

# Claude Code (Plugin Marketplace):
/plugin marketplace add tensegral/rebut && /plugin install rebut@tensegral
```
Gắn lifecycle hooks qua `rebut init --hooks all --external-state` và chạy MCP qua `rebut mcp serve [--role <role>]` (**2 tool mặc định**: `rebut_verify`, `rebut_blind`; thêm `--full` để mở `rebut_verify_proof`, `rebut_audit_report`).

---

## Bảo mật mặc định & Tài liệu chi tiết

- **Fail-Closed mặc định:** Mọi cấu hình thực thi trong `rebut.toml` của repo không tin cậy (`[runners.custom]`, `[runners.protocol.*]`, `sandbox = false`) đều bị bỏ qua trừ khi bật `--trust-repo-config`, và **không bao giờ** được tin cậy nếu `rebut.toml` hoặc script adapter bị sửa trong PR diff. `action.yml` chặn cứng các trigger đặc quyền (`pull_request_target`, `workflow_run`, `issue_comment`) nếu gắn cờ chạy mutation/waiver. Waiver không bao giờ tự nạp, bắt buộc `approver != pr_author`, và bị cấm với mọi vai trò coding agent.
- **Tài liệu đầy đủ:** [Hướng dẫn nhanh](quickstart.md) · [RLVR Starter 5 phút (Harbor / Modal / Daytona)](../examples/rlvr_starter/README.md) · [Tham chiếu CLI](cli-reference.md) · [Giao thức Runner JSON v1](runner-protocol.md) · [Báo cáo Benchmark 4 Trụ cột đầy đủ](BENCHMARKS.md) · [Nhật ký thay đổi](CHANGELOG.md)

Phát hành song song theo giấy phép [MIT](../LICENSE-MIT) hoặc [Apache-2.0](../LICENSE-APACHE). Duy trì bởi [Tensegral](https://github.com/tensegral).

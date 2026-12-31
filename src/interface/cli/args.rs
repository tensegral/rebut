use clap::{Parser, Subcommand};

pub(super) fn print_json<T: serde::Serialize>(val: &T) {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
    );
}

#[derive(Parser)]
#[command(
    name = "rebut",
    version,
    about = "Neutral deterministic verification kernel & Ed25519 DSSE receipt standard: anti-tamper, hunk CodeGuard, hunk AST mutation, witness & RLVR certification — $0 LLM cost.",
    after_help = "Plumbing & operator commands (`init`, `keygen`, `pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `audit`, `test`) remain callable; see docs/cli-reference.md."
)]
pub(super) struct Cli {
    /// Enable verbose diagnostic logging to stderr
    #[arg(short = 'v', long = "verbose", global = true)]
    pub(super) verbose: bool,
    /// Keep temporary mutation sandbox directories on disk for post-mortem debugging
    #[arg(long = "keep-sandbox", global = true)]
    pub(super) keep_sandbox: bool,
    #[command(subcommand)]
    pub(super) command: Commands,
}

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Verify working-tree (or branch) changes: anti-tamper, CodeGuard, hunk AST mutation, witness & 2-hop impact
    #[command(display_order = 1)]
    Verify {
        /// Optional git base ref to diff against (default: live working tree vs HEAD)
        #[arg(long)]
        base: Option<String>,
        /// Fast <50ms Layer-1 check only (anti-tamper + hunk CodeGuard; skips mutation & impact)
        #[arg(long)]
        fast: bool,
        /// Max changed functions to mutate (default 8)
        #[arg(long, default_value_t = 8)]
        max_targets: usize,
        /// Max viable AST mutants per changed function (default 8)
        #[arg(long, default_value_t = 8)]
        max_mutants: usize,
        /// Enforce 100%-kill blocking on every surviving mutant (disables gradual ADVISORY tiering)
        #[arg(long)]
        strict: bool,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml`
        #[arg(long)]
        trust_repo_config: bool,
        /// Explicit path to Maker–Checker waivers JSON file (never auto-loaded; human/CI-only)
        #[arg(long)]
        waiver_file: Option<String>,
        /// Explicit PR author identity for Maker–Checker self-approval enforcement (human/CI-only)
        #[arg(long)]
        pr_author: Option<String>,
        /// Write a signed Ed25519 DSSE (in-toto v1) verification receipt JSON to this path
        #[arg(long)]
        receipt_out: Option<String>,
        /// Environment variable containing Ed25519 private signing key (PKCS#8 PEM, 64-hex, or 32-byte base64)
        #[arg(long, default_value = "REBUT_SIGNING_KEY")]
        signing_key_env: String,
        /// Path to Ed25519 private signing key file (overrides `--signing-key-env`)
        #[arg(long)]
        signing_key_file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Emit full machine-readable JSON report instead of compact summary
        #[arg(long)]
        json: bool,
    },
    /// Extract 5-channel zero-leak blind context for independent Maker–Checker test authoring
    #[command(display_order = 2)]
    Blind {
        #[arg(long, alias = "targets")]
        target: Option<String>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        spec: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Certify an RLVR coding task/environment (anti-leakage git hygiene, test integrity, stub probe, gold-patch F2P + mutation adequacy)
    #[command(display_order = 3)]
    AuditRlvr {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Maximum allowed commits reachable from HEAD (default: 1)
        #[arg(long, default_value_t = 1)]
        max_commits: usize,
        /// Per-command timeout in seconds for git hygiene commands (default: 20)
        #[arg(long, default_value_t = 20)]
        git_timeout_secs: u64,
        /// Target production source file(s) to probe/mutate (repeatable)
        #[arg(long = "target-file")]
        target_files: Vec<String>,
        /// Optional specific target symbol (e.g. `FUNC:src/app.py::solve` or `solve`)
        #[arg(long)]
        target: Option<String>,
        /// Evaluation test file(s) to audit and run (repeatable; defaults to discovered repo tests)
        #[arg(long = "test")]
        test_files: Vec<String>,
        /// Optional unified diff gold patch for Fail-to-Pass (F2P) and hunk mutation adequacy checks
        #[arg(long)]
        gold_patch: Option<String>,
        /// Minimum micro-averaged gold-patch mutation kill rate required to certify (0.0..=1.0, default: 0.75)
        #[arg(long, default_value_t = 0.75)]
        min_mutation_kill: f64,
        /// Max target functions to probe/mutate (default: 10)
        #[arg(long, default_value_t = 10)]
        max_targets: usize,
        /// Max viable AST mutants per target function (default: 8)
        #[arg(long, default_value_t = 8)]
        max_mutants: usize,
        /// Wall-clock budget in seconds for mutation adequacy (default: 180)
        #[arg(long, default_value_t = 180)]
        budget_secs: u64,
        /// Output format (`json` | `harbor`)
        #[arg(long, default_value = "json")]
        format: String,
        /// Optional file path to write JSON or Harbor reward.json output
        #[arg(long)]
        out: Option<String>,
        /// Write a signed Ed25519 DSSE (in-toto v1) RLVR certification receipt JSON to this path
        #[arg(long)]
        receipt_out: Option<String>,
        /// Environment variable containing Ed25519 private signing key
        #[arg(long, default_value = "REBUT_SIGNING_KEY")]
        signing_key_env: String,
        /// Path to Ed25519 private signing key file (overrides `--signing-key-env`)
        #[arg(long)]
        signing_key_file: Option<String>,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml`
        #[arg(long)]
        trust_repo_config: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify a signed Ed25519 DSSE (in-toto v1) receipt against a public key and policy gates
    #[command(display_order = 4)]
    VerifyReceipt {
        /// Path to the DSSE receipt JSON file
        receipt_path: String,
        /// Public verifying key (SPKI PEM, 64-hex, 32-byte base64, or path to key file)
        #[arg(long)]
        pubkey: Option<String>,
        /// Path to public verifying key file (overrides `--pubkey`)
        #[arg(long)]
        pubkey_file: Option<String>,
        /// Require exact predicate verdict (`pass` | `fail` | `certified` | `rejected`)
        #[arg(long)]
        expect_verdict: Option<String>,
        /// Require exact `git:head` commit SHA
        #[arg(long)]
        expect_commit: Option<String>,
        /// Require exact `git:base` commit SHA
        #[arg(long)]
        expect_base: Option<String>,
        /// Require exact `in-toto` predicateType URI
        #[arg(long)]
        expect_predicate_type: Option<String>,
        /// Require `worktree_dirty == false`
        #[arg(long)]
        require_clean_worktree: bool,
        /// Reject `--fast` / Layer-1-only receipts without AST mutation verification
        #[arg(long)]
        require_mutation: bool,
        /// Require strict mutation mode (`--strict` or `[gate].mode = "strict"`)
        #[arg(long)]
        require_strict: bool,
        /// Reject any receipt that contains applied Maker–Checker waivers (`POLICY_WAIVERS_FORBIDDEN`)
        #[arg(long)]
        forbid_waivers: bool,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Initialize rebut.toml, optional external state mode, IDE/Git hooks, and CI workflow
    #[command(hide = true)]
    Init {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "all")]
        hooks: String,
        #[arg(long)]
        ci: bool,
        /// Store local Rebut state outside the repository in OS cache (`[project].state_mode = "external"`)
        #[arg(long)]
        external_state: bool,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Generate a fresh Ed25519 signing/verifying keypair for DSSE receipts
    #[command(hide = true)]
    Keygen {
        /// Key encoding format (`pem` | `hex`)
        #[arg(long, default_value = "pem")]
        format: String,
        /// Write private signing key to this path (Unix mode 0o600)
        #[arg(long)]
        out_private: Option<String>,
        /// Write public verifying key to this path
        #[arg(long)]
        out_public: Option<String>,
        /// Overwrite existing key files if present
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Run Day-1 Zero-Config PR Gate (hunk-scoped anti-tamper + CodeGuard + optional Layer-2 mutation testing)
    #[command(hide = true)]
    PrGate {
        /// Base git ref to diff against (e.g. `main`, `origin/main`, or PR base SHA)
        #[arg(long)]
        base: String,
        /// Head git ref to evaluate (defaults to `HEAD`)
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Opt-in Layer-2 glob(s) of source paths eligible for hunk-scoped AST mutation testing
        #[arg(long, value_delimiter = ',')]
        mutate_paths: Vec<String>,
        /// Max changed functions to mutate in Layer-2 mode
        #[arg(long, default_value_t = 10)]
        max_targets: usize,
        /// Max viable AST mutants per target in Layer-2 mode
        #[arg(long, default_value_t = 8)]
        max_mutants: usize,
        /// Wall-clock budget in seconds for Layer-2 mutation testing
        #[arg(long, default_value_t = 180)]
        mutation_budget_secs: u64,
        /// Promote NO_MATCHING_TEST_FOUND from warning to error in Layer-2 mode
        #[arg(long)]
        require_tests: bool,
        /// Restrict Layer-2 mutation candidates to lines inside changed diff hunks
        #[arg(long)]
        hunk_only: bool,
        /// Enforce 100%-kill blocking on every surviving mutant (disables gradual ADVISORY tiering)
        #[arg(long)]
        strict: bool,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml`
        #[arg(long)]
        trust_repo_config: bool,
        /// Explicit path to Maker–Checker waivers JSON file (never auto-loaded; human/CI-only)
        #[arg(long)]
        waiver_file: Option<String>,
        /// Explicit PR author identity for Maker–Checker self-approval enforcement (human/CI-only)
        #[arg(long)]
        pr_author: Option<String>,
        /// Write machine-readable JSON report to this path (written even on exit code 2)
        #[arg(long)]
        out_json: Option<String>,
        /// Write idempotent Markdown PR comment / Job Summary to this path (written even on exit code 2)
        #[arg(long)]
        out_markdown: Option<String>,
        /// Emit GitHub Actions `::error` / `::warning` workflow annotations (capped 10/10)
        #[arg(long)]
        github_annotations: bool,
        /// Write a signed Ed25519 DSSE (in-toto v1) verification receipt JSON to this path
        #[arg(long)]
        receipt_out: Option<String>,
        /// Environment variable containing Ed25519 private signing key
        #[arg(long, default_value = "REBUT_SIGNING_KEY")]
        signing_key_env: String,
        /// Path to Ed25519 private signing key file (overrides `--signing-key-env`)
        #[arg(long)]
        signing_key_file: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Run target tests and AST mutation verification
    #[command(hide = true)]
    VerifyProof {
        #[arg(long, alias = "targets")]
        target: String,
        #[arg(long, alias = "test-file")]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        mutation_check: bool,
        #[arg(long, default_value_t = 8)]
        max_mutants: usize,
        #[arg(long)]
        jobs: Option<usize>,
        #[arg(long)]
        pytest_args: Option<String>,
        #[arg(long, default_value_t = 1)]
        round: usize,
        #[arg(long, alias = "fail-on-error")]
        strict: bool,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml`
        #[arg(long)]
        trust_repo_config: bool,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Run static code guard checking diff hunks for AI shortcuts, caller breaks, and layer rules
    #[command(hide = true)]
    CheckCode {
        #[arg(long, value_delimiter = ',')]
        files: Vec<String>,
        /// Diff-hunk scoped read-only check against git base ref (e.g. `main` or `origin/main`)
        #[arg(long)]
        base: Option<String>,
        /// Target git head ref when `--base` is set
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, alias = "fail-on-error")]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Install and execute security lifecycle hooks for Claude Code, Cursor, Codex, and Git
    #[command(hide = true)]
    Hook {
        #[command(subcommand)]
        sub: HookSubcommands,
    },
    /// [Plumbing] Run built-in JSON-RPC MCP server over stdio
    #[command(hide = true)]
    Mcp {
        #[command(subcommand)]
        sub: McpSubcommands,
    },
    /// [Plumbing] Query and report governance telemetry from audit_events.jsonl
    #[command(hide = true)]
    Audit {
        #[command(subcommand)]
        sub: AuditSubcommands,
    },
    /// [Plumbing] Inspect and manage verified Test-in-Graph registry (`docs/specs/test_graph.json`)
    #[command(hide = true)]
    Test {
        #[command(subcommand)]
        sub: TestSubcommands,
    },
}

#[derive(Subcommand)]
pub(super) enum HookSubcommands {
    Install {
        #[arg(long, default_value = "all")]
        target: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Run {
        #[arg(long)]
        event: String,
        #[arg(long)]
        payload: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
    },
    ResetSession {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum McpSubcommands {
    Serve {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Advertise all 4 MCP tools (`rebut_verify`, `rebut_blind`, `rebut_verify_proof`, `rebut_audit_report`) instead of the 2 default front-door tools
        #[arg(long)]
        full: bool,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml` (default: fail-closed)
        #[arg(long)]
        trust_repo_config: bool,
        /// Lock MCP session agent role (cannot be overridden by client `agent_role` arguments)
        #[arg(long)]
        role: Option<String>,
    },
}

#[derive(Subcommand)]
pub(super) enum TestSubcommands {
    List {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Show {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Bind {
        #[arg(long, alias = "targets")]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        no_mutation_check: bool,
        #[arg(long, default_value_t = 8)]
        max_mutants: usize,
        #[arg(long)]
        pytest_args: Option<String>,
        /// Explicitly trust `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` in `rebut.toml`
        #[arg(long)]
        trust_repo_config: bool,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Unbind {
        #[arg(long)]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(super) enum AuditSubcommands {
    List {
        #[arg(long)]
        event_type: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Report {
        #[arg(long)]
        markdown: bool,
        #[arg(long)]
        out: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

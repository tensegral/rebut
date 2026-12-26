use clap::{Parser, Subcommand};
use rebut::arena::TriAgentArena;
use rebut::ast_graph::{
    extract_scoped_context_with_options, scan_repository_changes,
    scan_repository_changes_with_options,
};
use rebut::audit::{
    build_audit_report_summary, format_audit_report_markdown, read_audit_events,
};
use rebut::blueprint::generate_blueprint;
use rebut::code_guard::{CheckCodeOptions, check_code_files, check_code_files_with_options};
use rebut::config::{
    RebutConfig, SessionState, current_agent_role, ensure_rebut_gitignore,
};
use rebut::doctor::{
    archive_symbol_across_graphs, migrate_symbol_across_graphs, run_doctor_with_options,
};
use rebut::git_diff::compute_pr_diff;
use rebut::graph_rag::CodeGraphRAG;
use rebut::hooks::{
    check_proof_certification_role, install_ci_workflow, install_hooks, run_hook_event,
};
use rebut::mcp::serve_mcp_stdio_with_options;
use rebut::memory_cls::GraphMemoryManager;
use rebut::mutation_gate::MicroMutationGate;
use rebut::pr_gate::{
    PrGateOptions, format_github_annotations, format_verify_compact, run_pr_gate,
    write_pr_gate_outputs,
};
use rebut::skill_graph::{
    add_skill_to_graph, bind_skill_with_symbol, catalog_global_skills,
    create_micro_skill_with_symbol, inspect_skills_for_target, list_all_skills_json,
    remove_skill_from_graph, show_skill_full, sync_skill_graph, unbind_skill_with_symbol,
};
use rebut::spec_manager::{
    UpsertSpecRequest, bootstrap_spec, search_specs, show_spec, spec_diff, spec_history,
    upsert_spec, validate_specs_in_repo,
};
use rebut::test_graph::{list_test_graph_json, show_test_bindings_json, unbind_test_json};
use std::io::{IsTerminal, Read};
use std::path::Path;

fn print_json<T: serde::Serialize>(val: &T) {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
    );
}

#[derive(Parser)]
#[command(
    name = "rebut",
    version,
    about = "Zero-config verification kernel: anti-tamper + hunk CodeGuard + hunk AST mutation + witness + 2-hop impact — 1 Rust binary, 9 languages, $0 LLM cost.",
    after_help = "Plumbing & enterprise commands (`pr-gate`, `verify-proof`, `check-code`, `hook`, `mcp`, `spec`, `audit`, `test`, `impact`, etc.) remain callable; see docs/cli-reference.md."
)]
struct Cli {
    /// Enable verbose diagnostic logging to stderr
    #[arg(short = 'v', long = "verbose", global = true)]
    verbose: bool,
    /// Keep temporary mutation sandbox directories on disk for post-mortem debugging
    #[arg(long = "keep-sandbox", global = true)]
    keep_sandbox: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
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
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Emit full machine-readable JSON report instead of compact summary
        #[arg(long)]
        json: bool,
    },
    /// Scan repository diff/files and list untested functions
    #[command(hide = true)]
    Scan {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        fan_out: bool,
        #[arg(long)]
        json: bool,
    },
    /// Refresh the repository AST topology and runtime verification map
    #[command(hide = true)]
    Refresh {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value = "main")]
        base: String,
        #[arg(long, default_value = "HEAD")]
        head: String,
        #[arg(long)]
        json: bool,
    },
    /// Extract scoped AST context (or `--blind` context for independent test authoring)
    #[command(display_order = 2)]
    Context {
        #[arg(long, alias = "targets")]
        target: Option<String>,
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        blind: bool,
        #[arg(long)]
        spec: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Run target tests and AST mutation verification
    #[command(hide = true)]
    VerifyProof {
        #[arg(long, alias = "targets")]
        target: String,
        #[arg(long)]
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
        #[arg(long)]
        json: bool,
    },
    /// Explain multi-hop topological attention (GraphRAG) for a target symbol
    #[command(hide = true)]
    ExplainAttention {
        #[arg(long)]
        target: String,
        #[arg(long, default_value_t = 3)]
        hops: usize,
        #[arg(long, default_value_t = 5)]
        top_k: usize,
        #[arg(long, default_value = "topological")]
        mode: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        visualize: bool,
        #[arg(long)]
        json: bool,
    },
    /// Predict change impact blast radius
    #[command(hide = true)]
    Impact {
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "deterministic")]
        mode: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Deterministic Graph Bug Triage & Reviewer Recommendation
    #[command(hide = true)]
    Triage {
        #[arg(allow_hyphen_values = true)]
        query_pos: Option<String>,
        #[arg(long = "query", allow_hyphen_values = true)]
        query_flag: Option<String>,
        #[arg(long, default_value_t = 3)]
        max_devs: usize,
        #[arg(long, default_value_t = 5)]
        max_files: usize,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Referee a Tri-Agent Adversarial Arena round (Blue vs 3 Red Personas)
    #[command(hide = true)]
    Arena {
        #[arg(long)]
        target: String,
        #[arg(long)]
        test: String,
        #[arg(long, default_value_t = 1)]
        round: usize,
        #[arg(long)]
        mutation_check: bool,
        #[arg(long)]
        pytest_args: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Run Sleep Consolidation to synthesize empirical lessons into repository axioms
    #[command(hide = true)]
    Sleep {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value_t = 10)]
        threshold: usize,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        evolve_skills: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage empirical failure lessons and repository testing axioms
    #[command(hide = true)]
    Memory {
        #[arg(long, alias = "repo")]
        path: Option<String>,
        #[command(subcommand)]
        sub: MemorySubcommands,
    },
    /// Initialize rebut.toml, optional external state mode, IDE/Git hooks, and CI workflow
    #[command(display_order = 4)]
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
    /// Manage 8-field function contracts, snapshots, and documentation search in the graph
    #[command(hide = true, alias = "doc")]
    Spec {
        #[command(subcommand)]
        sub: SpecSubcommands,
    },
    /// Manage function-primary Skill-in-Graph discovery, inspection, full skill loading, global catalog, and bindings
    #[command(hide = true)]
    Skill {
        #[command(subcommand)]
        sub: SkillSubcommands,
    },
    /// Generate pre-code implementation blueprint, function-level skill map, sibling archetype, and Spec Lock
    #[command(hide = true)]
    Blueprint {
        #[arg(long)]
        file: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value = "edit")]
        intent: String,
        #[arg(long)]
        spec: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// [Plumbing] Run static code guard checking diff hunks for AI shortcuts, spec drift, and layer rules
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
    /// [Plumbing] Install and execute lifecycle hooks for Claude Code, Cursor, Codex, and Git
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
    /// [Plumbing] Inspect and manage verified Test-in-Graph registry (`docs/specs/test_graph.json`)
    #[command(hide = true)]
    Test {
        #[command(subcommand)]
        sub: TestSubcommands,
    },
    /// Audit repository hygiene, container health, secrets, and graph drift
    #[command(display_order = 3)]
    Doctor {
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        container: bool,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        sub: Option<DoctorSubcommands>,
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
        /// Restrict Layer-2 mutation candidates to lines inside changed diff hunks (+-2 lines)
        #[arg(long)]
        hunk_only: bool,
        /// Write machine-readable JSON report to this path (written even on exit code 2)
        #[arg(long)]
        out_json: Option<String>,
        /// Write idempotent Markdown PR comment / Job Summary to this path (written even on exit code 2)
        #[arg(long)]
        out_markdown: Option<String>,
        /// Emit GitHub Actions `::error` / `::warning` workflow annotations (capped 10/10)
        #[arg(long)]
        github_annotations: bool,
        #[arg(long)]
        json: bool,
    },
    /// Query and report governance telemetry from audit_events.jsonl
    #[command(hide = true)]
    Audit {
        #[command(subcommand)]
        sub: AuditSubcommands,
    },
}

#[derive(Subcommand)]
enum SpecSubcommands {
    Show {
        query: String,
        #[arg(long)]
        rev: Option<usize>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Search {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    History {
        query: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Diff {
        symbol: String,
        #[arg(long)]
        from: usize,
        #[arg(long)]
        to: usize,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Upsert {
        #[command(flatten)]
        args: Box<SpecUpsertArgs>,
    },
    Bootstrap {
        #[arg(long)]
        file: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Validate {
        #[arg(long)]
        file: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
struct SpecUpsertArgs {
    #[arg(long)]
    file: String,
    #[arg(long)]
    symbol: String,
    #[arg(long)]
    signature: String,
    #[arg(long)]
    intent: String,
    #[arg(long)]
    returns: String,
    #[arg(long)]
    inputs: Vec<String>,
    #[arg(long)]
    raises: Option<String>,
    #[arg(long)]
    guards: Vec<String>,
    #[arg(long)]
    constants: Vec<String>,
    #[arg(long, default_value = "pure")]
    side_effects: String,
    #[arg(long)]
    cases: Vec<String>,
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    types: Option<String>,
    #[arg(long)]
    module_invariants: Option<String>,
    #[arg(long)]
    env_keys: Vec<String>,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    allow_breaking: bool,
    #[arg(long, alias = "repo", default_value = ".")]
    path: String,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum SkillSubcommands {
    Sync {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    #[command(visible_alias = "route")]
    Inspect {
        #[arg(long)]
        file: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, default_value = "edit")]
        intent: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Show {
        skill: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Catalog {
        #[arg(long)]
        query: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Add {
        #[command(flatten)]
        args: Box<SkillAddArgs>,
    },
    Remove {
        skill: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Bind {
        #[arg(long)]
        skill: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Unbind {
        #[arg(long)]
        skill: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        rules: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
struct SkillAddArgs {
    skill: String,
    #[arg(long)]
    vendor: bool,
    #[arg(long)]
    file: Option<String>,
    #[arg(long)]
    symbol: Option<String>,
    #[arg(long)]
    reason: Option<String>,
    #[arg(long)]
    allow_breaking: bool,
    #[arg(long, alias = "repo", default_value = ".")]
    path: String,
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum HookSubcommands {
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
enum McpSubcommands {
    Serve {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        /// Advertise all 13 MCP tools (including enterprise Spec/Skill/Test/Audit tools) instead of the 3 default front-door tools
        #[arg(long)]
        full: bool,
    },
}

#[derive(Subcommand)]
enum TestSubcommands {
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
enum DoctorSubcommands {
    Audit {
        #[arg(long)]
        fix: bool,
        #[arg(long)]
        container: bool,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Migrate {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Archive {
        #[arg(long)]
        target: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AuditSubcommands {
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

#[derive(Subcommand)]
enum MemorySubcommands {
    List {
        #[arg(long)]
        target: Option<String>,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Pin {
        #[arg(long)]
        target: String,
        #[arg(long)]
        lesson: String,
        #[arg(long, default_value = "BOUNDARY_OFF_BY_ONE")]
        failure_mode: String,
        #[arg(long, default_value = "MANUAL_PIN")]
        mutant_desc: String,
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    Consolidate {
        #[arg(long, alias = "repo", default_value = ".")]
        path: String,
        #[arg(long, default_value_t = 10)]
        threshold: usize,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
}

fn execute_command(cmd: Commands) {
    match cmd {
        Commands::Scan {
            path,
            base,
            head,
            fan_out,
            json: _,
        } => {
            let res = scan_repository_changes_with_options(Path::new(&path), &base, &head, fan_out);
            print_json(&res);
        }
        Commands::Refresh {
            path,
            base,
            head,
            json: _,
        } => {
            let res = scan_repository_changes(Path::new(&path), &base, &head);
            print_json(&res);
        }
        Commands::Context {
            target,
            file,
            path,
            blind,
            spec,
            json: _,
        } => {
            let eff_blind = blind || current_agent_role().as_deref() == Some("verifier_blind");
            let res = extract_scoped_context_with_options(
                Path::new(&path),
                target.as_deref(),
                file.as_deref(),
                true,
                eff_blind,
                spec.as_deref(),
            );
            print_json(&res);
        }
        Commands::VerifyProof {
            target,
            test,
            file,
            path,
            mutation_check,
            max_mutants,
            jobs,
            pytest_args,
            round,
            strict,
            json: _,
        } => {
            if let Err(msg) = check_proof_certification_role(current_agent_role().as_deref()) {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": "ROLE_FIREWALL_BLOCK",
                    "proof_status": "fail",
                    "proof_grade": "FAILED",
                    "message": msg,
                }));
                std::process::exit(1);
            }
            let res = MicroMutationGate::with_verdict_round(
                MicroMutationGate::verify_proof_with_options(
                    Path::new(&path),
                    &target,
                    &test,
                    file.as_deref(),
                    mutation_check,
                    max_mutants,
                    pytest_args.as_deref(),
                    false,
                    jobs,
                ),
                round,
            );
            print_json(&res);
            if strict && res.proof_status != "pass" {
                std::process::exit(1);
            }
        }
        Commands::ExplainAttention {
            target,
            hops,
            top_k,
            mode,
            path,
            visualize,
            json,
        } => {
            let res = CodeGraphRAG::extract_subgraph_attention(
                Path::new(&path),
                &target,
                hops,
                top_k,
                &mode,
            );
            if json && !visualize {
                print_json(&res);
            } else {
                println!("{}\n\n{}", res.ascii_tree, res.prompt_block);
            }
        }
        Commands::Impact {
            target,
            mode,
            path,
            json: _,
        } => {
            let res = CodeGraphRAG::predict_impact(Path::new(&path), &target, &mode);
            print_json(&res);
        }
        Commands::Triage {
            query_pos,
            query_flag,
            max_devs,
            max_files,
            path,
            json: _,
        } => {
            let query = query_flag.or(query_pos).unwrap_or_default();
            let res = CodeGraphRAG::triage_bug(Path::new(&path), &query, max_devs, max_files);
            print_json(&res);
        }
        Commands::Arena {
            target,
            test,
            round,
            mutation_check: _,
            pytest_args,
            path,
            json: _,
        } => {
            if let Err(msg) = check_proof_certification_role(current_agent_role().as_deref()) {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": "ROLE_FIREWALL_BLOCK",
                    "verdict": "BLOCKED",
                    "message": msg,
                }));
                std::process::exit(1);
            }
            let res = TriAgentArena::referee_round(
                Path::new(&path),
                &target,
                &test,
                round,
                pytest_args.as_deref(),
            );
            print_json(&res);
        }
        Commands::Sleep {
            path,
            threshold,
            force,
            evolve_skills,
            json: _,
        } => {
            let res = GraphMemoryManager::consolidate_axioms_with_options(
                Path::new(&path),
                threshold,
                force,
                evolve_skills,
            );
            print_json(&res);
        }
        Commands::Memory {
            path: parent_path,
            sub,
        } => {
            let resolve_p = |sub_p: String| -> String {
                if let Some(pp) = &parent_path
                    && sub_p == "." {
                        return pp.clone();
                    }
                sub_p
            };
            match sub {
                MemorySubcommands::List {
                    target,
                    path,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::get_pinned_lessons(
                        Path::new(&eff_p),
                        target.as_deref(),
                    );
                    print_json(&res);
                }
                MemorySubcommands::Pin {
                    target,
                    lesson,
                    failure_mode,
                    mutant_desc,
                    path,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::pin_lesson(
                        Path::new(&eff_p),
                        &target,
                        &lesson,
                        &failure_mode,
                        &mutant_desc,
                    );
                    print_json(&res);
                }
                MemorySubcommands::Consolidate {
                    path,
                    threshold,
                    force,
                    json: _,
                } => {
                    let eff_p = resolve_p(path);
                    let res = GraphMemoryManager::consolidate_axioms(
                        Path::new(&eff_p),
                        threshold,
                        force,
                    );
                    print_json(&res);
                }
            }
        }
        Commands::Init {
            path,
            hooks,
            ci,
            external_state,
            json: _,
        } => {
            let repo = Path::new(&path);
            let toml_existed = repo.join("rebut.toml").exists();
            if toml_existed {
                match RebutConfig::load_strict(repo) {
                    Ok(mut cfg) => {
                        if external_state && cfg.project.state_mode != "external" {
                            cfg.project.state_mode = "external".to_string();
                            if let Err(e) = cfg.save(repo) {
                                print_json(&serde_json::json!({
                                    "status": "error",
                                    "message": e,
                                }));
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        print_json(&serde_json::json!({
                            "status": "error",
                            "code": "INVALID_REBUT_TOML",
                            "message": e,
                        }));
                        std::process::exit(1);
                    }
                }
            } else {
                let mut cfg = RebutConfig::default();
                if external_state {
                    cfg.project.state_mode = "external".to_string();
                }
                if let Err(e) = cfg.save(repo) {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "message": e,
                    }));
                    std::process::exit(1);
                }
            }
            // Write `rebut.toml` FIRST so `ensure_rebut_gitignore` & `sync_skill_graph` honor
            // `state_mode = "external"` and create 0 bytes of `.rebut/` inside the repo!
            ensure_rebut_gitignore(repo);
            let sync = sync_skill_graph(repo);
            let hook_res = if hooks.eq_ignore_ascii_case("none") {
                serde_json::json!({ "status": "skipped" })
            } else {
                install_hooks(repo, &hooks)
            };
            let ci_res = if ci {
                install_ci_workflow(repo)
            } else {
                serde_json::json!({ "status": "skipped" })
            };
            print_json(&serde_json::json!({
                "status": "success",
                "config_file": "rebut.toml",
                "config_created": !toml_existed,
                "state_mode": if external_state { "external" } else { "local" },
                "graph_sync": sync,
                "hooks": hook_res,
                "ci_workflow": ci_res,
            }));
        }
        Commands::Spec { sub } => match sub {
            SpecSubcommands::Show {
                query,
                rev,
                path,
                json: _,
            } => print_json(&show_spec(Path::new(&path), &query, rev)),
            SpecSubcommands::Search {
                query,
                path,
                json: _,
            } => print_json(&search_specs(Path::new(&path), &query)),
            SpecSubcommands::History {
                query,
                path,
                json: _,
            } => print_json(&spec_history(Path::new(&path), &query)),
            SpecSubcommands::Diff {
                symbol,
                from,
                to,
                path,
                json: _,
            } => print_json(&spec_diff(Path::new(&path), &symbol, from, to)),
            SpecSubcommands::Upsert { args } => {
                let req = UpsertSpecRequest {
                    source_file: args.file,
                    symbol: args.symbol,
                    domain: args.domain,
                    types_and_imports: args.types,
                    module_invariants: args.module_invariants,
                    env_keys: args.env_keys,
                    signature: args.signature,
                    intent: args.intent,
                    inputs: args.inputs,
                    returns: args.returns,
                    raises: args.raises,
                    guards: args.guards,
                    constants: args.constants,
                    side_effects_and_invariants: args.side_effects,
                    canonical_cases: args.cases,
                    reason: args.reason,
                    allow_breaking: args.allow_breaking,
                };
                print_json(&upsert_spec(Path::new(&args.path), &req));
            }
            SpecSubcommands::Bootstrap {
                file,
                path,
                json: _,
            } => print_json(&bootstrap_spec(Path::new(&path), &file)),
            SpecSubcommands::Validate {
                file,
                path,
                json: _,
            } => print_json(&validate_specs_in_repo(Path::new(&path), file.as_deref())),
        },
        Commands::Skill { sub } => match sub {
            SkillSubcommands::Sync { path, json: _ } => {
                print_json(&sync_skill_graph(Path::new(&path)))
            }
            SkillSubcommands::Inspect {
                file,
                symbol,
                intent: _,
                path,
                json: _,
            } => {
                let repo = Path::new(&path);
                let res = inspect_skills_for_target(repo, &file, symbol.as_deref());
                if !res.target_file.is_empty() {
                    let mut st = SessionState::load(repo);
                    SessionState::push_unique(&mut st.blueprinted_files, &res.target_file);
                    if let Err(e) = st.save(repo) {
                        rebut::diag::warn("state", e);
                    }
                }
                print_json(&res);
            }
            SkillSubcommands::Show {
                skill,
                path,
                json: _,
            } => print_json(&show_skill_full(Path::new(&path), &skill)),
            SkillSubcommands::Catalog {
                query,
                path,
                json: _,
            } => print_json(&catalog_global_skills(Path::new(&path), query.as_deref())),
            SkillSubcommands::Add { args } => print_json(&add_skill_to_graph(
                Path::new(&args.path),
                &args.skill,
                args.vendor,
                args.file.as_deref(),
                args.symbol.as_deref(),
                args.reason.as_deref(),
            )),
            SkillSubcommands::Remove {
                skill,
                path,
                json: _,
            } => print_json(&remove_skill_from_graph(Path::new(&path), &skill)),
            SkillSubcommands::Bind {
                skill,
                target,
                symbol,
                persist,
                reason,
                path,
                json: _,
            } => print_json(&bind_skill_with_symbol(
                Path::new(&path),
                &skill,
                &target,
                symbol.as_deref(),
                persist,
                reason.as_deref(),
            )),
            SkillSubcommands::Unbind {
                skill,
                target,
                symbol,
                path,
                json: _,
            } => print_json(&unbind_skill_with_symbol(
                Path::new(&path),
                &skill,
                &target,
                symbol.as_deref(),
            )),
            SkillSubcommands::Create {
                name,
                target,
                symbol,
                rules,
                description,
                path,
                json: _,
            } => print_json(&create_micro_skill_with_symbol(
                Path::new(&path),
                &name,
                &description,
                &target,
                symbol.as_deref(),
                &rules,
            )),
            SkillSubcommands::List { path, json: _ } => {
                print_json(&list_all_skills_json(Path::new(&path)))
            }
        },
        Commands::Blueprint {
            file,
            symbol,
            intent,
            spec,
            path,
            json: _,
        } => {
            let bp = generate_blueprint(
                Path::new(&path),
                &file,
                symbol.as_deref(),
                &intent,
                spec.as_deref(),
            );
            print_json(&bp);
        }
        Commands::CheckCode {
            files,
            base,
            head,
            path,
            strict,
            json: _,
        } => {
            let repo_path = Path::new(&path);
            if let Some(ref base_ref) = base {
                let diff = match compute_pr_diff(repo_path, base_ref, &head) {
                    Ok(d) => d,
                    Err(err) => {
                        let err_json = serde_json::json!({
                            "status": "error",
                            "code": err.code,
                            "message": err.message,
                            "remediation": err.remediation,
                        });
                        print_json(&err_json);
                        eprintln!("rebut check-code --base error: {}", err);
                        std::process::exit(2);
                    }
                };
                if diff.changed_code_files.is_empty() {
                    let empty_report = rebut::models::CodeCheckReport {
                        status: "success".to_string(),
                        passed: true,
                        risk_tier: "LOW".to_string(),
                        checked_files: Vec::new(),
                        violations: Vec::new(),
                        unverified_business_rules: Vec::new(),
                    };
                    print_json(&empty_report);
                    return;
                }
                let report = check_code_files_with_options(
                    repo_path,
                    &diff.changed_code_files,
                    &CheckCodeOptions {
                        read_only: true,
                        changed_lines: Some(&diff.added_lines_by_file),
                    },
                );
                print_json(&report);
                if strict && !report.passed {
                    std::process::exit(1);
                }
                return;
            }
            if files.is_empty() {
                let err_json = serde_json::json!({
                    "status": "error",
                    "code": "CHECK_CODE_MISSING_INPUT",
                    "message": "Provide either `--files <file1,file2,...>` or `--base <git-ref>`.",
                });
                print_json(&err_json);
                eprintln!("rebut check-code error: pass `--files` or `--base <ref>`");
                std::process::exit(2);
            }
            let mut missing_files = Vec::new();
            for raw_f in &files {
                let Some(safe) = rebut::ast_graph::sanitize_repo_relative_path(repo_path, raw_f)
                else {
                    missing_files.push(raw_f.clone());
                    continue;
                };
                if !repo_path.join(&safe).is_file() {
                    missing_files.push(raw_f.clone());
                }
            }
            if !missing_files.is_empty() {
                let err_json = serde_json::json!({
                    "status": "error",
                    "code": "CHECK_CODE_FILE_NOT_FOUND",
                    "message": format!("Requested file(s) do not exist or escape repository: {:?}", missing_files),
                    "missing_files": missing_files,
                });
                print_json(&err_json);
                eprintln!(
                    "rebut check-code error: requested file(s) not found: {:?}",
                    missing_files
                );
                std::process::exit(2);
            }
            let report = check_code_files(repo_path, &files);
            print_json(&report);
            if strict && !report.passed {
                std::process::exit(1);
            }
        }
        Commands::Hook { sub } => match sub {
            HookSubcommands::Install {
                target,
                path,
                json: _,
            } => print_json(&install_hooks(Path::new(&path), &target)),
            HookSubcommands::Run {
                event,
                payload,
                path,
            } => {
                let raw_stdin = if let Some(p) = payload {
                    p
                } else {
                    let mut buf = String::new();
                    let stdin = std::io::stdin();
                    if !stdin.is_terminal() {
                        let _ = stdin.lock().read_to_string(&mut buf);
                    }
                    buf
                };
                let outcome = run_hook_event(Path::new(&path), &event, &raw_stdin);
                if let Some(ref j) = outcome.stdout_json {
                    print_json(j);
                }
                if let Some(ref err) = outcome.stderr_msg {
                    eprintln!("{}", err);
                }
                if outcome.exit_code != 0 {
                    std::process::exit(outcome.exit_code);
                }
            }
            HookSubcommands::ResetSession { path, json: _ } => {
                let res = SessionState::reset(Path::new(&path));
                match res {
                    Ok(()) => print_json(&serde_json::json!({
                        "status": "success",
                        "message": "Session state cleared.",
                    })),
                    Err(e) => print_json(&serde_json::json!({
                        "status": "error",
                        "message": e,
                    })),
                }
            }
        },
        Commands::Mcp { sub } => match sub {
            McpSubcommands::Serve { path, full } => {
                serve_mcp_stdio_with_options(Path::new(&path), full)
            }
        },
        Commands::Test { sub } => match sub {
            TestSubcommands::List { path, json: _ } => {
                print_json(&list_test_graph_json(Path::new(&path)))
            }
            TestSubcommands::Show {
                query,
                path,
                json: _,
            } => print_json(&show_test_bindings_json(Path::new(&path), &query)),
            TestSubcommands::Bind {
                target,
                test,
                file,
                no_mutation_check,
                max_mutants,
                pytest_args,
                path,
                json: _,
            } => {
                if let Err(msg) = check_proof_certification_role(current_agent_role().as_deref()) {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "code": "ROLE_FIREWALL_BLOCK",
                        "proof_status": "fail",
                        "proof_grade": "FAILED",
                        "message": msg,
                    }));
                    std::process::exit(1);
                }
                let res = MicroMutationGate::verify_proof(
                    Path::new(&path),
                    &target,
                    &test,
                    file.as_deref(),
                    !no_mutation_check,
                    max_mutants,
                    pytest_args.as_deref(),
                );
                print_json(&res);
                if res.proof_status != "pass" {
                    std::process::exit(1);
                }
            }
            TestSubcommands::Unbind {
                target,
                test,
                file,
                path,
                json: _,
            } => print_json(&unbind_test_json(
                Path::new(&path),
                &target,
                &test,
                file.as_deref(),
            )),
        },
        Commands::Doctor {
            fix: parent_fix,
            container: parent_container,
            path: parent_path,
            json: _,
            sub,
        } => {
            let pick_path = |sub_path: String| -> String {
                if sub_path == "." && parent_path != "." {
                    parent_path.clone()
                } else {
                    sub_path
                }
            };
            match sub {
                None => {
                    let report = run_doctor_with_options(
                        Path::new(&parent_path),
                        parent_fix,
                        parent_container,
                    );
                    print_json(&report);
                    if report.error_count > 0 {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Audit {
                    fix,
                    container,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let report = run_doctor_with_options(
                        Path::new(&eff_p),
                        fix || parent_fix,
                        container || parent_container,
                    );
                    print_json(&report);
                    if report.error_count > 0 {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Migrate {
                    from,
                    to,
                    reason,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let res = migrate_symbol_across_graphs(
                        Path::new(&eff_p),
                        &from,
                        &to,
                        reason.as_deref(),
                    );
                    let err = res["status"].as_str() == Some("error");
                    print_json(&res);
                    if err {
                        std::process::exit(1);
                    }
                }
                Some(DoctorSubcommands::Archive {
                    target,
                    reason,
                    path,
                    json: _,
                }) => {
                    let eff_p = pick_path(path);
                    let res =
                        archive_symbol_across_graphs(Path::new(&eff_p), &target, reason.as_deref());
                    let err = res["status"].as_str() == Some("error");
                    print_json(&res);
                    if err {
                        std::process::exit(1);
                    }
                }
            }
        }
        Commands::Verify {
            base,
            fast,
            max_targets,
            max_mutants,
            path,
            json,
        } => {
            if let Err(msg) = check_proof_certification_role(current_agent_role().as_deref()) {
                if json {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "code": "ROLE_FIREWALL_BLOCK",
                        "verdict": "fail",
                        "exit_code": 1,
                        "message": msg,
                    }));
                } else {
                    eprintln!("REBUT VERIFY: REJECT [ROLE_FIREWALL_BLOCK] {}", msg);
                }
                std::process::exit(1);
            }
            let repo = Path::new(&path);
            let opts = PrGateOptions::for_verify(base, fast, max_targets, max_mutants);
            let report = run_pr_gate(repo, &opts);
            if json {
                print_json(&report);
            } else {
                println!("{}", format_verify_compact(&report));
            }
            if report.exit_code != 0 {
                std::process::exit(report.exit_code);
            }
        }
        Commands::PrGate {
            base,
            head,
            path,
            mutate_paths,
            max_targets,
            max_mutants,
            mutation_budget_secs,
            require_tests,
            hunk_only,
            out_json,
            out_markdown,
            github_annotations,
            json: _,
        } => {
            let role_opt = current_agent_role();
            if role_opt.as_deref() == Some("verifier_blind") || !mutate_paths.is_empty() {
                if let Err(msg) = check_proof_certification_role(role_opt.as_deref()) {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "code": "ROLE_FIREWALL_BLOCK",
                        "verdict": "fail",
                        "exit_code": 1,
                        "message": msg,
                    }));
                    std::process::exit(1);
                }
            }
            let repo = Path::new(&path);
            let opts = PrGateOptions {
                base,
                head,
                mutate_paths,
                max_targets: max_targets.min(100),
                max_mutants: max_mutants.clamp(1, 256),
                mutation_budget_secs,
                require_tests,
                hunk_only_mutation: hunk_only,
                ..PrGateOptions::default()
            };
            let report = run_pr_gate(repo, &opts);
            if let Err(err) =
                write_pr_gate_outputs(&report, out_json.as_deref(), out_markdown.as_deref())
            {
                eprintln!("rebut pr-gate output error: {}", err);
                print_json(&report);
                std::process::exit(2);
            }
            if github_annotations {
                for ann in format_github_annotations(&report) {
                    println!("{}", ann);
                }
            }
            print_json(&report);
            if report.exit_code != 0 {
                std::process::exit(report.exit_code);
            }
        }
        Commands::Audit { sub } => match sub {
            AuditSubcommands::List {
                event_type,
                role,
                limit,
                path,
                json: _,
            } => {
                let events = read_audit_events(
                    Path::new(&path),
                    event_type.as_deref(),
                    role.as_deref(),
                    limit,
                );
                print_json(&serde_json::json!({
                    "status": "success",
                    "count": events.len(),
                    "events": events,
                }));
            }
            AuditSubcommands::Report {
                markdown,
                out,
                path,
                json,
            } => {
                let repo = Path::new(&path);
                let events = read_audit_events(repo, None, None, None);
                let summary = build_audit_report_summary(&events);
                let md = format_audit_report_markdown(repo, &events);
                if let Some(ref out_file) = out {
                    let out_p = Path::new(out_file);
                    if let Some(parent) = out_p.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let body = if markdown || out_file.to_ascii_lowercase().ends_with(".md") {
                        md.clone()
                    } else {
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "success",
                            "summary": summary,
                            "events_count": events.len(),
                            "events": events,
                        }))
                        .unwrap_or_else(|_| "{}".to_string())
                    };
                    if let Err(e) = std::fs::write(out_p, body) {
                        print_json(&serde_json::json!({
                            "status": "error",
                            "message": format!("Failed to write audit report to {}: {}", out_file, e),
                        }));
                        std::process::exit(1);
                    }
                }
                if markdown && !json {
                    println!("{}", md);
                } else {
                    let mut payload = serde_json::json!({
                        "status": "success",
                        "events_count": events.len(),
                        "summary": summary,
                    });
                    if markdown {
                        payload["markdown"] = serde_json::json!(md);
                    }
                    if let Some(out_file) = out {
                        payload["output_file"] = serde_json::json!(out_file);
                    }
                    print_json(&payload);
                }
            }
        },
    }
}

fn normalize_cli_args(mut raw_args: Vec<String>) -> Vec<String> {
    let mut idx = 1;
    while idx < raw_args.len() {
        let arg = raw_args[idx].as_str();
        if arg == "-v" || arg == "--verbose" || arg == "--keep-sandbox" {
            idx += 1;
            continue;
        }
        if arg == "agent" {
            raw_args.remove(idx);
        }
        break;
    }
    raw_args
}

fn main() {
    let builder = std::thread::Builder::new()
        .name("rebut-main".into())
        .stack_size(8 * 1024 * 1024);
    let handle = builder
        .spawn(|| {
            let raw_args = normalize_cli_args(std::env::args().collect());
            let cli = Cli::parse_from(raw_args);
            rebut::diag::set_verbose(cli.verbose);
            rebut::diag::set_keep_sandbox(cli.keep_sandbox);
            execute_command(cli.command);
        })
        .unwrap_or_else(|e| {
            eprintln!("failed to spawn main thread: {}", e);
            std::process::exit(1);
        });
    if let Err(payload) = handle.join() {
        std::panic::resume_unwind(payload);
    }
}

#[cfg(test)]
mod main_cli_tests {
    use super::*;

    #[test]
    fn test_normalize_cli_args_skips_verbose_before_agent_prefix() {
        let args = normalize_cli_args(vec![
            "rebut".into(),
            "-v".into(),
            "agent".into(),
            "check-code".into(),
            "--files".into(),
            "src/a.rs".into(),
        ]);
        assert_eq!(args, vec!["rebut", "-v", "check-code", "--files", "src/a.rs"]);
        let parsed = Cli::try_parse_from(&args).expect("parse -v agent check-code");
        assert!(parsed.verbose);

        let args_long = normalize_cli_args(vec![
            "rebut".into(),
            "--verbose".into(),
            "agent".into(),
            "doctor".into(),
        ]);
        assert_eq!(args_long, vec!["rebut", "--verbose", "doctor"]);
        let parsed_long = Cli::try_parse_from(&args_long).expect("parse --verbose agent doctor");
        assert!(parsed_long.verbose);

        let args_plain = normalize_cli_args(vec!["rebut".into(), "agent".into(), "doctor".into()]);
        assert_eq!(args_plain, vec!["rebut", "doctor"]);
        let parsed_plain = Cli::try_parse_from(&args_plain).expect("parse agent doctor");
        assert!(!parsed_plain.verbose);
        assert!(!parsed_plain.keep_sandbox);

        let args_keep = normalize_cli_args(vec![
            "rebut".into(),
            "--keep-sandbox".into(),
            "agent".into(),
            "verify-proof".into(),
            "--target".into(),
            "FUNC:foo".into(),
            "--test".into(),
            "tests/test_foo.py".into(),
        ]);
        assert_eq!(
            args_keep,
            vec![
                "rebut",
                "--keep-sandbox",
                "verify-proof",
                "--target",
                "FUNC:foo",
                "--test",
                "tests/test_foo.py"
            ]
        );
        let parsed_keep = Cli::try_parse_from(&args_keep).expect("parse --keep-sandbox");
        assert!(parsed_keep.keep_sandbox);
    }
}


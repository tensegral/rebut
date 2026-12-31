use super::args::print_json;
use crate::engines::blind::extract_blind_context;
use crate::engines::hooks::check_verify_role;
use crate::foundation::config::{current_agent_role, env_trusts_repo_config};
use crate::engines::pr_gate::{
    PrGateOptions, build_error_report, format_github_annotations, format_verify_compact,
    run_pr_gate_with_meta, write_pr_gate_outputs,
};
use crate::engines::receipt::{
    load_signing_key_fail_fast, sign_pr_gate_report_with_meta, write_receipt_atomic,
};
use std::path::{Path, PathBuf};

#[allow(clippy::too_many_arguments)]
pub(super) fn cmd_verify(
    base: Option<String>,
    fast: bool,
    max_targets: usize,
    max_mutants: usize,
    strict: bool,
    trust_repo_config: bool,
    waiver_file: Option<String>,
    pr_author: Option<String>,
    receipt_out: Option<String>,
    signing_key_env: String,
    signing_key_file: Option<String>,
    path: String,
    json: bool,
) {
    let role_opt = current_agent_role();
    if let Err(msg) = check_verify_role(role_opt.as_deref(), fast) {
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
    if (waiver_file.is_some() || pr_author.is_some()) && role_opt.is_some() {
        let msg = format!(
            "REBUT ROLE FIREWALL (`{}`): Agents cannot pass `--waiver-file` or `--pr-author` (human/CI-only Maker–Checker control).",
            role_opt.as_deref().unwrap_or("agent")
        );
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
    if receipt_out.is_some()
        && matches!(role_opt.as_deref(), Some("coder") | Some("worker"))
    {
        let msg = "REBUT ROLE FIREWALL: Coder/Worker cannot emit signed DSSE receipts via `--receipt-out`.".to_string();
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

    let signing_key_opt = if receipt_out.is_some() {
        match load_signing_key_fail_fast(
            signing_key_file.as_deref().map(Path::new),
            &signing_key_env,
        ) {
            Ok(sk) => Some(sk),
            Err((code, msg)) => {
                if json {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "code": code,
                        "verdict": "error",
                        "exit_code": 2,
                        "message": msg,
                    }));
                } else {
                    eprintln!("REBUT VERIFY: ERROR [{}] {}", code, msg);
                }
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    let repo = Path::new(&path);
    let effective_trust = trust_repo_config || env_trusts_repo_config();
    let mut opts = PrGateOptions::for_verify_with_options(
        base,
        fast,
        max_targets,
        max_mutants,
        strict,
        effective_trust,
    );
    opts.waiver_file = waiver_file.map(PathBuf::from);
    opts.pr_author = pr_author;
    let (report, signing_meta) = run_pr_gate_with_meta(repo, &opts);
    if let (Some(out_p), Some(sk)) = (receipt_out.as_deref(), signing_key_opt.as_ref())
        && (report.exit_code == 0 || report.exit_code == 1)
    {
        match sign_pr_gate_report_with_meta(&report, &opts, &signing_meta, sk)
            .and_then(|env| write_receipt_atomic(Path::new(out_p), &env))
        {
            Ok(()) => {}
            Err(e) => {
                eprintln!("rebut verify receipt error: {}", e);
                if json {
                    print_json(&report);
                }
                std::process::exit(2);
            }
        }
    }
    if json {
        print_json(&report);
    } else {
        println!("{}", format_verify_compact(&report));
    }
    if report.exit_code != 0 {
        std::process::exit(report.exit_code);
    }
}

pub(super) fn cmd_blind(
    target: Option<String>,
    file: Option<String>,
    spec: Option<String>,
    path: String,
    json: bool,
) {
    let ctx = extract_blind_context(
        Path::new(&path),
        target.as_deref(),
        file.as_deref(),
        spec.as_deref(),
    );
    if json {
        print_json(&ctx);
    } else if ctx.status == "error" {
        eprintln!(
            "REBUT BLIND: ERROR target={} file={} could not be resolved safely.",
            ctx.target_id, ctx.source_file
        );
    } else {
        println!(
            "REBUT BLIND [{} | {}] {}",
            ctx.language, ctx.source_file, ctx.signature
        );
        if !ctx.functions.is_empty() && ctx.functions.len() > 1 {
            println!("Public signatures:");
            for sig in &ctx.functions {
                println!("  - {}", sig);
            }
        }
        if !ctx.discovered_specs.is_empty() {
            println!("Specs ({}):", ctx.discovered_specs.len());
            for s in &ctx.discovered_specs {
                println!("  - [{} @ {}] {}", s.source, s.location, s.excerpt);
            }
        }
        if !ctx.inferred_invariants.is_empty() {
            println!("Boundary probes:");
            for inv in &ctx.inferred_invariants {
                println!("  - {}", inv);
            }
        }
        println!("Suggested test file: {}", ctx.suggested_test_file);
    }
    if ctx.status == "error" {
        std::process::exit(2);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cmd_pr_gate(
    base: String,
    head: String,
    path: String,
    mutate_paths: Vec<String>,
    max_targets: usize,
    max_mutants: usize,
    mutation_budget_secs: u64,
    require_tests: bool,
    hunk_only: bool,
    strict: bool,
    trust_repo_config: bool,
    waiver_file: Option<String>,
    pr_author: Option<String>,
    out_json: Option<String>,
    out_markdown: Option<String>,
    github_annotations: bool,
    receipt_out: Option<String>,
    signing_key_env: String,
    signing_key_file: Option<String>,
) {
    let mutate_paths: Vec<String> = mutate_paths
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let has_mutate_paths = !mutate_paths.is_empty();
    let role_opt = current_agent_role();

    if let Err(msg) = check_verify_role(role_opt.as_deref(), !has_mutate_paths) {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "verdict": "fail",
            "exit_code": 1,
            "message": msg,
        }));
        std::process::exit(1);
    }
    if (waiver_file.is_some() || pr_author.is_some()) && role_opt.is_some() {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "verdict": "fail",
            "exit_code": 1,
            "message": format!(
                "REBUT ROLE FIREWALL (`{}`): Agents cannot pass `--waiver-file` or `--pr-author` to `pr-gate` (human/CI-only Maker–Checker control).",
                role_opt.as_deref().unwrap_or("agent")
            ),
        }));
        std::process::exit(1);
    }
    if receipt_out.is_some()
        && matches!(role_opt.as_deref(), Some("coder") | Some("worker"))
    {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "verdict": "fail",
            "exit_code": 1,
            "message": "REBUT ROLE FIREWALL: Coder/Worker cannot emit signed DSSE receipts via `pr-gate --receipt-out`.",
        }));
        std::process::exit(1);
    }

    let signing_key_opt = if receipt_out.is_some() {
        match load_signing_key_fail_fast(
            signing_key_file.as_deref().map(Path::new),
            &signing_key_env,
        ) {
            Ok(sk) => Some(sk),
            Err((code, msg)) => {
                let err_rep = build_error_report(
                    std::time::Instant::now(),
                    &code,
                    receipt_out.as_deref().unwrap_or("receipt"),
                    msg,
                    format!(
                        "Provide a valid Ed25519 private key via `--signing-key-file` or env `{}`.",
                        signing_key_env
                    ),
                );
                if let Err(err) = write_pr_gate_outputs(
                    &err_rep,
                    out_json.as_deref(),
                    out_markdown.as_deref(),
                ) {
                    eprintln!("rebut pr-gate output error: {}", err);
                }
                if github_annotations {
                    for ann in format_github_annotations(&err_rep) {
                        println!("{}", ann);
                    }
                }
                print_json(&err_rep);
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    let repo = Path::new(&path);
    let effective_trust = trust_repo_config || env_trusts_repo_config();
    let opts = PrGateOptions {
        base,
        head,
        mutate_paths,
        max_targets: max_targets.min(100),
        max_mutants: max_mutants.clamp(1, 256),
        mutation_budget_secs,
        require_tests,
        hunk_only_mutation: hunk_only,
        enable_witness: has_mutate_paths,
        strict_mutation: strict,
        trust_repo_config: effective_trust,
        waiver_file: waiver_file.map(PathBuf::from),
        pr_author,
        ..PrGateOptions::default()
    };
    let (report, signing_meta) = run_pr_gate_with_meta(repo, &opts);
    if let (Some(out_p), Some(sk)) = (receipt_out.as_deref(), signing_key_opt.as_ref())
        && (report.exit_code == 0 || report.exit_code == 1)
    {
        match sign_pr_gate_report_with_meta(&report, &opts, &signing_meta, sk)
            .and_then(|env| write_receipt_atomic(Path::new(out_p), &env))
        {
            Ok(()) => {}
            Err(e) => {
                let err_rep = build_error_report(
                    std::time::Instant::now(),
                    "RECEIPT_WRITE_ERROR",
                    out_p,
                    format!("Failed to write signed DSSE receipt: {}", e),
                    "Verify `--receipt-out` path permissions and ensure it is not a symlink."
                        .to_string(),
                );
                let _ = write_pr_gate_outputs(
                    &err_rep,
                    out_json.as_deref(),
                    out_markdown.as_deref(),
                );
                if github_annotations {
                    for ann in format_github_annotations(&err_rep) {
                        println!("{}", ann);
                    }
                }
                eprintln!("rebut pr-gate receipt error: {}", e);
                print_json(&err_rep);
                std::process::exit(2);
            }
        }
    }
    if let Err(err) = write_pr_gate_outputs(&report, out_json.as_deref(), out_markdown.as_deref()) {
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

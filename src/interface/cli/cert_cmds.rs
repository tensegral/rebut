use super::args::print_json;
use crate::engines::hooks::check_proof_certification_role;
use crate::foundation::config::{current_agent_role, env_trusts_repo_config};
use crate::engines::receipt::{
    VerifyReceiptOptions, generate_ed25519_keypair, load_signing_key_fail_fast, sign_rlvr_report,
    verify_receipt_file, write_bytes_atomic, write_receipt_atomic,
};
use crate::engines::rlvr_cert::{RlvrCertOptions, format_rlvr_harbor_json, run_rlvr_cert};
use std::path::{Path, PathBuf};

#[allow(clippy::too_many_arguments)]
pub(super) fn cmd_audit_rlvr(
    path: String,
    max_commits: usize,
    git_timeout_secs: u64,
    target_files: Vec<String>,
    target: Option<String>,
    test_files: Vec<String>,
    gold_patch: Option<String>,
    min_mutation_kill: f64,
    max_targets: usize,
    max_mutants: usize,
    budget_secs: u64,
    format: String,
    out: Option<String>,
    receipt_out: Option<String>,
    signing_key_env: String,
    signing_key_file: Option<String>,
    trust_repo_config: bool,
) {
    if let Err(msg) = check_proof_certification_role(current_agent_role().as_deref()) {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "verdict": "rejected",
            "exit_code": 1,
            "message": msg,
        }));
        std::process::exit(1);
    }
    if !min_mutation_kill.is_finite() || !(min_mutation_kill > 0.0 && min_mutation_kill <= 1.0) {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "INVALID_MIN_MUTATION_KILL",
            "exit_code": 2,
            "message": "`--min-mutation-kill` must be a finite number strictly in (0.0, 1.0].",
        }));
        std::process::exit(2);
    }
    let fmt_low = format.trim().to_ascii_lowercase();
    if !matches!(fmt_low.as_str(), "json" | "harbor") {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "INVALID_FORMAT",
            "exit_code": 2,
            "message": format!("Invalid `--format` {:?}: expected `json` or `harbor`.", format),
        }));
        std::process::exit(2);
    }
    let signing_key_opt = if receipt_out.is_some() {
        match load_signing_key_fail_fast(
            signing_key_file.as_deref().map(Path::new),
            &signing_key_env,
        ) {
            Ok(sk) => Some(sk),
            Err((code, msg)) => {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": code,
                    "exit_code": 2,
                    "message": msg,
                }));
                std::process::exit(2);
            }
        }
    } else {
        None
    };

    let repo = Path::new(&path);
    let effective_trust = trust_repo_config || env_trusts_repo_config();
    let opts = RlvrCertOptions {
        max_commits,
        git_timeout_secs,
        target_files,
        target_symbol: target,
        test_files,
        gold_patch: gold_patch.as_ref().map(PathBuf::from),
        min_mutation_kill,
        max_targets: max_targets.min(100),
        max_mutants: max_mutants.clamp(1, 256),
        budget_secs,
        trust_repo_config: effective_trust,
    };
    let run_out = run_rlvr_cert(repo, &opts);
    let report = &run_out.report;

    let rendered_val = if fmt_low == "harbor" {
        format_rlvr_harbor_json(report)
    } else {
        serde_json::to_value(report).unwrap_or_else(|_| serde_json::json!({}))
    };
    if let (Some(r_out), Some(sk)) = (receipt_out.as_deref(), signing_key_opt.as_ref())
        && (report.exit_code == 0 || report.exit_code == 1)
    {
        match sign_rlvr_report(
            repo,
            report,
            &run_out.audited_files,
            run_out.gold_patch_bytes.as_deref(),
            run_out.effective_trust_repo_config,
            sk,
        )
        .and_then(|env| write_receipt_atomic(Path::new(r_out), &env))
        {
            Ok(()) => {}
            Err(e) => {
                eprintln!("rebut audit-rlvr receipt error: {}", e);
                print_json(&rendered_val);
                std::process::exit(2);
            }
        }
    }
    if let Some(ref out_file) = out {
        let mut body = serde_json::to_vec_pretty(&rendered_val).unwrap_or_else(|_| b"{}".to_vec());
        body.push(b'\n');
        if let Err(e) = write_bytes_atomic(Path::new(out_file), &body, false) {
            eprintln!("rebut audit-rlvr output error: {}", e);
            print_json(&rendered_val);
            std::process::exit(2);
        }
    }
    print_json(&rendered_val);
    if report.exit_code != 0 {
        std::process::exit(report.exit_code);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cmd_verify_receipt(
    receipt_path: String,
    pubkey: Option<String>,
    pubkey_file: Option<String>,
    expect_verdict: Option<String>,
    expect_commit: Option<String>,
    expect_base: Option<String>,
    expect_predicate_type: Option<String>,
    require_clean_worktree: bool,
    require_mutation: bool,
    require_strict: bool,
    forbid_waivers: bool,
    json: bool,
) {
    let vopts = VerifyReceiptOptions {
        expect_verdict,
        expect_commit,
        expect_base,
        expect_predicate_type,
        require_clean_worktree,
        require_mutation,
        require_strict,
        forbid_waivers,
    };
    let res = verify_receipt_file(
        Path::new(&receipt_path),
        pubkey.as_deref(),
        pubkey_file.as_deref().map(Path::new),
        &vopts,
    );
    if json {
        print_json(&res);
    } else if res.valid {
        println!("VALID [{}] {}", res.code, res.message);
    } else {
        eprintln!("INVALID [{}] {}", res.code, res.message);
    }
    if res.exit_code != 0 {
        std::process::exit(res.exit_code);
    }
}

pub(super) fn cmd_keygen(
    format: String,
    out_private: Option<String>,
    out_public: Option<String>,
    force: bool,
    json: bool,
) {
    if let Some(role) = current_agent_role() {
        print_json(&serde_json::json!({
            "status": "error", "code": "ROLE_FIREWALL_BLOCK",
            "message": format!("REBUT ROLE FIREWALL (`{}`): `rebut keygen` is human-only.", role),
        }));
        std::process::exit(1);
    }
    match generate_ed25519_keypair(
        &format,
        out_private.as_deref().map(Path::new),
        out_public.as_deref().map(Path::new),
        force,
    ) {
        Ok(out) => {
            if json {
                print_json(&out);
            } else {
                println!(
                    "Generated Ed25519 keypair (format={}, keyid={})",
                    out.format, out.keyid
                );
                if let Some(ref p) = out.private_key_path {
                    println!("  private_key: {}", p);
                } else if let Some(ref k) = out.private_key {
                    println!("PRIVATE KEY:\n{}", k);
                }
                if let Some(ref p) = out.public_key_path {
                    println!("  public_key:  {}", p);
                } else if let Some(ref k) = out.public_key {
                    println!("PUBLIC KEY:\n{}", k);
                }
            }
        }
        Err(e) => {
            if json {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": "KEYGEN_ERROR",
                    "message": e,
                }));
            } else {
                eprintln!("rebut keygen error: {}", e);
            }
            std::process::exit(2);
        }
    }
}

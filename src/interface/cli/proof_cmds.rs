use super::args::{TestSubcommands, print_json};
use crate::analyzers::code_guard::{
    AuditStrictness, check_code_diff_with_strictness, check_code_files_checked_with_strictness,
};
use crate::analyzers::test_graph::{
    list_test_graph_json, show_test_bindings_json, unbind_test_json,
};
use crate::engines::hooks::{check_non_blind_role, check_proof_certification_role};
use crate::foundation::config::{current_agent_role, env_trusts_repo_config};
use crate::analyzers::mutation::MicroMutationGate;
use std::path::Path;

#[allow(clippy::too_many_arguments)]
pub(super) fn cmd_verify_proof(
    target: String,
    test: String,
    file: Option<String>,
    path: String,
    mutation_check: bool,
    max_mutants: usize,
    jobs: Option<usize>,
    pytest_args: Option<String>,
    round: usize,
    strict: bool,
    trust_repo_config: bool,
) {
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
    let effective_trust = trust_repo_config || env_trusts_repo_config();
    let res = MicroMutationGate::with_verdict_round(
        MicroMutationGate::verify_proof_with_trust(
            Path::new(&path),
            &target,
            &test,
            file.as_deref(),
            mutation_check,
            max_mutants,
            pytest_args.as_deref(),
            false,
            jobs,
            effective_trust,
        ),
        round,
    );
    print_json(&res);
    if strict && res.proof_status != "pass" {
        std::process::exit(1);
    }
}

pub(super) fn cmd_check_code(
    files: Vec<String>,
    base: Option<String>,
    head: String,
    path: String,
    strict: bool,
) {
    if let Err(msg) = check_non_blind_role(current_agent_role().as_deref()) {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "message": msg,
        }));
        std::process::exit(1);
    }
    let repo_path = Path::new(&path);
    let strictness = if strict {
        AuditStrictness::StrictOrRlvr
    } else {
        AuditStrictness::VerifyDefault
    };
    if let Some(ref base_ref) = base {
        match check_code_diff_with_strictness(repo_path, base_ref, &head, strictness) {
            Ok(report) => {
                print_json(&report);
                if strict && !report.passed {
                    std::process::exit(1);
                }
            }
            Err(err) => {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": err.code,
                    "message": err.message,
                    "remediation": err.remediation,
                }));
                eprintln!("rebut check-code --base error: {}", err);
                std::process::exit(2);
            }
        }
        return;
    }
    if files.is_empty() {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "CHECK_CODE_MISSING_INPUT",
            "message": "Provide either `--files <file1,file2,...>` or `--base <git-ref>`.",
        }));
        eprintln!("rebut check-code error: pass `--files` or `--base <ref>`");
        std::process::exit(2);
    }
    match check_code_files_checked_with_strictness(repo_path, &files, strictness) {
        Ok(report) => {
            print_json(&report);
            if strict && !report.passed {
                std::process::exit(1);
            }
        }
        Err(missing_files) => {
            print_json(&serde_json::json!({
                "status": "error",
                "code": "CHECK_CODE_FILE_NOT_FOUND",
                "message": format!(
                    "Requested file(s) do not exist or escape repository: {:?}",
                    missing_files
                ),
                "missing_files": missing_files,
            }));
            eprintln!(
                "rebut check-code error: requested file(s) not found: {:?}",
                missing_files
            );
            std::process::exit(2);
        }
    }
}

pub(super) fn cmd_test(sub: TestSubcommands) {
    match sub {
        TestSubcommands::List { path, json: _ } => {
            if let Err(msg) = check_non_blind_role(current_agent_role().as_deref()) {
                print_json(&serde_json::json!({ "status": "error", "code": "ROLE_FIREWALL_BLOCK", "message": msg }));
                std::process::exit(1);
            }
            print_json(&list_test_graph_json(Path::new(&path)));
        }
        TestSubcommands::Show {
            query,
            path,
            json: _,
        } => {
            if let Err(msg) = check_non_blind_role(current_agent_role().as_deref()) {
                print_json(&serde_json::json!({ "status": "error", "code": "ROLE_FIREWALL_BLOCK", "message": msg }));
                std::process::exit(1);
            }
            print_json(&show_test_bindings_json(Path::new(&path), &query));
        }
        TestSubcommands::Bind {
            target,
            test,
            file,
            no_mutation_check,
            max_mutants,
            pytest_args,
            trust_repo_config,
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
            let effective_trust = trust_repo_config || env_trusts_repo_config();
            let res = MicroMutationGate::verify_proof_with_trust(
                Path::new(&path),
                &target,
                &test,
                file.as_deref(),
                !no_mutation_check,
                max_mutants,
                pytest_args.as_deref(),
                false,
                None,
                effective_trust,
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
        } => {
            let res = unbind_test_json(Path::new(&path), &target, &test, file.as_deref());
            print_json(&res);
            if res["status"] == "error" {
                std::process::exit(1);
            }
        }
    }
}

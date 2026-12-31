mod args;
mod cert_cmds;
mod ops_cmds;
mod proof_cmds;
mod verify_cmds;

use args::{Cli, Commands};
use clap::Parser;
use crate::foundation::diag;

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

fn execute_command(cmd: Commands) {
    match cmd {
        Commands::Verify {
            base,
            fast,
            max_targets,
            max_mutants,
            strict,
            trust_repo_config,
            waiver_file,
            pr_author,
            receipt_out,
            signing_key_env,
            signing_key_file,
            path,
            json,
        } => verify_cmds::cmd_verify(
            base,
            fast,
            max_targets,
            max_mutants,
            strict,
            trust_repo_config,
            waiver_file,
            pr_author,
            receipt_out,
            signing_key_env,
            signing_key_file,
            path,
            json,
        ),
        Commands::Blind {
            target,
            file,
            spec,
            path,
            json,
        } => verify_cmds::cmd_blind(target, file, spec, path, json),
        Commands::AuditRlvr {
            path,
            max_commits,
            git_timeout_secs,
            target_files,
            target,
            test_files,
            gold_patch,
            min_mutation_kill,
            max_targets,
            max_mutants,
            budget_secs,
            format,
            out,
            receipt_out,
            signing_key_env,
            signing_key_file,
            trust_repo_config,
            json: _,
        } => cert_cmds::cmd_audit_rlvr(
            path,
            max_commits,
            git_timeout_secs,
            target_files,
            target,
            test_files,
            gold_patch,
            min_mutation_kill,
            max_targets,
            max_mutants,
            budget_secs,
            format,
            out,
            receipt_out,
            signing_key_env,
            signing_key_file,
            trust_repo_config,
        ),
        Commands::VerifyReceipt {
            receipt_path,
            pubkey,
            pubkey_file,
            expect_verdict,
            expect_commit,
            expect_base,
            expect_predicate_type,
            require_clean_worktree,
            require_mutation,
            require_strict,
            forbid_waivers,
            json,
        } => cert_cmds::cmd_verify_receipt(
            receipt_path,
            pubkey,
            pubkey_file,
            expect_verdict,
            expect_commit,
            expect_base,
            expect_predicate_type,
            require_clean_worktree,
            require_mutation,
            require_strict,
            forbid_waivers,
            json,
        ),
        Commands::Init {
            path,
            hooks,
            ci,
            external_state,
            json: _,
        } => ops_cmds::cmd_init(path, hooks, ci, external_state),
        Commands::Keygen {
            format,
            out_private,
            out_public,
            force,
            json,
        } => cert_cmds::cmd_keygen(format, out_private, out_public, force, json),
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
            strict,
            trust_repo_config,
            waiver_file,
            pr_author,
            out_json,
            out_markdown,
            github_annotations,
            receipt_out,
            signing_key_env,
            signing_key_file,
            json: _,
        } => verify_cmds::cmd_pr_gate(
            base,
            head,
            path,
            mutate_paths,
            max_targets,
            max_mutants,
            mutation_budget_secs,
            require_tests,
            hunk_only,
            strict,
            trust_repo_config,
            waiver_file,
            pr_author,
            out_json,
            out_markdown,
            github_annotations,
            receipt_out,
            signing_key_env,
            signing_key_file,
        ),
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
            trust_repo_config,
            json: _,
        } => proof_cmds::cmd_verify_proof(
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
            trust_repo_config,
        ),
        Commands::CheckCode {
            files,
            base,
            head,
            path,
            strict,
            json: _,
        } => proof_cmds::cmd_check_code(files, base, head, path, strict),
        Commands::Hook { sub } => ops_cmds::cmd_hook(sub),
        Commands::Mcp { sub } => ops_cmds::cmd_mcp(sub),
        Commands::Audit { sub } => ops_cmds::cmd_audit(sub),
        Commands::Test { sub } => proof_cmds::cmd_test(sub),
    }
}

pub fn run() {
    let raw_args = normalize_cli_args(std::env::args().collect());
    let cli = Cli::parse_from(raw_args);
    diag::set_verbose(cli.verbose);
    diag::set_keep_sandbox(cli.keep_sandbox);
    execute_command(cli.command);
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
            "verify".into(),
            "--fast".into(),
        ]);
        assert_eq!(args_long, vec!["rebut", "--verbose", "verify", "--fast"]);
        let parsed_long = Cli::try_parse_from(&args_long).expect("parse --verbose agent verify");
        assert!(parsed_long.verbose);

        let args_plain = normalize_cli_args(vec![
            "rebut".into(),
            "agent".into(),
            "blind".into(),
            "--file".into(),
            "src/a.py".into(),
        ]);
        assert_eq!(args_plain, vec!["rebut", "blind", "--file", "src/a.py"]);
        let parsed_plain = Cli::try_parse_from(&args_plain).expect("parse agent blind");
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

//! Public `MicroMutationGate` / `MutationPipeline` API surface (`<= 6/6` fan-out).

use super::eval::evaluate_mutations_with_sandbox;
use super::eval_types::{
    EvalMutationsArgs, VerifyProofOptions, build_verify_proof_consolidated_verdict,
};
use super::operators::{
    collect_mutants_for_target, collect_mutants_for_target_prioritized,
    collect_mutants_for_target_with_context, collect_mutants_for_target_with_lines,
};
use super::runners::{is_go_race_cgo_unavailable_error, select_go_gomaxprocs_and_race};
use super::verify::verify_proof_with_verify_options;
use crate::foundation::types::{MutantSpec, MutationGateResult, VerifyProofResult};
use std::collections::HashSet;
use std::path::Path;

pub struct MicroMutationGate;

/// Wave 4 canonical alias for `MicroMutationGate` (`ROADMAP.md` §3.1).
pub type MutationPipeline = MicroMutationGate;

impl MicroMutationGate {
    /// Generate 6-Group Google TSE'21 Productivity-Ordered AST Mutants.
    pub fn collect_mutants_for_target(
        source_code: &str,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        collect_mutants_for_target(source_code, start_line, end_line, max_mutants)
    }

    /// Context-aware Tree-sitter AST mutant generator.
    pub fn collect_mutants_for_target_with_context(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
    ) -> Vec<MutantSpec> {
        collect_mutants_for_target_with_context(
            source_code,
            rel_path,
            lang,
            start_line,
            end_line,
            max_mutants,
        )
    }

    /// Hunk-filtered variant restricting AST mutant candidates to `allowed_lines`.
    #[allow(dead_code)]
    pub(crate) fn collect_mutants_for_target_with_hunk_lines(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
        allowed_lines: Option<&HashSet<usize>>,
    ) -> Vec<MutantSpec> {
        collect_mutants_for_target_with_lines(
            source_code,
            rel_path,
            lang,
            start_line,
            end_line,
            max_mutants,
            allowed_lines,
        )
    }

    /// Hunk-filtered variant with critical-operator priority ordering (`ROR -> LCR -> Return -> SBR -> AOR -> UOI`).
    #[allow(clippy::too_many_arguments, dead_code)]
    pub(crate) fn collect_mutants_for_target_prioritized(
        source_code: &str,
        rel_path: Option<&str>,
        lang: Option<&str>,
        start_line: usize,
        end_line: usize,
        max_mutants: usize,
        allowed_lines: Option<&HashSet<usize>>,
        prioritize_critical: bool,
    ) -> Vec<MutantSpec> {
        collect_mutants_for_target_prioritized(
            source_code,
            rel_path,
            lang,
            start_line,
            end_line,
            max_mutants,
            allowed_lines,
            prioritize_critical,
        )
    }

    pub fn evaluate_mutations(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> MutationGateResult {
        Self::evaluate_mutations_internal(
            repo_path,
            target_id,
            source_file,
            test_target,
            max_mutants,
            pytest_args,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_mutations_internal(
        repo_path: &Path,
        target_id: &str,
        source_file: &str,
        test_target: &str,
        max_mutants: usize,
        pytest_args: Option<&str>,
        baseline_ms_opt: Option<u64>,
    ) -> MutationGateResult {
        evaluate_mutations_with_sandbox(EvalMutationsArgs {
            repo_path,
            target_id,
            source_file,
            test_target,
            max_mutants,
            pytest_args,
            baseline_ms_opt,
            shared_sandbox: None,
            rust_sandbox_warmed: false,
            entry_trap_passed: true,
            read_only: false,
            jobs_override: None,
            allow_rust_schemata: true,
            allowed_lines: None,
            enable_witness: false,
            shared_worker_pool: None,
            trust_repo_config: false,
            prioritize_critical: false,
            config_override: None,
        })
    }

    pub fn verify_proof(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
    ) -> VerifyProofResult {
        Self::verify_proof_with_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof_with_read_only(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        read_only: bool,
    ) -> VerifyProofResult {
        Self::verify_proof_with_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            read_only,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof_with_options(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        read_only: bool,
        jobs_override: Option<usize>,
    ) -> VerifyProofResult {
        Self::verify_proof_with_trust(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            read_only,
            jobs_override,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_proof_with_trust(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        read_only: bool,
        jobs_override: Option<usize>,
        trust_repo_config: bool,
    ) -> VerifyProofResult {
        Self::verify_proof_with_verify_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            VerifyProofOptions {
                read_only,
                jobs_override,
                trust_repo_config,
                enable_witness: mutation_check,
                ..VerifyProofOptions::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_proof_with_verify_options(
        repo_path: &Path,
        target_id: &str,
        test_target: &str,
        source_file: Option<&str>,
        mutation_check: bool,
        max_mutants: usize,
        pytest_args: Option<&str>,
        opts: VerifyProofOptions<'_>,
    ) -> VerifyProofResult {
        verify_proof_with_verify_options(
            repo_path,
            target_id,
            test_target,
            source_file,
            mutation_check,
            max_mutants,
            pytest_args,
            opts,
        )
    }

    pub fn with_verdict_round(mut result: VerifyProofResult, round: usize) -> VerifyProofResult {
        result.consolidated_verdict = Some(build_verify_proof_consolidated_verdict(&result, round));
        result
    }

    pub fn select_go_gomaxprocs_and_race(
        go_test_src: &str,
        extra_args: Option<&str>,
    ) -> (&'static str, bool) {
        select_go_gomaxprocs_and_race(go_test_src, extra_args)
    }

    pub fn is_go_race_cgo_unavailable_error(output: &str) -> bool {
        is_go_race_cgo_unavailable_error(output)
    }
}

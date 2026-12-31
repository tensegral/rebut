//! Core-4 `trait LanguageRunner` contract, structured runner request/response types,
//! and Open JSON Runner Protocol v1 status taxonomy.

use crate::analyzers::mutation::process::SPAWN_ERROR_EXIT_CODE;
use crate::analyzers::mutation::sandbox::MutationSandbox;
use crate::foundation::config::RunnersConfig;
use std::path::Path;

/// Minimum Cargo compile warmup timeout (300s) for cold dependency builds in external `mut_target`.
pub(crate) const MIN_CARGO_WARMUP_TIMEOUT_MS: u64 = 300_000;

/// Re-exported for runner/eval callers so leaves stay within `MAX_LEAF_FAN_OUT = 6`.
pub(crate) const RUNNER_SPAWN_ERROR_EXIT_CODE: i32 = SPAWN_ERROR_EXIT_CODE;

/// Execution phase for a test runner invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunnerPhase {
    Baseline,
    Probe,
    Mutant,
    ParallelMutant,
}

impl RunnerPhase {
    pub(crate) fn is_mutation_or_probe(self) -> bool {
        matches!(self, Self::Probe | Self::Mutant | Self::ParallelMutant)
    }

    pub(crate) fn is_parallel_worker(self) -> bool {
        matches!(self, Self::ParallelMutant)
    }

    pub(crate) fn protocol_phase_name(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Probe => "probe",
            Self::Mutant | Self::ParallelMutant => "mutant",
        }
    }
}

/// Structured outcome reported by an Open JSON Runner Protocol v1 adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolStatus {
    Passed,
    Failed,
    CompileError,
    InfraError,
}

/// Structured input passed to every `LanguageRunner` implementation.
pub(crate) struct RunnerRequest<'a> {
    pub run_root: &'a Path,
    pub config_root: &'a Path,
    pub test_target: &'a str,
    pub safe_file_rel: &'a str,
    pub selector_part: &'a str,
    pub target_file: Option<&'a str>,
    pub target_symbol: Option<&'a str>,
    pub mutant_id: Option<usize>,
    pub extra_args: Option<&'a str>,
    pub runners_cfg: &'a RunnersConfig,
    pub timeout_override_ms: Option<u64>,
    pub phase: RunnerPhase,
    pub sandbox: Option<&'a MutationSandbox>,
}

impl<'a> RunnerRequest<'a> {
    pub(crate) fn timeout_for(&self, default_ms: u64) -> u64 {
        self.timeout_override_ms.unwrap_or_else(|| {
            default_ms.clamp(
                self.runners_cfg.min_timeout_ms,
                self.runners_cfg.max_timeout_ms,
            )
        })
    }
}

/// Structured execution outcome returned by every `LanguageRunner` implementation.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct RunnerExecResult {
    pub passed: bool,
    pub exit_code: i32,
    pub output: String,
    pub protocol_status: Option<ProtocolStatus>,
    pub tests_executed: Option<usize>,
    pub duration_ms: Option<u64>,
}

impl RunnerExecResult {
    pub(crate) fn from_native((passed, exit_code, output): (bool, i32, String)) -> Self {
        Self {
            passed,
            exit_code,
            output,
            protocol_status: None,
            tests_executed: None,
            duration_ms: None,
        }
    }

    pub(crate) fn into_tuple(self) -> (bool, i32, String) {
        (self.passed, self.exit_code, self.output)
    }
}

/// Uniform trait implemented by all Core-4 native runners (`PythonRunner`, `JsTsRunner`,
/// `RustRunner`, `GoRunner`) and `JsonProtocolRunner` (Open JSON Runner Protocol v1).
pub(crate) trait LanguageRunner {
    #[allow(dead_code)]
    fn name(&self) -> &'static str;
    fn supports_ext(&self, ext: &str) -> bool;
    fn run(&self, req: &RunnerRequest<'_>) -> RunnerExecResult;
}

/// Result of `run_batched_impact_tests`, distinguishing true single-process batched runs from
/// sequential per-file executions so callers never re-run already-isolated failures twice.
pub(crate) enum BatchedImpactOutcome {
    Batched {
        passed: bool,
        exit_code: i32,
        output: String,
    },
    Sequential(Vec<(String, bool, i32, String, u64)>),
}

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AuditStrictness {
    #[default]
    VerifyDefault,
    StrictOrRlvr,
}

fn default_protocol_timeout_secs() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolRunnerConfig {
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default = "default_protocol_timeout_secs")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UntrustedConfigAudit {
    pub blocked_custom_keys: Vec<String>,
    pub blocked_protocol_keys: Vec<String>,
    pub blocked_protocol_extensions: Vec<String>,
    pub blocked_env_keys: Vec<String>,
    pub forced_sandbox_on: bool,
}

impl UntrustedConfigAudit {
    pub fn has_blocks(&self) -> bool {
        !self.blocked_custom_keys.is_empty()
            || !self.blocked_protocol_keys.is_empty()
            || !self.blocked_env_keys.is_empty()
            || self.forced_sandbox_on
    }
}

/// Validates and normalizes `[runners.protocol.<name>]` entries fail-closed (`INVALID_REBUT_TOML`).
pub fn validate_protocol_runners(
    entries: BTreeMap<String, ProtocolRunnerConfig>,
) -> Result<BTreeMap<String, ProtocolRunnerConfig>, String> {
    let mut normalized = BTreeMap::new();
    let mut claimed_exts: HashMap<String, String> = HashMap::new();

    for (name, mut cfg) in entries {
        let trimmed_name = name.trim();
        let valid_name = !trimmed_name.is_empty()
            && name == trimmed_name
            && !normalized.contains_key(trimmed_name)
            && trimmed_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid_name {
            return Err(format!(
                "Invalid [runners.protocol.{:?}]: runner name must be unique non-empty ASCII alphanumeric/`_`/`-` without surrounding whitespace",
                name
            ));
        }
        if cfg.extensions.is_empty() {
            return Err(format!(
                "Invalid [runners.protocol.{}].extensions: must declare at least one file extension",
                trimmed_name
            ));
        }
        let mut norm_exts = Vec::with_capacity(cfg.extensions.len());
        let mut seen_local = HashSet::new();
        for ext_item in &cfg.extensions {
            let trimmed_ext = ext_item.trim();
            let with_dot = if trimmed_ext.starts_with('.') {
                trimmed_ext.to_ascii_lowercase()
            } else {
                format!(".{}", trimmed_ext.to_ascii_lowercase())
            };
            let tail = &with_dot[1..];
            let valid_ext = !tail.is_empty()
                && !with_dot.contains("..")
                && tail
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+');
            if !valid_ext {
                return Err(format!(
                    "Invalid [runners.protocol.{}].extensions entry {:?}: expected plain file extension like \".java\"",
                    trimmed_name, ext_item
                ));
            }
            if let Some(prev_owner) = claimed_exts.get(&with_dot)
                && prev_owner != trimmed_name
            {
                return Err(format!(
                    "Duplicate extension {:?} claimed by both [runners.protocol.{}] and [runners.protocol.{}]",
                    with_dot, prev_owner, trimmed_name
                ));
            }
            if seen_local.insert(with_dot.clone()) {
                claimed_exts.insert(with_dot.clone(), trimmed_name.to_string());
                norm_exts.push(with_dot);
            }
        }
        if cfg.command.is_empty()
            || cfg.command[0].trim().is_empty()
            || cfg.command[0] != cfg.command[0].trim()
        {
            return Err(format!(
                "Invalid [runners.protocol.{}].command: must contain a non-empty executable without leading/trailing whitespace",
                trimmed_name
            ));
        }
        for arg in &cfg.command {
            if arg.bytes().any(|b| b < 0x20 || b == 0x7F) {
                return Err(format!(
                    "Invalid [runners.protocol.{}].command: ASCII control characters are forbidden",
                    trimmed_name
                ));
            }
            if arg
                .split(['/', '\\'])
                .any(|seg| seg == ".." || seg.ends_with("=.."))
            {
                return Err(format!(
                    "Invalid [runners.protocol.{}].command: parent-directory traversal (`..`) is forbidden in {:?}",
                    trimmed_name, arg
                ));
            }
        }
        if cfg.timeout_secs == 0 || cfg.timeout_secs > 3600 {
            return Err(format!(
                "Invalid [runners.protocol.{}].timeout_secs {}: expected 1..=3600",
                trimmed_name, cfg.timeout_secs
            ));
        }
        cfg.extensions = norm_exts;
        normalized.insert(trimmed_name.to_string(), cfg);
    }

    Ok(normalized)
}

#[derive(Debug, Clone)]
pub struct ParsedFileSummary {
    pub rel_path: String,
    pub language: String,
    pub imports: Vec<String>,
    pub classes: Vec<String>,
    pub class_signatures: HashMap<String, String>,
    pub class_uses: HashMap<String, Vec<String>>,
    pub functions: Vec<FunctionSpan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub node_type: String,
    pub name: String,
    pub kind: String,
    pub is_project_defined: bool,
    pub defined_in: Option<String>,
    pub module: Option<String>,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub src: String,
    pub dst: String,
    pub relation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSpan {
    pub function_id: String,
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub signature: String,
    pub docstring: String,
    pub source: String,
    pub language: String,
    pub calls: Vec<String>,
    pub uses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpecSnippet {
    pub source: String,
    pub location: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvKeyUsage {
    pub key: String,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigAuditReport {
    pub env_example_files: Vec<String>,
    pub referenced_env_keys: Vec<EnvKeyUsage>,
    pub declared_env_example_keys: Vec<String>,
    pub missing_env_example_keys: Vec<String>,
}

/// 5-Channel Zero-Leak Maker–Checker context returned by `rebut blind` / MCP `rebut_blind`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlindContext {
    pub status: String,
    pub blind_mode: bool,
    pub target_id: String,
    pub language: String,
    pub source_file: String,
    pub module_path: String,
    pub signature: String,
    pub docstring: String,
    pub source_code: String,
    pub imports: Vec<String>,
    pub functions: Vec<String>,
    #[serde(default)]
    pub function_names: Vec<String>,
    pub callers: Vec<String>,
    pub callees: Vec<String>,
    pub suggested_test_file: String,
    pub existing_test_file_exists: bool,
    pub existing_test_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_source: Option<String>,
    #[serde(default)]
    pub discovered_specs: Vec<SpecSnippet>,
    #[serde(default)]
    pub inferred_invariants: Vec<String>,
    #[serde(default)]
    pub registered_test_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeViolation {
    pub rule_id: String,
    pub severity: String,
    pub file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub line: Option<usize>,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeCheckReport {
    pub status: String,
    pub passed: bool,
    pub risk_tier: String,
    #[serde(default)]
    pub checked_files: Vec<String>,
    #[serde(default)]
    pub violations: Vec<CodeViolation>,
    #[serde(default)]
    pub unverified_business_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MutantSpec {
    pub mutant_id: usize,
    pub persona: String,
    pub line: usize,
    pub mutation: String,
    pub original_line: String,
    pub mutated_line: String,
    pub mutated_source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CounterexampleWitness {
    /// "runtime_counterexample" (Tier A Core-4: Python/JS/TS/Go/Rust) | "boundary_gap_hint" (Tier B fallback)
    pub kind: String,
    pub inputs_repr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutant_outcome: Option<String>,
    pub hint: String,
}

impl CounterexampleWitness {
    /// Formats a compact, <= 120-char actionable string for ConsolidatedVerdict items.
    pub fn to_compact_action(&self, line: usize) -> String {
        let raw_text = if self.kind == "runtime_counterexample" {
            let head = self.head_outcome.as_deref().unwrap_or("?");
            let mut_out = self.mutant_outcome.as_deref().unwrap_or("?");
            format!(
                "L{}: {} => head={} vs mut={}. Check spec & add test.",
                line, self.inputs_repr, head, mut_out
            )
        } else {
            format!("L{}: {}", line, self.hint)
        };
        if raw_text.chars().count() <= 120 {
            raw_text
        } else {
            let truncated: String = raw_text.chars().take(117).collect();
            format!("{}...", truncated)
        }
    }
}

fn is_false_flag(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImpactTestRun {
    pub test_file: String,
    pub caller_module: String,
    pub hop_distance: usize,
    pub passed: bool,
    pub inconclusive: bool,
    #[serde(default, skip_serializing_if = "is_false_flag")]
    pub preexisting_failure: bool,
    pub exit_code: i32,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_snippet: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutantEvalDetail {
    pub mutant_id: usize,
    pub persona: String,
    pub line: usize,
    pub mutation: String,
    pub original_code: String,
    pub mutated_code: String,
    pub status: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterexample_witness: Option<CounterexampleWitness>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CausalReflexionReport {
    pub target_id: String,
    pub failure_mode: String,
    pub root_cause: String,
    pub actionable_directive: String,
    pub reflexion_prompt: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutationGateResult {
    pub status: String,
    pub mutation_gate_status: String,
    pub mutants_total: usize,
    pub mutants_killed: usize,
    pub mutants_survived: usize,
    #[serde(default)]
    pub mutation_score: Option<f64>,
    pub proof_grade: String,
    pub message: String,
    pub details: Vec<MutantEvalDetail>,
    pub causal_reflexion: Option<CausalReflexionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t0_budget_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerdictItem {
    pub code: String,
    pub severity: String,
    pub location: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsolidatedVerdict {
    pub verdict: String,
    pub round: usize,
    pub max_rounds: usize,
    pub escalate_to_human: bool,
    pub blocking_count: usize,
    pub warning_count: usize,
    pub items: Vec<VerdictItem>,
    #[serde(default)]
    pub truncated_items: usize,
    pub estimated_tokens: usize,
}

impl ConsolidatedVerdict {
    /// Builds a strictly bounded (`<= 300` estimated tokens, `<= 12` items, `action <= 120` chars)
    /// `ConsolidatedVerdict` with 3 states (`APPROVE` | `REJECT` | `ERROR`).
    pub fn build(
        verdict: &str,
        round: usize,
        max_rounds: usize,
        blocking_count: usize,
        warning_count: usize,
        raw_items: Vec<VerdictItem>,
    ) -> Self {
        let norm_round = round.max(1);
        let norm_max = max_rounds.max(1);
        let escalate = verdict != "APPROVE" && norm_round >= norm_max;

        let mut kept: Vec<VerdictItem> = Vec::new();
        let mut truncated = 0usize;

        let mut out = Self {
            verdict: verdict.to_string(),
            round: norm_round,
            max_rounds: norm_max,
            escalate_to_human: escalate,
            blocking_count,
            warning_count,
            items: Vec::new(),
            truncated_items: 0,
            estimated_tokens: 0,
        };

        for mut item in raw_items {
            if kept.len() >= 12 {
                truncated += 1;
                continue;
            }
            if item.action.chars().count() > 120 {
                let mut trimmed: String = item.action.chars().take(117).collect();
                trimmed.push_str("...");
                item.action = trimmed;
            }
            kept.push(item);
            out.items = kept.clone();
            out.truncated_items = truncated;
            let est = super::text::estimate_tokens(
                &serde_json::to_string(&out).unwrap_or_default(),
            );
            if est > 280 && kept.len() > 1 {
                kept.pop();
                truncated += 1;
            }
        }

        out.items = kept;
        out.truncated_items = truncated;
        out.estimated_tokens = super::text::estimate_tokens(
            &serde_json::to_string(&out).unwrap_or_default(),
        );
        while out.estimated_tokens > 300 && !out.items.is_empty() {
            out.items.pop();
            out.truncated_items += 1;
            out.estimated_tokens = super::text::estimate_tokens(
                &serde_json::to_string(&out).unwrap_or_default(),
            );
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyProofResult {
    pub status: String,
    pub track: String,
    pub proof_status: String,
    pub proof_grade: String,
    pub target_id: String,
    pub test_target: String,
    pub pytest_passed: bool,
    pub pytest_returncode: i32,
    pub message: String,
    pub covered_fraction: f64,
    pub covered_lines: Vec<usize>,
    pub covered_line_count: usize,
    pub function_line_count: usize,
    pub mutation_proof: Option<MutationGateResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consolidated_verdict: Option<ConsolidatedVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t0_budget_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedTestFn {
    pub name: String,
    pub test_fn_sha256: String,
    pub line_start: usize,
    pub line_end: usize,
    #[serde(default)]
    pub has_assertions: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_ast_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TestProofBinding {
    pub target_id: String,
    pub source_file: String,
    pub symbol_id: String,
    pub test_file: String,
    #[serde(default)]
    pub verified_test_functions: Vec<VerifiedTestFn>,
    pub proof_grade: String,
    pub mutants_killed: usize,
    pub mutants_total: usize,
    #[serde(default)]
    pub mutation_score: Option<f64>,
    pub ast_sha256: String,
    pub test_file_sha256: String,
    pub verified_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage_note: Option<String>,
    #[serde(default)]
    pub run_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_gate_status: Option<String>,
}

/// Minimum mutation kill ratio required for a `SILVER` proof to qualify.
pub const MIN_QUALIFYING_SILVER_SCORE: f64 = 0.80;

/// Canonical proof-qualification rule shared across all governance and verification gates.
///
/// - `TITANIUM` => `true`
/// - `SILVER` => `true` iff `mutation_score >= Some(0.80)` (no `run_count >= 2` bypass)
/// - `NO_MUTANTS` => `true` iff `!risk_tier.eq_ignore_ascii_case("HIGH")` && `has_real_assertions` && `entry_trap_passed`
/// - `INCONCLUSIVE`, `BRONZE`, `NONE`, `FAILED`, `UNVERIFIED`, etc. => `false`
pub fn is_proof_qualifying(
    proof_grade: &str,
    mutation_score: Option<f64>,
    risk_tier: &str,
    has_real_assertions: bool,
    entry_trap_passed: bool,
) -> bool {
    match proof_grade.trim().to_ascii_uppercase().as_str() {
        "TITANIUM" => true,
        "SILVER" => mutation_score.is_some_and(|s| s >= MIN_QUALIFYING_SILVER_SCORE),
        "NO_MUTANTS" => {
            !risk_tier.trim().eq_ignore_ascii_case("HIGH")
                && has_real_assertions
                && entry_trap_passed
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorIssue {
    pub code: String,
    pub severity: String,
    pub target: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_fix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvent {
    pub timestamp_utc: String,
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

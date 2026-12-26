use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
pub struct UnverifiedLiteral {
    pub line: usize,
    pub literal: String,
    pub code_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiblingGuardHint {
    pub guard_pattern: String,
    pub observed_in_siblings: Vec<String>,
    pub suggested_probe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrationSliceHint {
    pub entry_callers: Vec<String>,
    pub internal_callees: Vec<String>,
    pub io_boundaries_detected: Vec<String>,
    pub directive: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConcurrencyRiskHint {
    pub signals: Vec<String>,
    pub recommended_harness: String,
    pub runner_flag_hint: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetContext {
    pub status: String,
    pub track: String,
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
    pub repo_memory: Option<String>,
    pub graph_rag_prompt: Option<String>,
    pub pinned_lessons: Vec<LessonEntry>,
    #[serde(default)]
    pub blind_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_source: Option<String>,
    #[serde(default)]
    pub discovered_specs: Vec<SpecSnippet>,
    #[serde(default)]
    pub inferred_invariants: Vec<String>,
    #[serde(default)]
    pub missing_sibling_guards: Vec<SiblingGuardHint>,
    #[serde(default)]
    pub unverified_literals: Vec<UnverifiedLiteral>,
    #[serde(default)]
    pub integration_slice: Option<IntegrationSliceHint>,
    #[serde(default)]
    pub concurrency_risk: Option<ConcurrencyRiskHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_audit: Option<ConfigAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_spec: Option<FunctionSpecContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relevant_skills: Vec<SkillMatchEntry>,
    #[serde(default)]
    pub registered_test_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleSpecHeader {
    pub module_path: String,
    pub domain: String,
    pub types_and_imports: String,
    pub module_invariants: String,
    #[serde(default)]
    pub env_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionSpecContract {
    pub symbol: String,
    pub signature: String,
    pub intent: String,
    #[serde(default)]
    pub inputs: Vec<String>,
    pub returns: String,
    pub raises: String,
    #[serde(default)]
    pub guards: Vec<String>,
    #[serde(default)]
    pub constants: Vec<String>,
    pub side_effects_and_invariants: String,
    #[serde(default)]
    pub canonical_cases: Vec<String>,
    #[serde(default)]
    pub is_legacy_unverified: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedModuleSpec {
    pub spec_file: String,
    pub source_file: String,
    pub header: ModuleSpecHeader,
    #[serde(default)]
    pub functions: Vec<FunctionSpecContract>,
    #[serde(default)]
    pub validation_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpecSnapshot {
    pub snapshot_id: String,
    pub rev: usize,
    pub symbol_id: String,
    pub source_file: String,
    pub spec_sha256: String,
    #[serde(default)]
    pub ast_sha256: Option<String>,
    pub timestamp_utc: String,
    #[serde(default)]
    pub git_head: Option<String>,
    pub verification_state: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_from: Option<String>,
    pub contract: FunctionSpecContract,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillNodeInfo {
    pub skill_id: String,
    pub name: String,
    pub description: String,
    pub source_path: String,
    pub kind: String,
    #[serde(default)]
    pub inferred_imports: Vec<String>,
    #[serde(default)]
    pub inferred_signals: Vec<String>,
    pub token_estimate: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applies_to: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillMatchEntry {
    pub skill_id: String,
    pub name: String,
    pub description: String,
    pub source_path: String,
    pub binding_state: String,
    pub scope: String,
    #[serde(default)]
    pub matched_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionSkillMap {
    pub symbol: String,
    pub signature: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default)]
    pub bound_skills: Vec<SkillMatchEntry>,
    #[serde(default)]
    pub suggested_skills: Vec<SkillMatchEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileSkillInspection {
    pub status: String,
    pub target_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_symbol: Option<String>,
    #[serde(default)]
    pub file_bound_skills: Vec<SkillMatchEntry>,
    #[serde(default)]
    pub file_suggested_skills: Vec<SkillMatchEntry>,
    #[serde(default)]
    pub functions: Vec<FunctionSkillMap>,
    #[serde(default)]
    pub all_skills_summary: Vec<SkillNodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillShowResult {
    pub status: String,
    pub skill_id: String,
    pub name: String,
    pub description: String,
    pub source_path: String,
    pub kind: String,
    pub full_markdown: String,
    #[serde(default)]
    pub companion_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiblingArchetype {
    #[serde(default)]
    pub sample_functions: Vec<String>,
    #[serde(default)]
    pub common_return_style: Option<String>,
    #[serde(default)]
    pub common_guards: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpecLockEntry {
    pub source_file: String,
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub locked_signature: Option<String>,
    #[serde(default)]
    pub locked_constants: Vec<String>,
    #[serde(default)]
    pub locked_guards: Vec<String>,
    #[serde(default)]
    pub spec_sha256: Option<String>,
    pub locked_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeBlueprint {
    pub status: String,
    pub target_file: String,
    #[serde(default)]
    pub target_symbol: Option<String>,
    pub intent: String,
    pub risk_tier: String,
    pub spec_file: String,
    pub spec_exists: bool,
    #[serde(default)]
    pub structured_specs: Vec<FunctionSpecContract>,
    #[serde(default)]
    pub discovered_specs: Vec<SpecSnippet>,
    pub skill_map: FileSkillInspection,
    pub sibling_archetype: SiblingArchetype,
    #[serde(default)]
    pub applicable_layer_rules: Vec<String>,
    #[serde(default)]
    pub allowed_env_keys: Vec<String>,
    pub spec_lock_recorded: bool,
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
pub struct AttendedNode {
    pub symbol: String,
    pub node_type: String,
    pub attention_score: f64,
    pub hop_distance: usize,
    pub relation: String,
    pub path: String,
    pub semantic_rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubgraphAttentionResult {
    pub target_id: String,
    pub target_label: String,
    pub hops: usize,
    pub mode: String,
    pub engine: String,
    pub total_subgraph_nodes: usize,
    pub attended_nodes: Vec<AttendedNode>,
    pub prompt_block: String,
    pub ascii_tree: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactDependent {
    pub symbol: String,
    pub node_type: String,
    pub score: f64,
    pub relation: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactPredictionResult {
    pub status: String,
    pub project: String,
    pub target: String,
    pub target_type: String,
    pub mode: String,
    pub direct_impact_count: usize,
    pub direct_dependents: Vec<ImpactDependent>,
    pub latent_risk_candidates: Vec<ImpactDependent>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageEngineer {
    pub rank: usize,
    pub developer: String,
    pub final_score: f64,
    pub git_score: f64,
    pub sem_score: f64,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageFile {
    pub rank: usize,
    pub file: String,
    pub relevance: f64,
    pub semantic_score: f64,
    pub lexical_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageResult {
    pub status: String,
    pub project: String,
    pub query: String,
    pub top_engineers: Vec<TriageEngineer>,
    pub related_files: Vec<TriageFile>,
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
    /// "runtime_counterexample" (Tier A Python) | "boundary_gap_hint" (Tier B Polyglot/Stateful)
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
        let raw = if self.kind == "runtime_counterexample" {
            let head = self.head_outcome.as_deref().unwrap_or("?");
            let mut_out = self.mutant_outcome.as_deref().unwrap_or("?");
            format!(
                "L{}: {} => head={} vs mut={}. Check spec & add test.",
                line, self.inputs_repr, head, mut_out
            )
        } else {
            format!("L{}: {}", line, self.hint)
        };
        if raw.chars().count() <= 120 {
            raw
        } else {
            let truncated: String = raw.chars().take(117).collect();
            format!("{}...", truncated)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImpactTestRun {
    pub test_file: String,
    pub caller_module: String,
    pub hop_distance: usize,
    pub passed: bool,
    pub inconclusive: bool,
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
            let est = crate::config::estimate_tokens(
                &serde_json::to_string(&out).unwrap_or_default(),
            );
            if est > 280 && kept.len() > 1 {
                kept.pop();
                truncated += 1;
            }
        }

        out.items = kept;
        out.truncated_items = truncated;
        out.estimated_tokens = crate::config::estimate_tokens(
            &serde_json::to_string(&out).unwrap_or_default(),
        );
        // Hard final safety guard guaranteeing <= 300 tokens even with long single location strings
        while out.estimated_tokens > 300 && !out.items.is_empty() {
            out.items.pop();
            out.truncated_items += 1;
            out.estimated_tokens = crate::config::estimate_tokens(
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArenaRoundResult {
    pub target_id: String,
    pub test_target: String,
    pub round: usize,
    pub max_rounds: usize,
    pub stop_condition: String,
    pub is_titanium: bool,
    pub proof_grade: String,
    #[serde(default)]
    pub mutation_score: Option<f64>,
    pub message: String,
    pub reflexion_prompt: Option<String>,
    pub red_swarm_summary: HashMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LessonEntry {
    pub id: String,
    pub target_id: String,
    pub lesson: String,
    pub failure_mode: String,
    pub mutant_desc: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ast_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxiomEntry {
    pub id: String,
    pub failure_mode: String,
    pub axiom: String,
    pub lesson_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evolved_skill_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SleepConsolidationResult {
    pub status: String,
    pub consolidated_lessons: usize,
    pub axioms_count: usize,
    pub axioms_file: String,
    pub message: String,
    #[serde(default)]
    pub evolved_skills: Vec<String>,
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

/// Returns `true` when a `SpecSnapshot.verification_state` represents a sealed proof state.
pub fn is_verified_snapshot_state(state: &str) -> bool {
    matches!(
        state,
        "TITANIUM_VERIFIED" | "SILVER_VERIFIED" | "NO_MUTANTS_VERIFIED"
    )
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
pub struct DoctorReport {
    pub status: String,
    pub error_count: usize,
    pub warning_count: usize,
    pub fixed_count: usize,
    #[serde(default)]
    pub issues: Vec<DoctorIssue>,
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

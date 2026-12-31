use super::diag;
use super::fs_util::{
    FileLockGuard, atomic_write_locked, read_bounded_source_file, rebut_dot_dir, rebut_state_dir,
    sanitize_repo_relative_path,
};
use super::text::{
    glob_matches, is_non_code_or_doc_path, is_test_file_path, normalize_rel_path, sha256_hex,
};
use super::ts_lang::detect_language_for_ext;
use super::types::validate_protocol_runners;
pub use super::types::{ProtocolRunnerConfig, UntrustedConfigAudit};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerRule {
    pub name: String,
    #[serde(default)]
    pub globs: Vec<String>,
    #[serde(default)]
    pub forbid_imports: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

fn default_state_mode() -> String {
    "local".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectConfig {
    #[serde(default = "default_state_mode")]
    pub state_mode: String,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            state_mode: default_state_mode(),
        }
    }
}

fn default_gate_mode() -> String {
    "gradual".to_string()
}

fn default_true() -> bool {
    true
}

fn default_timeout_multiplier() -> u64 {
    4
}

fn default_min_timeout_ms() -> u64 {
    10_000
}

fn default_max_timeout_ms() -> u64 {
    120_000
}

fn default_fast_baseline_ms() -> u64 {
    3_000
}

fn default_slow_baseline_skip_ms() -> u64 {
    15_000
}

fn default_runner_jobs() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4))
        .unwrap_or(2)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GateConfig {
    #[serde(default = "default_gate_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub enforce_on_stop: bool,
    #[serde(default = "default_true")]
    pub forbid_ai_shortcuts: bool,
    #[serde(default)]
    pub high_risk_paths: Vec<String>,
    #[serde(default)]
    pub min_gradual_kill_rate: f64,
    #[serde(default = "default_true")]
    pub skip_io_bound: bool,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            mode: default_gate_mode(),
            enforce_on_stop: true,
            forbid_ai_shortcuts: true,
            high_risk_paths: vec![
                "src/auth/**".to_string(),
                "src/billing/**".to_string(),
                "src/payment/**".to_string(),
                "src/ledger/**".to_string(),
                "src/security/**".to_string(),
            ],
            min_gradual_kill_rate: 0.0,
            skip_io_bound: true,
        }
    }
}

/// Returns `true` when the host operator explicitly opted into trusting repository `rebut.toml`
/// `[runners.custom]`, `[runners.protocol.*]`, `[runners].sandbox_env_allowlist`, and `sandbox = false` via `REBUT_TRUST_REPO_CONFIG=1|true|yes`.
pub fn env_trusts_repo_config() -> bool {
    std::env::var("REBUT_TRUST_REPO_CONFIG")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        })
        .unwrap_or(false)
}

/// Returns `true` if `rel_path` matches any configured `[gate].high_risk_paths` glob.
pub fn is_high_risk_path(cfg: &RebutConfig, rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() {
        return false;
    }
    cfg.gate
        .high_risk_paths
        .iter()
        .any(|pat| glob_matches(pat, &norm))
}

/// Pure Layer-0 risk tier classifier (`LOW` | `MEDIUM` | `HIGH`) using an already-loaded config.
pub fn assess_file_risk_tier_with_config(
    cfg: &RebutConfig,
    rel_file: &str,
    content_opt: Option<&str>,
    caller_count_hint: usize,
) -> String {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() || is_non_code_or_doc_path(&norm) || is_test_file_path(&norm) {
        return "LOW".to_string();
    }
    if is_high_risk_path(cfg, &norm) || caller_count_hint >= 3 {
        return "HIGH".to_string();
    }
    let ext = Path::new(&norm)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if detect_language_for_ext(ext).is_none() {
        return "LOW".to_string();
    }
    let Some(content) = content_opt else {
        return "MEDIUM".to_string();
    };
    let non_empty_lines = content.lines().filter(|l| !l.trim().is_empty()).count();
    let has_any_branch_token = content.contains("if ")
        || content.contains("if(")
        || content.contains("match ")
        || content.contains("switch ")
        || content.contains("raise ")
        || content.contains("throw ")
        || content.contains("return Err");
    if (non_empty_lines >= 4 && has_any_branch_token)
        || caller_count_hint >= 1
        || non_empty_lines >= 10
    {
        "MEDIUM".to_string()
    } else {
        "LOW".to_string()
    }
}

/// Computes `LOW` | `MEDIUM` | `HIGH` risk tier for a source file in `repo_path`.
pub fn assess_file_risk_tier(
    repo_path: &Path,
    rel_file: &str,
    content_override: Option<&str>,
    caller_count_hint: usize,
) -> String {
    let norm = normalize_rel_path(rel_file);
    if norm.is_empty() || is_non_code_or_doc_path(&norm) {
        return "LOW".to_string();
    }
    let cfg = RebutConfig::load(repo_path);
    let owned_content;
    let content = if let Some(ov) = content_override {
        Some(ov)
    } else if let Some(safe) = sanitize_repo_relative_path(repo_path, &norm)
        && let Some(disk) = read_bounded_source_file(&repo_path.join(safe))
    {
        owned_content = disk;
        Some(owned_content.as_str())
    } else {
        None
    };
    assess_file_risk_tier_with_config(&cfg, &norm, content, caller_count_hint)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunnersConfig {
    #[serde(default = "default_true")]
    pub sandbox: bool,
    #[serde(default = "default_true")]
    pub sandbox_baseline: bool,
    #[serde(default)]
    pub sandbox_env_allowlist: Vec<String>,
    #[serde(default = "default_runner_jobs")]
    pub jobs: usize,
    #[serde(default = "default_timeout_multiplier")]
    pub timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    pub min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    #[serde(default = "default_fast_baseline_ms")]
    pub fast_baseline_ms: u64,
    #[serde(default = "default_slow_baseline_skip_ms")]
    pub slow_baseline_skip_ms: u64,
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
    #[serde(default)]
    pub protocol: BTreeMap<String, ProtocolRunnerConfig>,
    /// Runtime-only trust marker (NEVER deserialized from `rebut.toml` on disk!).
    #[serde(skip)]
    pub trust_repo_config: bool,
}

impl RunnersConfig {
    /// Applies single-point fail-closed trust policy to this `RunnersConfig`.
    pub fn apply_trust_policy(&mut self, trusted: bool) -> UntrustedConfigAudit {
        if trusted {
            self.trust_repo_config = true;
            return UntrustedConfigAudit::default();
        }
        self.trust_repo_config = false;
        let blocked_custom_keys: Vec<String> = self.custom.keys().cloned().collect();
        let blocked_protocol_keys: Vec<String> = self.protocol.keys().cloned().collect();
        let blocked_protocol_extensions: Vec<String> = self
            .protocol
            .values()
            .flat_map(|p| p.extensions.iter().cloned())
            .collect();
        let blocked_env_keys: Vec<String> = self.sandbox_env_allowlist.clone();
        let forced_sandbox_on = !self.sandbox || !self.sandbox_baseline;
        self.custom.clear();
        self.protocol.clear();
        self.sandbox_env_allowlist.clear();
        self.sandbox = true;
        self.sandbox_baseline = true;
        UntrustedConfigAudit {
            blocked_custom_keys,
            blocked_protocol_keys,
            blocked_protocol_extensions,
            blocked_env_keys,
            forced_sandbox_on,
        }
    }
}

impl Default for RunnersConfig {
    fn default() -> Self {
        Self {
            sandbox: true,
            sandbox_baseline: true,
            sandbox_env_allowlist: Vec::new(),
            jobs: default_runner_jobs(),
            timeout_multiplier: default_timeout_multiplier(),
            min_timeout_ms: default_min_timeout_ms(),
            max_timeout_ms: default_max_timeout_ms(),
            fast_baseline_ms: default_fast_baseline_ms(),
            slow_baseline_skip_ms: default_slow_baseline_skip_ms(),
            custom: BTreeMap::new(),
            protocol: BTreeMap::new(),
            trust_repo_config: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RebutConfig {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub gate: GateConfig,
    #[serde(default)]
    pub runners: RunnersConfig,
    #[serde(default)]
    pub architecture_layers: Vec<LayerRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default)]
    pub modified_files: Vec<String>,
    #[serde(default)]
    pub verified_targets: HashMap<String, String>,
}

pub fn normalize_agent_role(raw_str: &str) -> Option<String> {
    let norm = raw_str.trim().to_ascii_lowercase();
    if norm.is_empty() || matches!(norm.as_str(), "single" | "default" | "none") {
        None
    } else {
        Some(norm)
    }
}

pub fn current_agent_role() -> Option<String> {
    std::env::var("REBUT_AGENT_ROLE")
        .ok()
        .and_then(|s| normalize_agent_role(&s))
}

pub fn sanitize_seat_id(raw_str: &str) -> Option<String> {
    let sanitized: String = raw_str
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if sanitized.is_empty()
        || matches!(
            sanitized.to_ascii_lowercase().as_str(),
            "single" | "default" | "none"
        )
    {
        None
    } else {
        Some(sanitized)
    }
}

pub fn current_seat_id() -> Option<String> {
    if let Ok(raw_val) = std::env::var("REBUT_SEAT_ID")
        && let Some(seat) = sanitize_seat_id(&raw_val)
    {
        return Some(seat);
    }
    current_agent_role()
}

/// Anchors specs/test-graph directory strictly to `REBUT_STATE_DIR/specs` (when env override is
/// active) or `<repo>/docs/specs` — never redirectable via `rebut.toml` or `state_mode = "external"`.
pub fn rebut_specs_dir(repo_path: &Path, _cfg: &RebutConfig) -> PathBuf {
    if let Some(state_dir) = rebut_state_dir(repo_path) {
        state_dir.join("specs")
    } else {
        repo_path.join("docs").join("specs")
    }
}

pub fn read_specs_roots(repo_path: &Path, cfg: &RebutConfig) -> Vec<PathBuf> {
    let primary = rebut_specs_dir(repo_path, cfg);
    let mut roots = vec![primary.clone()];
    if rebut_state_dir(repo_path).is_some() {
        let fallback = repo_path.join("docs").join("specs");
        if fallback != primary {
            roots.push(fallback);
        }
    }
    roots
}

pub fn ensure_rebut_gitignore(repo_path: &Path) {
    if rebut_dot_dir(repo_path) != repo_path.join(".rebut") {
        return;
    }
    let rebut_dir = repo_path.join(".rebut");
    if let Err(e) = fs::create_dir_all(&rebut_dir) {
        diag::warn(
            "state",
            format!("Failed to create {}: {}", rebut_dir.display(), e),
        );
        return;
    }
    let gi_path = rebut_dir.join(".gitignore");
    if !gi_path.exists() {
        let content = concat!(
            "# Ephemeral local caches and session state (never commit)\n",
            "ast_index.json\n",
            "session_state.json\n",
            "session_state*.json\n",
            "graph.cache\n",
            "graph_cache.json\n",
            ".graph_cache.lock\n",
            "file_git_log_cache.json\n",
            ".file_git_log_cache.lock\n",
            "repo_mutation.lock\n",
            ".mutation.lock\n",
            "mut_target/\n",
        );
        if let Err(e) = atomic_write_locked(repo_path, ".gitignore.lock", &gi_path, content) {
            diag::warn("state", e);
        }
        return;
    }

    if let Ok(existing) = fs::read_to_string(&gi_path) {
        let existing_lines: HashSet<&str> = existing.lines().map(str::trim).collect();
        let required = [
            ".mutation.lock",
            "session_state*.json",
            "graph_cache.json",
            ".graph_cache.lock",
            "file_git_log_cache.json",
            ".file_git_log_cache.lock",
        ];
        let missing: Vec<&str> = required
            .into_iter()
            .filter(|entry| !existing_lines.contains(*entry))
            .collect();
        if !missing.is_empty() {
            let mut updated = existing;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            for entry in missing {
                updated.push_str(entry);
                updated.push('\n');
            }
            if let Err(e) = atomic_write_locked(repo_path, ".gitignore.lock", &gi_path, &updated) {
                diag::warn("state", e);
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawProjectToml {
    #[serde(default = "default_state_mode")]
    state_mode: String,
    #[serde(default)]
    max_skill_tokens: Option<toml::Value>,
    #[serde(default)]
    top_k_skills: Option<toml::Value>,
    #[serde(default, alias = "ColdWriteBounce")]
    cold_write_bounce: Option<toml::Value>,
    #[serde(default)]
    specs_dir: Option<toml::Value>,
}

impl Default for RawProjectToml {
    fn default() -> Self {
        Self {
            state_mode: default_state_mode(),
            max_skill_tokens: None,
            top_k_skills: None,
            cold_write_bounce: None,
            specs_dir: None,
        }
    }
}

fn is_zero_f64(v: &f64) -> bool {
    *v <= 0.0
}

fn default_high_risk_paths() -> Vec<String> {
    GateConfig::default().high_risk_paths
}

#[derive(Debug, Deserialize)]
struct RawGateToml {
    #[serde(default = "default_gate_mode")]
    mode: String,
    #[serde(default = "default_true")]
    enforce_on_stop: bool,
    #[serde(default = "default_true")]
    forbid_ai_shortcuts: bool,
    #[serde(default = "default_high_risk_paths")]
    high_risk_paths: Vec<String>,
    #[serde(default)]
    min_gradual_kill_rate: f64,
    #[serde(default = "default_true")]
    skip_io_bound: bool,
    #[serde(default)]
    spec_before_code: Option<toml::Value>,
}

impl Default for RawGateToml {
    fn default() -> Self {
        let d = GateConfig::default();
        Self {
            mode: d.mode,
            enforce_on_stop: d.enforce_on_stop,
            forbid_ai_shortcuts: d.forbid_ai_shortcuts,
            high_risk_paths: d.high_risk_paths,
            min_gradual_kill_rate: d.min_gradual_kill_rate,
            skip_io_bound: d.skip_io_bound,
            spec_before_code: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct RawRunnersToml {
    #[serde(default = "default_true")]
    sandbox: bool,
    #[serde(default = "default_true")]
    sandbox_baseline: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_env_allowlist: Vec<String>,
    #[serde(default = "default_runner_jobs")]
    jobs: usize,
    #[serde(default = "default_timeout_multiplier")]
    timeout_multiplier: u64,
    #[serde(default = "default_min_timeout_ms")]
    min_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    max_timeout_ms: u64,
    #[serde(default = "default_fast_baseline_ms")]
    fast_baseline_ms: u64,
    #[serde(default = "default_slow_baseline_skip_ms")]
    slow_baseline_skip_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    custom: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    protocol: BTreeMap<String, ProtocolRunnerConfig>,
}

impl Default for RawRunnersToml {
    fn default() -> Self {
        let d = RunnersConfig::default();
        Self {
            sandbox: d.sandbox,
            sandbox_baseline: d.sandbox_baseline,
            sandbox_env_allowlist: d.sandbox_env_allowlist,
            jobs: d.jobs,
            timeout_multiplier: d.timeout_multiplier,
            min_timeout_ms: d.min_timeout_ms,
            max_timeout_ms: d.max_timeout_ms,
            fast_baseline_ms: d.fast_baseline_ms,
            slow_baseline_skip_ms: d.slow_baseline_skip_ms,
            custom: d.custom,
            protocol: d.protocol,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawArchitectureToml {
    #[serde(default)]
    layers: Vec<LayerRule>,
}

#[derive(Debug, Default, Deserialize)]
struct RawRebutToml {
    #[serde(default)]
    project: RawProjectToml,
    #[serde(default)]
    gate: RawGateToml,
    #[serde(default)]
    runners: RawRunnersToml,
    #[serde(default)]
    architecture_layers: Vec<LayerRule>,
    #[serde(default)]
    architecture: Option<RawArchitectureToml>,
    #[serde(default)]
    skills: Option<toml::Value>,
    #[serde(default)]
    skill_bindings: Option<toml::Value>,
}

#[derive(Debug, Serialize)]
struct ModernProjectToml {
    state_mode: String,
}

#[derive(Debug, Serialize)]
struct ModernGateToml {
    mode: String,
    enforce_on_stop: bool,
    forbid_ai_shortcuts: bool,
    high_risk_paths: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_f64")]
    min_gradual_kill_rate: f64,
    skip_io_bound: bool,
}

#[derive(Debug, Serialize)]
struct ModernRebutToml {
    project: ModernProjectToml,
    gate: ModernGateToml,
    runners: RawRunnersToml,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    architecture_layers: Vec<LayerRule>,
}

static WARNED_TOML_ERRORS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();
static WARNED_DEPRECATED_KEYS: OnceLock<Mutex<HashSet<(PathBuf, String)>>> = OnceLock::new();

fn collect_deprecated_keys(parsed: &RawRebutToml) -> Vec<&'static str> {
    let mut keys = Vec::new();
    if parsed.project.max_skill_tokens.is_some() {
        keys.push("[project].max_skill_tokens");
    }
    if parsed.project.top_k_skills.is_some() {
        keys.push("[project].top_k_skills");
    }
    if parsed.project.cold_write_bounce.is_some() {
        keys.push("[project].cold_write_bounce");
    }
    if parsed.project.specs_dir.is_some() {
        keys.push("[project].specs_dir");
    }
    if parsed.gate.spec_before_code.is_some() {
        keys.push("[gate].spec_before_code");
    }
    if parsed
        .architecture
        .as_ref()
        .is_some_and(|a| !a.layers.is_empty())
    {
        keys.push("[[architecture.layers]]");
    }
    if parsed.skills.is_some() {
        keys.push("[skills]");
    }
    if parsed.skill_bindings.is_some() {
        keys.push("[skill_bindings]");
    }
    keys
}

fn deprecation_warning_text(key: &str) -> String {
    if key == "[[architecture.layers]]" {
        "Deprecated legacy rebut.toml table `[[architecture.layers]]` mapped to `[[architecture_layers]]`.".to_string()
    } else {
        format!("Deprecated legacy rebut.toml key `{}` is ignored.", key)
    }
}

fn warn_deprecated_keys_once(repo_path: Option<&Path>, keys: &[&'static str]) {
    if keys.is_empty() {
        return;
    }
    let Some(repo) = repo_path else {
        for key in keys {
            diag::warn("config", deprecation_warning_text(key));
        }
        return;
    };
    let canon = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    let cache = WARNED_DEPRECATED_KEYS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() >= 4096 {
        guard.clear();
    }
    for key in keys {
        if guard.insert((canon.clone(), (*key).to_string())) {
            diag::warn("config", deprecation_warning_text(key));
        }
    }
}

impl RebutConfig {
    fn from_raw_checked(parsed: RawRebutToml) -> Result<(Self, Vec<&'static str>), String> {
        let deprecated = collect_deprecated_keys(&parsed);
        let state_mode_norm = parsed.project.state_mode.trim().to_ascii_lowercase();
        let state_mode = match state_mode_norm.as_str() {
            "local" => "local".to_string(),
            "external" => "external".to_string(),
            _ => {
                return Err(format!(
                    "Invalid [project].state_mode {:?}: expected \"local\" or \"external\"",
                    parsed.project.state_mode
                ));
            }
        };
        let project = ProjectConfig { state_mode };

        let mode_norm = parsed.gate.mode.trim().to_ascii_lowercase();
        let mode = match mode_norm.as_str() {
            "strict" => "strict".to_string(),
            "gradual" => "gradual".to_string(),
            _ => {
                return Err(format!(
                    "Invalid [gate].mode {:?}: expected \"gradual\" or \"strict\"",
                    parsed.gate.mode
                ));
            }
        };
        let min_gradual_kill_rate = if parsed.gate.min_gradual_kill_rate.is_finite() {
            parsed.gate.min_gradual_kill_rate.clamp(0.0, 1.0)
        } else {
            return Err(format!(
                "Invalid [gate].min_gradual_kill_rate {:?}: expected finite float in 0.0..=1.0",
                parsed.gate.min_gradual_kill_rate
            ));
        };
        let gate = GateConfig {
            mode,
            enforce_on_stop: parsed.gate.enforce_on_stop,
            forbid_ai_shortcuts: parsed.gate.forbid_ai_shortcuts,
            high_risk_paths: parsed.gate.high_risk_paths,
            min_gradual_kill_rate,
            skip_io_bound: parsed.gate.skip_io_bound,
        };

        let min_t = parsed.runners.min_timeout_ms.max(1_000);
        let max_t = parsed.runners.max_timeout_ms.max(min_t);
        if parsed.runners.fast_baseline_ms == 0 {
            return Err("Invalid [runners].fast_baseline_ms 0: expected >= 1".to_string());
        }
        if parsed.runners.slow_baseline_skip_ms < parsed.runners.fast_baseline_ms {
            return Err(format!(
                "Invalid [runners].slow_baseline_skip_ms {}: must be >= fast_baseline_ms ({})",
                parsed.runners.slow_baseline_skip_ms, parsed.runners.fast_baseline_ms
            ));
        }
        let protocol = validate_protocol_runners(parsed.runners.protocol)?;
        let sandbox_env_allowlist: Vec<String> = parsed
            .runners
            .sandbox_env_allowlist
            .into_iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        let runners = RunnersConfig {
            sandbox: parsed.runners.sandbox,
            sandbox_baseline: parsed.runners.sandbox_baseline,
            sandbox_env_allowlist,
            jobs: parsed.runners.jobs.clamp(1, 16),
            timeout_multiplier: parsed.runners.timeout_multiplier.max(1),
            min_timeout_ms: min_t,
            max_timeout_ms: max_t,
            fast_baseline_ms: parsed.runners.fast_baseline_ms,
            slow_baseline_skip_ms: parsed.runners.slow_baseline_skip_ms,
            custom: parsed.runners.custom,
            protocol,
            trust_repo_config: false,
        };

        // Merge modern `[[architecture_layers]]` + legacy `[[architecture.layers]]`
        // (modern entries win on duplicate `name`).
        let mut architecture_layers = parsed.architecture_layers;
        let mut seen_names: HashSet<String> = architecture_layers
            .iter()
            .map(|l| l.name.clone())
            .collect();
        if let Some(arch) = parsed.architecture {
            for layer in arch.layers {
                if seen_names.insert(layer.name.clone()) {
                    architecture_layers.push(layer);
                }
            }
        }

        Ok((
            Self {
                project,
                gate,
                runners,
                architecture_layers,
            },
            deprecated,
        ))
    }

    pub fn parse_toml_checked(raw_toml: &str) -> Result<Self, String> {
        let parsed = toml::from_str::<RawRebutToml>(raw_toml)
            .map_err(|e| format!("Invalid rebut.toml syntax: {}", e))?;
        let (cfg, deprecated) = Self::from_raw_checked(parsed)?;
        warn_deprecated_keys_once(None, &deprecated);
        Ok(cfg)
    }

    pub fn parse_toml(raw_toml: &str) -> Self {
        Self::parse_toml_checked(raw_toml).unwrap_or_default()
    }

    /// Fail-closed loader for gates, hooks, code_guard, mutation_gate, and config mutators.
    pub fn load_strict(repo_path: &Path) -> Result<Self, String> {
        let path = repo_path.join("rebut.toml");
        let raw_toml = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("Failed to read {}: {}", path.display(), e)),
        };
        let parsed = toml::from_str::<RawRebutToml>(&raw_toml)
            .map_err(|e| format!("Invalid rebut.toml syntax: {} (in {})", e, path.display()))?;
        let (cfg, deprecated) =
            Self::from_raw_checked(parsed).map_err(|err| format!("{} (in {})", err, path.display()))?;
        warn_deprecated_keys_once(Some(repo_path), &deprecated);
        Ok(cfg)
    }

    /// Diagnostic loader: returns defaults alongside any error message.
    pub fn load_diagnostic(repo_path: &Path) -> (Self, Option<String>) {
        match Self::load_strict(repo_path) {
            Ok(cfg) => (cfg, None),
            Err(err) => (
                Self::default(),
                Some(format!("{}: falling back to default RebutConfig", err)),
            ),
        }
    }

    pub fn load_with_warning(repo_path: &Path) -> (Self, Option<String>) {
        Self::load_diagnostic(repo_path)
    }

    pub fn to_toml(&self) -> String {
        let modern = ModernRebutToml {
            project: ModernProjectToml {
                state_mode: self.project.state_mode.clone(),
            },
            gate: ModernGateToml {
                mode: self.gate.mode.clone(),
                enforce_on_stop: self.gate.enforce_on_stop,
                forbid_ai_shortcuts: self.gate.forbid_ai_shortcuts,
                high_risk_paths: self.gate.high_risk_paths.clone(),
                min_gradual_kill_rate: self.gate.min_gradual_kill_rate,
                skip_io_bound: self.gate.skip_io_bound,
            },
            runners: RawRunnersToml {
                sandbox: self.runners.sandbox,
                sandbox_baseline: self.runners.sandbox_baseline,
                sandbox_env_allowlist: self.runners.sandbox_env_allowlist.clone(),
                jobs: self.runners.jobs,
                timeout_multiplier: self.runners.timeout_multiplier,
                min_timeout_ms: self.runners.min_timeout_ms,
                max_timeout_ms: self.runners.max_timeout_ms,
                fast_baseline_ms: self.runners.fast_baseline_ms,
                slow_baseline_skip_ms: self.runners.slow_baseline_skip_ms,
                custom: self.runners.custom.clone(),
                protocol: self.runners.protocol.clone(),
            },
            architecture_layers: self.architecture_layers.clone(),
        };
        let body = toml::to_string_pretty(&modern).unwrap_or_default();
        format!("# Rebut Neutral Verification Kernel Configuration\n\n{}", body)
    }

    pub fn load(repo_path: &Path) -> Self {
        let (cfg, warn_opt) = Self::load_diagnostic(repo_path);
        if let Some(warn) = warn_opt {
            let path = repo_path.join("rebut.toml");
            let key_path = path.canonicalize().unwrap_or(path);
            let key = (key_path, sha256_hex(warn.as_bytes()));
            let cache = WARNED_TOML_ERRORS.get_or_init(|| Mutex::new(HashSet::new()));
            let mut guard = match cache.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.len() >= 4096 {
                guard.clear();
            }
            if guard.insert(key) {
                diag::warn("config", &warn);
            }
        }
        cfg
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        let path = repo_path.join("rebut.toml");
        fs::write(&path, self.to_toml()).map_err(|e| format!("Failed to write rebut.toml: {}", e))
    }
}

impl SessionState {
    fn state_filename() -> String {
        match current_seat_id() {
            Some(seat) => format!("session_state.{}.json", seat),
            None => "session_state.json".to_string(),
        }
    }

    fn lock_name() -> String {
        match current_seat_id() {
            Some(seat) => format!(".session_state.{}.lock", seat),
            None => ".session_state.lock".to_string(),
        }
    }

    fn state_path(repo_path: &Path) -> PathBuf {
        rebut_dot_dir(repo_path).join(Self::state_filename())
    }

    pub fn exists_on_disk(repo_path: &Path) -> bool {
        Self::state_path(repo_path).is_file()
    }

    pub fn load(repo_path: &Path) -> Self {
        let p = Self::state_path(repo_path);
        if p.symlink_metadata().is_err() {
            return Self::default();
        }
        let _guard = FileLockGuard::acquire(repo_path, &Self::lock_name());
        match fs::read_to_string(&p) {
            Ok(raw_json) => match serde_json::from_str::<Self>(&raw_json) {
                Ok(parsed) => parsed,
                Err(e) => {
                    diag::warn(
                        "state",
                        format!(
                            "Corrupt session state {} ({}); resetting to default",
                            p.display(),
                            e
                        ),
                    );
                    Self::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                diag::warn(
                    "state",
                    format!(
                        "Failed to read session state {} ({}); resetting to default",
                        p.display(),
                        e
                    ),
                );
                Self::default()
            }
        }
    }

    pub fn save(&self, repo_path: &Path) -> Result<(), String> {
        ensure_rebut_gitignore(repo_path);
        let p = Self::state_path(repo_path);
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize {}: {}", Self::state_filename(), e))?;
        atomic_write_locked(repo_path, &Self::lock_name(), &p, &body)
    }

    pub fn reset(repo_path: &Path) -> Result<(), String> {
        let p = Self::state_path(repo_path);
        if p.exists() {
            let _guard = FileLockGuard::try_acquire(repo_path, &Self::lock_name())?;
            if p.exists() {
                fs::remove_file(&p)
                    .map_err(|e| format!("Failed to reset {}: {}", Self::state_filename(), e))?;
            }
        }
        Ok(())
    }

    pub fn push_unique(vec: &mut Vec<String>, item: &str) {
        if !item.is_empty() && !vec.iter().any(|x| x == item) {
            vec.push(item.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::foundation::fs_util::resolve_state_dir;
    use super::*;

    #[test]
    fn test_toml_roundtrip_and_legacy_deprecation() {
        let legacy_sample = r#"
[project]
max_skill_tokens = 600
ColdWriteBounce = false
specs_dir = "custom/specs"

[gate]
spec_before_code = false
high_risk_paths = ["src/core/**"]

[[architecture.layers]]
name = "api"
globs = ["src/api/**"]
forbid_imports = ["sqlx", "rusqlite"]
reason = "API must call repository layer"

[skills.bindings]
"src/billing/**" = ["stripe-rules", "decimal-math"]
"#;
        let parsed = RebutConfig::parse_toml_checked(legacy_sample).expect("legacy parse ok");
        assert_eq!(parsed.project.state_mode, "local");
        assert_eq!(parsed.gate.high_risk_paths, vec!["src/core/**"]);
        assert_eq!(parsed.architecture_layers.len(), 1);
        assert_eq!(parsed.architecture_layers[0].name, "api");

        // Serialized TOML uses modern `[[architecture_layers]]` and emits zero legacy keys!
        let serialized = parsed.to_toml();
        assert!(serialized.contains("[[architecture_layers]]"));
        assert!(!serialized.contains("max_skill_tokens"));
        assert!(!serialized.contains("cold_write_bounce"));
        assert!(!serialized.contains("spec_before_code"));
        assert!(!serialized.contains("[skills"));
        let reparsed = RebutConfig::parse_toml_checked(&serialized).expect("modern roundtrip");
        assert_eq!(parsed, reparsed);

        // Dual layer merge: modern `[[architecture_layers]]` wins on duplicate `name`
        let dual = r#"
[[architecture_layers]]
name = "core"
globs = ["src/foundation/**"]
forbid_imports = ["interface"]
reason = "modern"

[[architecture.layers]]
name = "core"
globs = ["src/old/**"]
forbid_imports = []
reason = "legacy"

[[architecture.layers]]
name = "extra"
globs = ["src/extra/**"]
forbid_imports = ["sqlx"]
reason = "extra"
"#;
        let merged = RebutConfig::parse_toml_checked(dual).expect("dual merge");
        assert_eq!(merged.architecture_layers.len(), 2);
        assert_eq!(merged.architecture_layers[0].reason, "modern");
        assert_eq!(merged.architecture_layers[1].name, "extra");
    }

    #[test]
    fn test_role_seat_and_state_dir_helpers() {
        assert_eq!(
            normalize_agent_role("Architect"),
            Some("architect".to_string())
        );
        assert_eq!(
            normalize_agent_role("VERIFIER_BLIND"),
            Some("verifier_blind".to_string())
        );
        assert_eq!(normalize_agent_role("single"), None);
        assert_eq!(normalize_agent_role("Default"), None);
        assert_eq!(normalize_agent_role("none"), None);
        assert_eq!(normalize_agent_role("   "), None);

        assert_eq!(sanitize_seat_id("seat-1_A"), Some("seat-1_A".to_string()));
        assert_eq!(sanitize_seat_id("../bad/seat!"), Some("badseat".to_string()));
        assert_eq!(sanitize_seat_id("   "), None);
        assert_eq!(sanitize_seat_id("default"), None);

        let repo = Path::new("repo_root");
        assert_eq!(resolve_state_dir(repo, ""), None);
        assert_eq!(
            resolve_state_dir(repo, "state/out"),
            Some(repo.join("state/out"))
        );
    }

    #[test]
    fn test_rebut_toml_checked_and_warning() {
        let err = RebutConfig::parse_toml_checked("[project\nbad = ").err();
        assert!(err.is_some());

        let typo_err = RebutConfig::parse_toml_checked("[gate]\nmode = \"strcit\"\n").err();
        assert!(
            typo_err.as_deref().unwrap_or("").contains("strcit"),
            "Expected typo error for gate.mode, got {:?}",
            typo_err
        );

        let cfg_zero = RebutConfig::parse_toml_checked("[runners]\njobs = 0\n").expect("parse 0");
        assert_eq!(cfg_zero.runners.jobs, 1);
        let cfg_hi = RebutConfig::parse_toml_checked("[runners]\njobs = 99\n").expect("parse 99");
        assert_eq!(cfg_hi.runners.jobs, 16);
        let rt = RebutConfig::parse_toml_checked(&cfg_hi.to_toml()).expect("roundtrip");
        assert_eq!(rt.runners.jobs, 16);

        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        assert_eq!(
            RebutConfig::load_strict(repo).expect("missing rebut.toml defaults"),
            RebutConfig::default()
        );

        fs::write(repo.join("rebut.toml"), "[gate\nbroken = ").expect("write bad toml");
        assert!(RebutConfig::load_strict(repo).is_err());
        let (cfg, warn) = RebutConfig::load_diagnostic(repo);
        assert_eq!(cfg, RebutConfig::default());
        assert!(warn.is_some());
        let (cfg_w, warn_w) = RebutConfig::load_with_warning(repo);
        assert_eq!(cfg_w, RebutConfig::default());
        assert!(warn_w.is_some());
        let loaded = RebutConfig::load(repo);
        assert_eq!(loaded, RebutConfig::default());

        fs::write(repo.join("rebut.toml"), "[gate]\nmode = \"strcit\"\n").expect("write typo");
        assert!(RebutConfig::load_strict(repo).is_err());
        let (_, typo_warn) = RebutConfig::load_diagnostic(repo);
        assert!(typo_warn.is_some());
    }

    #[test]
    fn test_ensure_rebut_gitignore_high_risk_and_risk_tier() {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path();
        fs::create_dir_all(repo.join(".rebut")).expect("mkdir .rebut");
        let gi = repo.join(".rebut").join(".gitignore");
        fs::write(&gi, "ast_index.json\n").expect("write old gitignore");
        ensure_rebut_gitignore(repo);
        let content = fs::read_to_string(&gi).expect("read updated gitignore");
        assert!(content.contains(".mutation.lock"));
        assert!(content.contains("session_state*.json"));
        assert!(content.contains("graph_cache.json"));
        assert!(content.contains(".graph_cache.lock"));
        ensure_rebut_gitignore(repo);
        let content2 = fs::read_to_string(&gi).expect("read idempotent gitignore");
        assert_eq!(content, content2);

        let cfg = RebutConfig::default();
        assert!(is_high_risk_path(&cfg, "src/auth/jwt.rs"));
        assert!(is_high_risk_path(&cfg, "./src/billing/invoice.py"));
        assert!(!is_high_risk_path(&cfg, "src/ui/button.tsx"));
        assert!(!is_high_risk_path(&cfg, ""));

        // 4-line branching file must score MEDIUM (matches Stop-gate expectations)
        let small_branch = "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2\n";
        assert_eq!(
            assess_file_risk_tier_with_config(&cfg, "src/calc.py", Some(small_branch), 0),
            "MEDIUM"
        );
        assert_eq!(
            assess_file_risk_tier_with_config(&cfg, "src/auth/jwt.rs", Some("fn a() {}"), 0),
            "HIGH"
        );
        assert_eq!(
            assess_file_risk_tier_with_config(&cfg, "src/new_file.py", None, 0),
            "MEDIUM"
        );
        assert_eq!(
            assess_file_risk_tier_with_config(&cfg, "README.md", Some("hello"), 0),
            "LOW"
        );
    }
}

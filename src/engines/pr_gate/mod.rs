//! Layer 2 Tier-2A Proof-Carrying Verification Gate (`rebut verify` & `rebut pr-gate`).
//! Zero sibling `engines::*` dependencies; `runner_config` is the sole leaf allowed for `engines::hooks::file_guard`.

mod diff_setup;
mod discover;
mod layer1_co_deletion;
mod layer1_code;
mod layer1_tests;
mod layer2_exec;
mod layer2_impact;
mod layer2_targets;
mod pipeline;
mod report;
pub(crate) mod runner_config;
mod toml_lock;
mod trust_lock;
pub mod types;
mod waiver_rules;
pub(crate) mod waivers;

pub use pipeline::{run_pr_gate, run_pr_gate_with_meta};
pub use report::{
    escape_github_annotation_message, escape_github_annotation_property, format_github_annotations,
    format_pr_gate_markdown, format_verify_compact, write_pr_gate_outputs,
};
pub use runner_config::{audit_runner_config_tamper, audit_runner_config_tamper_diff};
pub use types::{
    AppliedWaiverRecord, PR_GATE_COMMENT_MARKER, PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY,
    PR_GATE_MAX_MARKDOWN_BYTES, PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD, PR_GATE_SCHEMA_VERSION,
    PrDiffReport, PrGateFinding, PrGateOptions, PrGateReport, PrGateSigningMeta, PrGateSummary,
    WaiverEntry, WaiverFile, build_error_report,
};
pub use waivers::{
    evaluate_waivers_at_epoch, is_unwaivable_security_rule, parse_rfc3339_utc_epoch_secs,
};

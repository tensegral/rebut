//! Pure DSSE / `in-toto` v1 DTOs and PAE encoding for `engines::receipt` (`<= 2/6` fan-out).

pub(super) use crate::engines::pr_gate::types::{
    AppliedWaiverRecord, PrGateOptions, PrGateReport, PrGateSigningMeta, PrGateSummary,
};
pub(super) use crate::engines::rlvr_cert::types::RlvrCertReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const REBUT_VERIFICATION_PREDICATE_TYPE: &str =
    "https://rebut.dev/attestation/verification/v1";
pub const REBUT_RLVR_PREDICATE_TYPE: &str =
    "https://rebut.dev/attestation/rlvr-certification/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoStatement<P> {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: P,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationPredicate {
    pub tool_name: String,
    pub tool_version: String,
    pub timestamp_utc: String,
    pub verdict: String,
    pub exit_code: i32,
    pub mode: String,
    pub worktree_dirty: bool,
    pub fast_only: bool,
    pub strict_mutation: bool,
    pub mutate_paths: Vec<String>,
    pub trust_repo_config: bool,
    pub summary: PrGateSummary,
    pub impact_tests_passed: usize,
    pub impact_tests_failed: usize,
    pub witness_count: usize,
    pub report_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waivers_applied: Vec<AppliedWaiverRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RlvrPredicate {
    pub tool_name: String,
    pub tool_version: String,
    pub timestamp_utc: String,
    pub certified: bool,
    pub verdict: String,
    pub exit_code: i32,
    pub git_present: bool,
    pub worktree_dirty: bool,
    pub git_hygiene_ok: bool,
    pub test_integrity_ok: bool,
    pub stub_probe_passed: Option<bool>,
    pub base_f2p_ok: Option<bool>,
    pub gold_patch_baseline_ok: Option<bool>,
    pub min_mutation_kill: f64,
    pub mutation_kill_rate: Option<f64>,
    pub mutants_killed: usize,
    pub mutants_total: usize,
    pub mutants_survived: usize,
    pub trust_repo_config: bool,
    pub report_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyReceiptOptions {
    pub expect_verdict: Option<String>,
    pub expect_commit: Option<String>,
    pub expect_base: Option<String>,
    pub expect_predicate_type: Option<String>,
    pub require_clean_worktree: bool,
    pub require_mutation: bool,
    pub require_strict: bool,
    pub forbid_waivers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptVerificationResult {
    pub valid: bool,
    pub exit_code: i32,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_base: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeygenOutput {
    pub format: String,
    pub keyid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// Computes the exact DSSEv1 Pre-Authentication Encoding (PAE) over raw (decoded) payload bytes:
/// `DSSEv1 <SP> LEN(type) <SP> type <SP> LEN(body) <SP> body`
pub fn dsse_pae(payload_type: &str, raw_payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        raw_payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + raw_payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(raw_payload);
    out
}

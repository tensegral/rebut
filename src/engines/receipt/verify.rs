//! 6-Step Offline Cryptographic & Policy DSSE Receipt Verifier (`ROADMAP.md` §1.4, `AC-F7`).
//! Includes Always-On Step 4 offline waiver integrity validation (`POLICY_INVALID_WAIVER_RECORD`)
//! and Step 5 `--forbid-waivers` enforcement (`POLICY_WAIVERS_FORBIDDEN`, `<= 3/6` fan-out).

use super::keys::{keyid_for_verifying_key, parse_verifying_key, read_bounded_receipt_file};
use super::types::{
    AppliedWaiverRecord, DSSE_PAYLOAD_TYPE, DsseEnvelope, IN_TOTO_STATEMENT_TYPE, InTotoSubject,
    REBUT_RLVR_PREDICATE_TYPE, REBUT_VERIFICATION_PREDICATE_TYPE, ReceiptVerificationResult,
    VerifyReceiptOptions, dsse_pae,
};
use crate::engines::pr_gate::waivers::{
    identities_match_normalized, is_unwaivable_security_rule, is_valid_waiver_reason,
    is_valid_waiver_rule_syntax, parse_rfc3339_utc_epoch_secs, validate_and_normalize_waiver_path,
    validate_waiver_identity_clean, validate_waiver_text_clean,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const MAX_DSSE_SIGNATURES: usize = 64;

#[derive(Debug, Deserialize)]
struct VerifiedInTotoEnvelope {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: serde_json::Value,
}

fn err_result(exit_code: i32, code: &str, msg: String) -> Box<ReceiptVerificationResult> {
    Box::new(ReceiptVerificationResult {
        valid: false,
        exit_code,
        code: code.to_string(),
        message: msg,
        keyid: None,
        predicate_type: None,
        verdict: None,
        git_head: None,
        git_base: None,
        policy_failures: Vec::new(),
    })
}

fn load_pubkey_and_envelope(
    receipt_path: &Path,
    pubkey_raw_or_path: Option<&str>,
    pubkey_file: Option<&Path>,
) -> Result<(VerifyingKey, String, DsseEnvelope), Box<ReceiptVerificationResult>> {
    let pk_str = if let Some(pf) = pubkey_file {
        fs::read_to_string(pf).map_err(|e| {
            err_result(
                2,
                "PUBKEY_READ_ERROR",
                format!("Failed to read public key file `{}`: {}", pf.display(), e),
            )
        })?
    } else if let Some(raw) = pubkey_raw_or_path {
        let trimmed = raw.trim();
        let p = Path::new(trimmed);
        if !trimmed.starts_with("-----BEGIN") && p.is_file() {
            fs::read_to_string(p).map_err(|e| {
                err_result(
                    2,
                    "PUBKEY_READ_ERROR",
                    format!("Failed to read public key file `{}`: {}", p.display(), e),
                )
            })?
        } else {
            trimmed.to_string()
        }
    } else {
        return Err(err_result(
            2,
            "PUBKEY_MISSING",
            "Missing Ed25519 public key: pass `--pubkey <KEY_OR_PATH>` or `--pubkey-file <PATH>`."
                .to_string(),
        ));
    };

    let vk = parse_verifying_key(&pk_str).map_err(|msg| err_result(2, "PUBKEY_INVALID", msg))?;
    let expected_keyid = keyid_for_verifying_key(&vk);
    let raw_json = read_bounded_receipt_file(receipt_path)
        .map_err(|msg| err_result(2, "RECEIPT_READ_ERROR", msg))?;
    let env: DsseEnvelope = serde_json::from_str(&raw_json).map_err(|e| {
        err_result(
            2,
            "RECEIPT_MALFORMED_JSON",
            format!("Malformed DSSE JSON receipt: {}", e),
        )
    })?;
    Ok((vk, expected_keyid, env))
}

fn verify_signature_and_statement(
    vk: &VerifyingKey,
    expected_keyid: &str,
    env: &DsseEnvelope,
) -> Result<VerifiedInTotoEnvelope, Box<ReceiptVerificationResult>> {
    if env.payload_type != DSSE_PAYLOAD_TYPE {
        return Err(err_result(
            1,
            "INVALID_PAYLOAD_TYPE",
            format!(
                "Unexpected DSSE payloadType {:?} (expected {:?}).",
                env.payload_type, DSSE_PAYLOAD_TYPE
            ),
        ));
    }
    if env.signatures.is_empty() {
        return Err(err_result(
            1,
            "MISSING_SIGNATURE",
            "DSSE envelope contains zero signatures.".to_string(),
        ));
    }
    if env.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(err_result(
            1,
            "EXCESSIVE_SIGNATURES",
            format!(
                "DSSE envelope contains {} signatures (max {}).",
                env.signatures.len(),
                MAX_DSSE_SIGNATURES
            ),
        ));
    }
    let raw_payload = BASE64_STD.decode(env.payload.trim()).map_err(|e| {
        err_result(
            1,
            "INVALID_PAYLOAD_BASE64",
            format!("Invalid base64 DSSE payload: {}", e),
        )
    })?;
    let pae = dsse_pae(&env.payload_type, &raw_payload);

    let mut signature_valid = false;
    let mut keyid_spoofed = false;
    for sig_entry in &env.signatures {
        let Ok(sig_bytes) = BASE64_STD.decode(sig_entry.sig.trim()) else {
            continue;
        };
        if sig_bytes.len() != 64 {
            continue;
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&sig_arr);
        if vk.verify_strict(&pae, &sig).is_ok() {
            if !sig_entry.keyid.is_empty() && sig_entry.keyid != expected_keyid {
                keyid_spoofed = true;
                continue;
            }
            signature_valid = true;
            break;
        }
    }
    if !signature_valid {
        if keyid_spoofed {
            return Err(err_result(
                1,
                "KEYID_MISMATCH",
                format!(
                    "DSSE signature `keyid` did not match public key fingerprint `{}`.",
                    expected_keyid
                ),
            ));
        }
        return Err(err_result(
            1,
            "INVALID_SIGNATURE",
            "Ed25519 strict signature verification failed (payload tampered or wrong public key)."
                .to_string(),
        ));
    }

    let stmt: VerifiedInTotoEnvelope = serde_json::from_slice(&raw_payload).map_err(|e| {
        err_result(
            1,
            "INVALID_STATEMENT_JSON",
            format!("Signed payload is not a valid in-toto v1 Statement: {}", e),
        )
    })?;
    if stmt.statement_type != IN_TOTO_STATEMENT_TYPE {
        return Err(err_result(
            1,
            "INVALID_STATEMENT_TYPE",
            format!(
                "Unexpected in-toto statement `_type` {:?} (expected {:?}).",
                stmt.statement_type, IN_TOTO_STATEMENT_TYPE
            ),
        ));
    }
    if stmt.subject.is_empty()
        || stmt
            .subject
            .iter()
            .any(|s| s.name.trim().is_empty() || s.digest.is_empty())
    {
        return Err(err_result(
            1,
            "INVALID_STATEMENT_SUBJECT",
            "in-toto statement `subject` array is empty or contains malformed entries.".to_string(),
        ));
    }
    if !matches!(
        stmt.predicate_type.as_str(),
        REBUT_VERIFICATION_PREDICATE_TYPE | REBUT_RLVR_PREDICATE_TYPE
    ) || !stmt.predicate.is_object()
    {
        return Err(err_result(
            1,
            "INVALID_STATEMENT_PREDICATE",
            format!(
                "in-toto statement has unrecognized `predicateType` {:?} or non-object `predicate`.",
                stmt.predicate_type
            ),
        ));
    }
    Ok(stmt)
}

struct WaiverStep4Summary {
    invalid_waiver_detected: bool,
    waivers_count: usize,
    waiver_subjects_count: usize,
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Step 4 Always-On Offline Waiver Integrity Check (`ROADMAP.md` §1.4, `AC-F7`).
fn validate_embedded_waivers_always_on(
    stmt: &VerifiedInTotoEnvelope,
    git_head: Option<&str>,
    git_base: Option<&str>,
    policy_failures: &mut Vec<String>,
) -> WaiverStep4Summary {
    let pred_obj = stmt.predicate.as_object();
    let waivers_field = pred_obj.and_then(|o| o.get("waivers_applied"));
    let waiver_subjects: Vec<&InTotoSubject> = stmt
        .subject
        .iter()
        .filter(|s| s.name == "rebut:waivers")
        .collect();

    let mut invalid = false;
    let mut push_inv = |msg: String| {
        invalid = true;
        policy_failures.push(format!("POLICY_INVALID_WAIVER_RECORD: {}", msg));
    };

    if stmt.predicate_type == REBUT_RLVR_PREDICATE_TYPE {
        if !waiver_subjects.is_empty() {
            push_inv("RLVR certification receipt must never contain a `rebut:waivers` subject.".to_string());
        }
        if let Some(wf) = waivers_field {
            let empty_arr = wf.as_array().is_some_and(Vec::is_empty);
            if !empty_arr {
                push_inv("RLVR certification receipt must never contain `waivers_applied`.".to_string());
            }
        }
        return WaiverStep4Summary {
            invalid_waiver_detected: invalid,
            waivers_count: 0,
            waiver_subjects_count: waiver_subjects.len(),
        };
    }

    let Some(wf_val) = waivers_field else {
        if !waiver_subjects.is_empty() {
            push_inv("Receipt carries orphan `rebut:waivers` subject without `waivers_applied` records.".to_string());
        }
        return WaiverStep4Summary {
            invalid_waiver_detected: invalid,
            waivers_count: 0,
            waiver_subjects_count: waiver_subjects.len(),
        };
    };

    let Some(arr) = wf_val.as_array() else {
        push_inv("Predicate `waivers_applied` must be a JSON array (null/scalar blocked).".to_string());
        return WaiverStep4Summary {
            invalid_waiver_detected: invalid,
            waivers_count: 0,
            waiver_subjects_count: waiver_subjects.len(),
        };
    };

    if arr.is_empty() {
        if !waiver_subjects.is_empty() {
            push_inv("Receipt carries orphan `rebut:waivers` subject while `waivers_applied` is empty.".to_string());
        }
        return WaiverStep4Summary {
            invalid_waiver_detected: invalid,
            waivers_count: 0,
            waiver_subjects_count: waiver_subjects.len(),
        };
    }

    // Non-empty `waivers_applied`: require EXACT 1 `rebut:waivers` subject with 64-hex `sha256`.
    if waiver_subjects.len() != 1 {
        push_inv(format!(
            "Receipt with {} applied waiver(s) must have exact 1 `rebut:waivers` subject (found {}).",
            arr.len(),
            waiver_subjects.len()
        ));
    } else if !waiver_subjects[0]
        .digest
        .get("sha256")
        .is_some_and(|h| is_valid_sha256_hex(h))
    {
        push_inv("`rebut:waivers` subject missing valid 64-hex `sha256` digest.".to_string());
    }

    let receipt_ts_epoch = stmt.predicate["timestamp_utc"]
        .as_str()
        .and_then(parse_rfc3339_utc_epoch_secs);
    if receipt_ts_epoch.is_none() {
        push_inv("Verification receipt missing valid RFC 3339 `timestamp_utc` required for offline waiver expiry verification.".to_string());
    }

    let mut seen_ids: HashSet<String> = HashSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let rec: AppliedWaiverRecord = match serde_json::from_value(item.clone()) {
            Ok(r) => r,
            Err(e) => {
                push_inv(format!("Malformed `waivers_applied[{}]` record: {}", idx, e));
                continue;
            }
        };
        let id_trim = rec.id.trim();
        if id_trim.is_empty() || !validate_waiver_text_clean(&rec.id) {
            push_inv(format!("`waivers_applied[{}]` has empty or invalid `id`.", idx));
        } else if !seen_ids.insert(id_trim.to_ascii_lowercase()) {
            push_inv(format!("Duplicate applied waiver `id` `{}`.", id_trim));
        }
        if !is_valid_waiver_rule_syntax(&rec.rule) || is_unwaivable_security_rule(&rec.rule) {
            push_inv(format!(
                "Applied waiver `{}` targets invalid or unwaivable rule `{}`.",
                id_trim, rec.rule
            ));
        }
        if let Err(path_err) = validate_and_normalize_waiver_path(&rec.path) {
            push_inv(format!("Applied waiver `{}`: {}", id_trim, path_err));
        }
        if !validate_waiver_identity_clean(&rec.pr_author)
            || !validate_waiver_identity_clean(&rec.approver)
            || identities_match_normalized(&rec.pr_author, &rec.approver)
        {
            push_inv(format!(
                "Applied waiver `{}` violates Maker–Checker distinct identity (`pr_author`={:?}, `approver`={:?}).",
                id_trim, rec.pr_author, rec.approver
            ));
        }
        if !is_valid_waiver_reason(&rec.reason) {
            push_inv(format!(
                "Applied waiver `{}` has invalid or too-short `reason` (< 12 visible chars).",
                id_trim
            ));
        }
        if rec.matched_findings == 0 {
            push_inv(format!(
                "Applied waiver `{}` reports `matched_findings == 0`.",
                id_trim
            ));
        }
        if !validate_waiver_text_clean(&rec.expires_utc) {
            push_inv(format!(
                "Applied waiver `{}` contains forbidden control/invisible chars in `expires_utc`.",
                id_trim
            ));
        }
        match (parse_rfc3339_utc_epoch_secs(&rec.expires_utc), receipt_ts_epoch) {
            (Some(exp), Some(ts)) if exp > ts => {}
            (Some(_), Some(_)) => {
                push_inv(format!(
                    "Applied waiver `{}` was already expired at signing time (`expires_utc`={}).",
                    id_trim, rec.expires_utc
                ));
            }
            (None, _) => {
                push_inv(format!(
                    "Applied waiver `{}` has invalid RFC 3339 `expires_utc` `{}`.",
                    id_trim, rec.expires_utc
                ));
            }
            _ => {}
        }
        if let Some(ref scope) = rec.commit_or_base {
            if !validate_waiver_text_clean(scope) {
                push_inv(format!(
                    "Applied waiver `{}` contains forbidden control/invisible chars in `commit_or_base`.",
                    id_trim
                ));
            }
            let s = scope.trim();
            if s.eq_ignore_ascii_case("WORKTREE")
                || s.eq_ignore_ascii_case("EMPTY_TREE")
                || s.eq_ignore_ascii_case("HEAD")
            {
                push_inv(format!(
                    "Applied waiver `{}` uses forbidden symbolic sentinel `commit_or_base` `{}`.",
                    id_trim, s
                ));
            } else if (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                let sl = s.to_ascii_lowercase();
                let matches_subj = [git_base, git_head]
                    .into_iter()
                    .flatten()
                    .any(|sha| sha.to_ascii_lowercase().starts_with(&sl));
                if !matches_subj {
                    push_inv(format!(
                        "Applied waiver `{}` hex `commit_or_base` `{}` does not match receipt `git:base`/`git:head`.",
                        id_trim, s
                    ));
                }
            }
        }
    }

    WaiverStep4Summary {
        invalid_waiver_detected: invalid,
        waivers_count: arr.len(),
        waiver_subjects_count: waiver_subjects.len(),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_receipt_policy(
    stmt: &VerifiedInTotoEnvelope,
    opts: &VerifyReceiptOptions,
    verdict: Option<&str>,
    git_head: Option<&str>,
    git_base: Option<&str>,
    step4: &WaiverStep4Summary,
    policy_failures: &mut Vec<String>,
) -> bool {
    let pred = &stmt.predicate;

    let ec_opt = pred["exit_code"].as_i64();
    let verdict_consistent = match (stmt.predicate_type.as_str(), verdict, ec_opt) {
        (REBUT_VERIFICATION_PREDICATE_TYPE, Some("pass"), Some(0))
        | (REBUT_VERIFICATION_PREDICATE_TYPE, Some("fail"), Some(1)) => true,
        (REBUT_RLVR_PREDICATE_TYPE, Some("certified"), Some(0)) => {
            pred["certified"].as_bool() == Some(true)
        }
        (REBUT_RLVR_PREDICATE_TYPE, Some("rejected"), Some(1)) => {
            pred["certified"].as_bool() == Some(false)
        }
        _ => false,
    };
    if !verdict_consistent {
        policy_failures.push(format!(
            "predicate verdict/exit_code/certified inconsistency for {}: verdict={:?}, exit_code={:?}",
            stmt.predicate_type, verdict, ec_opt
        ));
    }
    if stmt.predicate_type == REBUT_VERIFICATION_PREDICATE_TYPE
        && verdict == Some("pass")
        && pred["summary"]["errors"].as_u64().unwrap_or(1) != 0
    {
        policy_failures.push(
            "predicate inconsistency: verification verdict is `pass` with non-zero `summary.errors`."
                .to_string(),
        );
    }

    let mut forbid_waivers_failed = false;
    if opts.forbid_waivers && (step4.waivers_count > 0 || step4.waiver_subjects_count > 0) {
        forbid_waivers_failed = true;
        policy_failures.push(format!(
            "POLICY_WAIVERS_FORBIDDEN: receipt contains {} applied waiver(s) (`--forbid-waivers` enabled).",
            step4.waivers_count.max(step4.waiver_subjects_count)
        ));
    }

    if let Some(ref exp_pt) = opts.expect_predicate_type
        && stmt.predicate_type != *exp_pt
    {
        policy_failures.push(format!(
            "predicateType mismatch: got {:?}, expected {:?}",
            stmt.predicate_type, exp_pt
        ));
    }
    if let Some(ref exp_v) = opts.expect_verdict
        && verdict != Some(exp_v.as_str())
    {
        policy_failures.push(format!(
            "verdict mismatch: got {:?}, expected {:?}",
            verdict, exp_v
        ));
    }
    if let Some(ref exp_c) = opts.expect_commit
        && !git_head.is_some_and(|h| h.eq_ignore_ascii_case(exp_c.trim()))
    {
        policy_failures.push(format!(
            "git:head commit mismatch: got {:?}, expected {:?}",
            git_head, exp_c
        ));
    }
    if let Some(ref exp_b) = opts.expect_base
        && !git_base.is_some_and(|b| b.eq_ignore_ascii_case(exp_b.trim()))
    {
        policy_failures.push(format!(
            "git:base commit mismatch: got {:?}, expected {:?}",
            git_base, exp_b
        ));
    }
    if opts.require_clean_worktree
        && (pred["worktree_dirty"].as_bool() != Some(false)
            || pred["git_present"].as_bool() == Some(false))
    {
        policy_failures.push(
            "require-clean-worktree violated: receipt was generated from a dirty or non-git working tree (or lacks worktree_dirty=false)."
                .to_string(),
        );
    }
    if opts.require_mutation {
        let mut_ok = match stmt.predicate_type.as_str() {
            REBUT_RLVR_PREDICATE_TYPE => {
                pred["mutation_kill_rate"]
                    .as_f64()
                    .is_some_and(|r| r.is_finite() && r > 0.0)
                    && pred["mutants_killed"].as_u64().unwrap_or(0) > 0
                    && pred["mutants_total"].as_u64().unwrap_or(0) > 0
            }
            REBUT_VERIFICATION_PREDICATE_TYPE => {
                let has_non_empty_glob = pred["mutate_paths"].as_array().is_some_and(|a| {
                    a.iter()
                        .any(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
                });
                let targets_mutated = pred["summary"]["targets_mutated"].as_u64().unwrap_or(0);
                let mutants_killed = pred["summary"]["mutants_killed"].as_u64().unwrap_or(0);
                let mutants_survived = pred["summary"]["mutants_survived"].as_u64().unwrap_or(0);
                let skipped_budget = pred["summary"]["targets_skipped_budget"]
                    .as_u64()
                    .unwrap_or(0);
                pred["fast_only"].as_bool() == Some(false)
                    && has_non_empty_glob
                    && targets_mutated > 0
                    && (mutants_killed + mutants_survived) > 0
                    && skipped_budget == 0
            }
            _ => false,
        };
        if !mut_ok {
            policy_failures.push(
                "require-mutation violated: receipt did not execute non-empty AST mutation verification (or targets were skipped by budget / 0 mutants killed)."
                    .to_string(),
            );
        }
    }
    if opts.require_strict {
        let strict_ok = if stmt.predicate_type == REBUT_VERIFICATION_PREDICATE_TYPE {
            let not_fast = pred["fast_only"].as_bool() == Some(false);
            let strict_flag = pred["strict_mutation"].as_bool() == Some(true)
                || pred["mode"].as_str() == Some("strict");
            let targets_mutated = pred["summary"]["targets_mutated"].as_u64().unwrap_or(0);
            let mutants_killed = pred["summary"]["mutants_killed"].as_u64().unwrap_or(0);
            let mutants_survived = pred["summary"]["mutants_survived"].as_u64().unwrap_or(0);
            let skipped_budget = pred["summary"]["targets_skipped_budget"]
                .as_u64()
                .unwrap_or(0);
            let executed_real_mutation = verdict != Some("pass")
                || (targets_mutated > 0
                    && (mutants_killed + mutants_survived) > 0
                    && skipped_budget == 0);
            let no_survivors_if_pass = verdict != Some("pass") || mutants_survived == 0;
            not_fast && strict_flag && executed_real_mutation && no_survivors_if_pass
        } else {
            false
        };
        if !strict_ok {
            policy_failures.push(
                "require-strict violated: receipt was not produced in non-fast strict mutation mode with non-empty mutation execution and zero surviving mutants."
                    .to_string(),
            );
        }
    }

    forbid_waivers_failed
}

/// Verifies a DSSE `in-toto` v1 receipt file against an Ed25519 public key and optional policy
/// expectations (`--expect-*`, `--require-*`, `--forbid-waivers`).
pub fn verify_receipt_file(
    receipt_path: &Path,
    pubkey_raw_or_path: Option<&str>,
    pubkey_file: Option<&Path>,
    opts: &VerifyReceiptOptions,
) -> ReceiptVerificationResult {
    let (vk, expected_keyid, env) =
        match load_pubkey_and_envelope(receipt_path, pubkey_raw_or_path, pubkey_file) {
            Ok(v) => v,
            Err(res) => return *res,
        };
    let stmt = match verify_signature_and_statement(&vk, &expected_keyid, &env) {
        Ok(s) => s,
        Err(res) => return *res,
    };

    let pred_type = Some(stmt.predicate_type.clone());
    let verdict = stmt.predicate["verdict"].as_str().map(ToString::to_string);
    let find_subject_digest = |name: &str, alg: &str| -> Option<String> {
        stmt.subject.iter().find_map(|s| {
            if s.name == name {
                s.digest.get(alg).cloned()
            } else {
                None
            }
        })
    };
    let git_head = find_subject_digest("git:head", "gitCommit");
    let git_base = find_subject_digest("git:base", "gitCommit");

    let mut policy_failures: Vec<String> = Vec::new();
    let head_count = stmt.subject.iter().filter(|s| s.name == "git:head").count();
    let base_count = stmt.subject.iter().filter(|s| s.name == "git:base").count();
    if head_count > 1 || base_count > 1 {
        policy_failures.push(format!(
            "duplicate git subject(s) in statement: git:head={}, git:base={}",
            head_count, base_count
        ));
    }
    let step4 = validate_embedded_waivers_always_on(
        &stmt,
        git_head.as_deref(),
        git_base.as_deref(),
        &mut policy_failures,
    );
    let forbid_waivers_failed = evaluate_receipt_policy(
        &stmt,
        opts,
        verdict.as_deref(),
        git_head.as_deref(),
        git_base.as_deref(),
        &step4,
        &mut policy_failures,
    );

    if !policy_failures.is_empty() {
        let top_code = if step4.invalid_waiver_detected {
            "POLICY_INVALID_WAIVER_RECORD"
        } else if forbid_waivers_failed {
            "POLICY_WAIVERS_FORBIDDEN"
        } else {
            "POLICY_MISMATCH"
        };
        return ReceiptVerificationResult {
            valid: false,
            exit_code: 1,
            code: top_code.to_string(),
            message: format!(
                "Signature valid, but {} policy check(s) failed: {}",
                policy_failures.len(),
                policy_failures.join("; ")
            ),
            keyid: Some(expected_keyid),
            predicate_type: pred_type,
            verdict,
            git_head,
            git_base,
            policy_failures,
        };
    }

    ReceiptVerificationResult {
        valid: true,
        exit_code: 0,
        code: "OK".to_string(),
        message: format!(
            "Valid Ed25519 DSSE in-toto v1 receipt (keyid={}, verdict={}).",
            expected_keyid,
            verdict.as_deref().unwrap_or("unknown")
        ),
        keyid: Some(expected_keyid),
        predicate_type: pred_type,
        verdict,
        git_head,
        git_base,
        policy_failures: Vec::new(),
    }
}

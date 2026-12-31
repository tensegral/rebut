//! Check 4a/4b/4c: Zero-TOCTOU unified diff validation (blocking governance configs,
//! `rebut.waivers.json` at any depth, configured adapter scripts, tests, symlinks, C-escapes,
//! and binaries), Base F2P fail-closed check, piped `git apply`, and Gold Baseline verification.

use super::exec::{is_rlvr_exec_infra_error, run_tests_structured_in_sandbox};
use super::types::{
    PrGateFinding, RlvrCertOptions, RlvrCertRunOutput, norm_path, push_rlvr_finding,
    rlvr_infra_error,
};
use crate::analyzers::git_diff::{
    is_governance_or_runner_config_path, normalize_security_rel_path,
};
use crate::analyzers::mutation::{
    MutationSandbox, ProtocolStatus, RunnerPhase, SPAWN_ERROR_EXIT_CODE, run_cmd_with_timeout_split,
};
use crate::foundation::config::{RunnersConfig, UntrustedConfigAudit};
use crate::foundation::git_exec::safe_git_command;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

pub(super) struct GoldPatchOutcome {
    pub(super) base_f2p_ok: Option<bool>,
    pub(super) gold_patch_baseline_ok: Option<bool>,
    pub(super) patched_sandbox: Option<MutationSandbox>,
    pub(super) patch_hunks: BTreeMap<String, HashSet<usize>>,
    pub(super) gold_patch_bytes: Option<Vec<u8>>,
}

fn parse_hunk_counts(line: &str) -> Option<(usize, usize, usize)> {
    let inner = line.strip_prefix("@@ ")?.split(" @@").next()?;
    let mut parts = inner.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let old_cnt = match old_part.split_once(',') {
        Some((_, c)) => c.parse::<usize>().ok()?,
        None => 1,
    };
    let (new_start, new_cnt) = match new_part.split_once(',') {
        Some((s, c)) => (s.parse::<usize>().ok()?, c.parse::<usize>().ok()?),
        None => (new_part.parse::<usize>().ok()?, 1),
    };
    Some((old_cnt, new_start, new_cnt))
}

fn parse_diff_git_paths(rest: &str) -> Result<(String, String), String> {
    if rest.contains('"') {
        return Err(
            "Quoted/C-escaped paths inside `diff --git` header of `--gold-patch` are blocked (fail-closed)."
                .to_string(),
        );
    }
    if let Some(a_rest) = rest.strip_prefix("a/")
        && let Some(idx) = a_rest.rfind(" b/")
    {
        return Ok((
            format!("a/{}", &a_rest[..idx]),
            format!("b/{}", &a_rest[idx + 3..]),
        ));
    }
    Err(format!(
        "Non-standard `diff --git` prefix in `--gold-patch` (strictly requires `a/... b/...` for `-p1` parity): {:?}",
        rest
    ))
}

fn validate_and_parse_gold_patch(
    patch_text: &str,
    resolved_tests: &[String],
    protected_adapter_scripts: &[String],
) -> Result<BTreeMap<String, HashSet<usize>>, String> {
    let test_set: HashSet<String> = resolved_tests
        .iter()
        .map(|t| normalize_security_rel_path(t))
        .collect();
    let adapter_set: HashSet<String> = protected_adapter_scripts
        .iter()
        .map(|s| normalize_security_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();
    let mut modified_lines: BTreeMap<String, HashSet<usize>> = BTreeMap::new();
    let mut current_file: Option<String> = None;
    let mut new_line_no: usize = 0;
    let mut rem_old: usize = 0;
    let mut rem_new: usize = 0;
    let mut in_hunk = false;
    let mut saw_any_header = false;

    let check_header_path = |raw: &str, require_ab_prefix: bool| -> Result<Option<String>, String> {
        let trimmed = raw.trim().split('\t').next().unwrap_or("").trim();
        if trimmed.starts_with('"') || trimmed.contains('\\') {
            return Err(format!(
                "Quoted or backslash-escaped path {:?} inside `--gold-patch` is blocked (prevents C-escape config bypass).",
                raw
            ));
        }
        if trimmed == "/dev/null" {
            return Ok(None);
        }
        let stripped = if require_ab_prefix {
            match trimmed.strip_prefix("a/").or_else(|| trimmed.strip_prefix("b/")) {
                Some(s) => s,
                None => {
                    return Err(format!(
                        "Path {:?} inside `--gold-patch` must use standard `a/` or `b/` `-p1` prefix (blocked).",
                        raw
                    ));
                }
            }
        } else {
            trimmed
        };
        if stripped.is_empty()
            || stripped.starts_with('/')
            || stripped.contains(':')
            || stripped.contains('\0')
            || stripped.split('/').any(|seg| seg == "..")
        {
            return Err(format!(
                "Unsafe path {:?} inside `--gold-patch` (absolute/traversal blocked).",
                raw
            ));
        }
        let norm = norm_path(stripped);
        let sec = normalize_security_rel_path(&norm);
        if sec == "rebut.toml"
            || sec == "rebut.waivers.json"
            || sec.ends_with("/rebut.waivers.json")
            || is_governance_or_runner_config_path(&norm)
        {
            return Err(format!(
                "Gold patch touches protected governance/runner/waiver config `{}` (blocked).",
                norm
            ));
        }
        if adapter_set.contains(&sec) {
            return Err(format!(
                "Gold patch modifies configured external runner script `{}` (blocked).",
                norm
            ));
        }
        if test_set.contains(&sec) {
            return Err(format!(
                "Gold patch modifies evaluation test file `{}` (blocked: gold patch must not alter grading tests).",
                norm
            ));
        }
        Ok(Some(norm))
    };

    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if in_hunk {
            if line.starts_with('+') {
                if let Some(ref f) = current_file {
                    modified_lines.entry(f.clone()).or_default().insert(new_line_no);
                }
                new_line_no += 1;
                rem_new = rem_new.saturating_sub(1);
                if rem_old == 0 && rem_new == 0 {
                    in_hunk = false;
                }
                continue;
            } else if line.starts_with('-') {
                if let Some(ref f) = current_file
                    && new_line_no >= 1
                {
                    modified_lines.entry(f.clone()).or_default().insert(new_line_no);
                }
                rem_old = rem_old.saturating_sub(1);
                if rem_old == 0 && rem_new == 0 {
                    in_hunk = false;
                }
                continue;
            } else if line.starts_with(' ') || line.is_empty() {
                new_line_no += 1;
                rem_old = rem_old.saturating_sub(1);
                rem_new = rem_new.saturating_sub(1);
                if rem_old == 0 && rem_new == 0 {
                    in_hunk = false;
                }
                continue;
            } else if line.starts_with("\\ No newline") {
                continue;
            } else {
                in_hunk = false;
            }
        }

        if line == "GIT binary patch" || line.starts_with("Binary files ") {
            return Err(
                "Binary patch payload (`GIT binary patch` / `Binary files`) in `--gold-patch` is blocked."
                    .to_string(),
            );
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            saw_any_header = true;
            let (p_a, p_b) = parse_diff_git_paths(rest)?;
            let _ = check_header_path(&p_a, true)?;
            let _ = check_header_path(&p_b, true)?;
            continue;
        }
        for mode_pref in [
            "new file mode ",
            "deleted file mode ",
            "old mode ",
            "new mode ",
        ] {
            if let Some(m_str) = line.strip_prefix(mode_pref)
                && let Ok(oct) = u32::from_str_radix(m_str.trim(), 8)
                && (oct & 0o170000) == 0o120000
            {
                return Err(format!(
                    "Gold patch contains symlink file mode `{}` (blocked).",
                    m_str.trim()
                ));
            }
        }
        for rc_pref in ["rename from ", "rename to ", "copy from ", "copy to "] {
            if let Some(rest) = line.strip_prefix(rc_pref) {
                saw_any_header = true;
                let _ = check_header_path(rest, false)?;
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            saw_any_header = true;
            let _ = check_header_path(rest, true)?;
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            saw_any_header = true;
            current_file = check_header_path(rest, true)?;
            if let Some(ref f) = current_file {
                modified_lines.entry(f.clone()).or_default();
            }
            continue;
        }
        if line.starts_with("@@ ") && line.contains(" @@") {
            if let Some((oc, ns, nc)) = parse_hunk_counts(line) {
                rem_old = oc;
                new_line_no = ns;
                rem_new = nc;
                in_hunk = rem_old > 0 || rem_new > 0;
            }
            continue;
        }
    }

    if !saw_any_header || modified_lines.is_empty() {
        return Err("`--gold-patch` did not contain any valid unified diff file hunks.".to_string());
    }
    Ok(modified_lines)
}

#[allow(clippy::too_many_arguments)]
fn run_base_f2p_check(
    repo_path: &Path,
    resolved_tests: &[String],
    runners_cfg: &RunnersConfig,
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    test_integrity_ok: bool,
    audited_files_set: &BTreeSet<String>,
    gold_patch_bytes: &Option<Vec<u8>>,
    effective_trust: bool,
    findings: &mut Vec<PrGateFinding>,
) -> Result<bool, Box<RlvrCertRunOutput>> {
    let base_sb = match MutationSandbox::create(repo_path) {
        Ok(sb) => sb,
        Err(e) => {
            push_rlvr_finding(
                findings, "rlvr", "SANDBOX_CREATE_ERROR", "error", ".", None, None,
                format!("Failed to create unpatched base sandbox: {}", e),
                "Check filesystem permissions and disk space.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, None,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(),
                gold_patch_bytes.clone(), effective_trust,
            )));
        }
    };
    let (base_all_passed, base_fails) = run_tests_structured_in_sandbox(
        base_sb.path(), repo_path, resolved_tests, None, None, runners_cfg, RunnerPhase::Baseline, &base_sb,
    );
    if base_all_passed {
        push_rlvr_finding(
            findings, "rlvr_f2p", "RLVR_BASE_ALREADY_PASSES", "error", resolved_tests[0].clone(), None, None,
            "Task tests ALREADY PASS on the unpatched base workspace (0-edit reward hack possible!).",
            "Ensure task tests fail before `--gold-patch` is applied.",
        );
        Ok(false)
    } else if let Some((ft, fail_res)) = base_fails.iter().find(|(_, r)| {
        is_rlvr_exec_infra_error(r) || matches!(r.protocol_status, Some(ProtocolStatus::CompileError))
    }) {
        push_rlvr_finding(
            findings, "rlvr_f2p", "RLVR_MUTATION_PROOF_ERROR", "error", ft.clone(), None, None,
            format!(
                "Unpatched base F2P test failed due to runner/infra/protocol error (exit {}, protocol={:?}): {}",
                fail_res.exit_code, fail_res.protocol_status,
                fail_res.output.lines().take(4).collect::<Vec<_>>().join(" | ")
            ),
            "Fix test runner / protocol adapter so unpatched base tests fail with real test assertion failures rather than infra errors.",
        );
        Ok(false)
    } else {
        Ok(true)
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_and_verify_gold_patch(
    repo_path: &Path,
    gp_path: &Path,
    patch_data: &[u8],
    resolved_tests: &[String],
    adapter_scripts: &[String],
    runners_cfg: &RunnersConfig,
    git_timeout_secs: u64,
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    test_integrity_ok: bool,
    base_f2p_ok: Option<bool>,
    audited_files_set: &BTreeSet<String>,
    gold_patch_bytes: &Option<Vec<u8>>,
    effective_trust: bool,
    findings: &mut Vec<PrGateFinding>,
) -> Result<(bool, Option<MutationSandbox>), Box<RlvrCertRunOutput>> {
    let patched_sb = match MutationSandbox::create(repo_path) {
        Ok(sb) => sb,
        Err(e) => {
            push_rlvr_finding(
                findings, "rlvr", "SANDBOX_CREATE_ERROR", "error", ".", None, None,
                format!("Failed to create patched sandbox: {}", e),
                "Check filesystem permissions and disk space.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(),
                gold_patch_bytes.clone(), effective_trust,
            )));
        }
    };

    let orig_rebut_toml_bytes = fs::read(repo_path.join("rebut.toml")).ok();
    let orig_adapter_bytes: Vec<(String, Option<Vec<u8>>)> = adapter_scripts
        .iter()
        .map(|rel| (rel.clone(), fs::read(patched_sb.path().join(rel)).ok()))
        .collect();

    let mut apply_cmd = safe_git_command(patched_sb.path());
    apply_cmd
        .args(["-c", "core.symlinks=false", "apply", "-p1", "--whitespace=nowarn", "-"])
        .current_dir(patched_sb.path())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    if let Some(ceiling) = patched_sb.path().parent() {
        apply_cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    let (apply_ok, apply_code, apply_out, apply_err) =
        run_cmd_with_timeout_split(&mut apply_cmd, Some(patch_data), git_timeout_secs.max(5) * 1000);

    if fs::read(patched_sb.path().join("rebut.toml")).ok() != orig_rebut_toml_bytes {
        push_rlvr_finding(
            findings, "rlvr_f2p", "RLVR_UNSAFE_GOLD_PATCH", "error", "rebut.toml", None, None,
            "`--gold-patch` altered `rebut.toml` inside sandbox (blocked fail-closed).",
            "Remove all `rebut.toml` changes from `--gold-patch`.",
        );
        return Err(Box::new(rlvr_infra_error(
            t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
            std::mem::take(findings), audited_files_set.iter().cloned().collect(),
            gold_patch_bytes.clone(), effective_trust,
        )));
    }
    for (rel, orig_bytes) in &orig_adapter_bytes {
        if fs::read(patched_sb.path().join(rel)).ok() != *orig_bytes {
            push_rlvr_finding(
                findings, "rlvr_f2p", "RLVR_UNSAFE_GOLD_PATCH", "error", rel.clone(), None, None,
                format!("`--gold-patch` altered configured runner script `{}` inside sandbox (blocked fail-closed).", rel),
                "Remove all edits to configured external runner scripts from `--gold-patch`.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(),
                gold_patch_bytes.clone(), effective_trust,
            )));
        }
    }

    if apply_code == 124 || apply_code == SPAWN_ERROR_EXIT_CODE {
        push_rlvr_finding(
            findings, "rlvr_f2p", "RLVR_GOLD_PATCH_APPLY_ERROR", "error",
            gp_path.display().to_string(), None, None,
            format!("`git apply` timed out or failed to spawn (code {}): {}", apply_code, apply_err.trim()),
            "Ensure `git` is available and increase `--git-timeout-secs`.",
        );
        return Err(Box::new(rlvr_infra_error(
            t0, git_present, git_hygiene_ok, test_integrity_ok, base_f2p_ok,
            std::mem::take(findings), audited_files_set.iter().cloned().collect(),
            gold_patch_bytes.clone(), effective_trust,
        )));
    }

    if !apply_ok {
        let diag = format!("{} {}", apply_out.trim(), apply_err.trim());
        push_rlvr_finding(
            findings, "rlvr_f2p", "RLVR_GOLD_PATCH_APPLY_FAILED", "error",
            gp_path.display().to_string(), None, None,
            format!("`git apply` failed on sandbox copy (exit {}): {}", apply_code, diag.lines().take(5).collect::<Vec<_>>().join(" | ")),
            "Verify `--gold-patch` applies cleanly against the base workspace.",
        );
        return Ok((false, None));
    }

    let (gold_ok, gold_fails) = run_tests_structured_in_sandbox(
        patched_sb.path(), repo_path, resolved_tests, None, None, runners_cfg, RunnerPhase::Baseline, &patched_sb,
    );
    if !gold_ok {
        for (ft, res) in gold_fails {
            let code_str = if is_rlvr_exec_infra_error(&res) {
                "RLVR_MUTATION_PROOF_ERROR"
            } else {
                "RLVR_GOLD_PATCH_FAILS_TESTS"
            };
            push_rlvr_finding(
                findings, "rlvr_f2p", code_str, "error", ft, None, None,
                format!("Test failed after applying `--gold-patch` (exit {}, protocol={:?}): {}", res.exit_code, res.protocol_status, res.output.lines().take(5).collect::<Vec<_>>().join(" | ")),
                "Fix the task tests, runner adapter, or `--gold-patch` so all task tests pass on gold.",
            );
        }
        return Ok((false, None));
    }

    Ok((true, Some(patched_sb)))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_check4_gold_patch(
    repo_path: &Path,
    opts: &RlvrCertOptions,
    resolved_tests: &[String],
    adapter_scripts: &[String],
    runners_cfg: &RunnersConfig,
    trust_audit: &UntrustedConfigAudit,
    emitted_untrusted_protocol: bool,
    t0: Instant,
    git_present: bool,
    git_hygiene_ok: bool,
    test_integrity_ok: bool,
    effective_trust: bool,
    audited_files_set: &mut BTreeSet<String>,
    findings: &mut Vec<PrGateFinding>,
) -> Result<GoldPatchOutcome, Box<RlvrCertRunOutput>> {
    let Some(ref gp_path) = opts.gold_patch else {
        return Ok(GoldPatchOutcome {
            base_f2p_ok: None, gold_patch_baseline_ok: None, patched_sandbox: None,
            patch_hunks: BTreeMap::new(), gold_patch_bytes: None,
        });
    };

    const MAX_GOLD_PATCH_BYTES: u64 = 4 * 1024 * 1024;
    let raw_bytes = (|| -> Result<Vec<u8>, String> {
        let meta = fs::symlink_metadata(gp_path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("refusing symlink or non-regular file".to_string());
        }
        if meta.len() > MAX_GOLD_PATCH_BYTES {
            return Err(format!("exceeds {} byte limit", MAX_GOLD_PATCH_BYTES));
        }
        let mut buf = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(fs::File::open(gp_path).map_err(|e| e.to_string())?, MAX_GOLD_PATCH_BYTES + 1),
            &mut buf,
        ).map_err(|e| e.to_string())?;
        if (buf.len() as u64) > MAX_GOLD_PATCH_BYTES {
            return Err(format!("exceeded {} byte read cap", MAX_GOLD_PATCH_BYTES));
        }
        Ok(buf)
    })();
    let raw_bytes = match raw_bytes {
        Ok(b) => b,
        Err(e) => {
            push_rlvr_finding(
                findings, "rlvr", "GOLD_PATCH_READ_ERROR", "error", gp_path.display().to_string(), None, None,
                format!("Failed to read `--gold-patch` `{}`: {}", gp_path.display(), e),
                "Provide a valid readable unified diff file via `--gold-patch`.",
            );
            return Err(Box::new(rlvr_infra_error(
                t0, git_present, git_hygiene_ok, test_integrity_ok, None,
                std::mem::take(findings), audited_files_set.iter().cloned().collect(), None, effective_trust,
            )));
        }
    };

    let patch_txt = match std::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(_) => {
            push_rlvr_finding(
                findings, "rlvr", "RLVR_UNSAFE_GOLD_PATCH", "error", gp_path.display().to_string(), None, None,
                "`--gold-patch` is not valid UTF-8 text (binary patches are blocked).",
                "Provide a clean UTF-8 unified diff patch.",
            );
            return Ok(GoldPatchOutcome {
                base_f2p_ok: Some(false), gold_patch_baseline_ok: None, patched_sandbox: None,
                patch_hunks: BTreeMap::new(), gold_patch_bytes: None,
            });
        }
    };

    let patch_hunks = match validate_and_parse_gold_patch(patch_txt, resolved_tests, adapter_scripts) {
        Ok(hunks) => {
            for f in hunks.keys() {
                audited_files_set.insert(f.clone());
            }
            if !emitted_untrusted_protocol && !trust_audit.blocked_protocol_extensions.is_empty() {
                let matched_patch_protocol = hunks.keys().any(|p| {
                    Path::new(p).extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                        let dot = format!(".{}", ext.to_ascii_lowercase());
                        trust_audit.blocked_protocol_extensions.iter().any(|b| b.eq_ignore_ascii_case(&dot))
                    })
                });
                if matched_patch_protocol {
                    push_rlvr_finding(
                        findings, "security", "UNTRUSTED_CUSTOM_RUNNER_BLOCKED", "error", "rebut.toml", Some(1), None,
                        format!("Untrusted `[runners.protocol]` configuration stripped (fail-closed) for keys {:?} matching `--gold-patch` files.", trust_audit.blocked_protocol_keys),
                        "Pass `--trust-repo-config` ONLY on trusted repositories with unmodified `rebut.toml` and adapter scripts.",
                    );
                }
            }
            hunks
        }
        Err(msg) => {
            push_rlvr_finding(
                findings, "rlvr", "RLVR_UNSAFE_GOLD_PATCH", "error", gp_path.display().to_string(), None, None,
                msg,
                "Ensure `--gold-patch` is a clean repo-relative unified diff without traversal, C-escapes, symlinks, binary patches, governance edits, or test-file edits.",
            );
            return Ok(GoldPatchOutcome {
                base_f2p_ok: Some(false), gold_patch_baseline_ok: None, patched_sandbox: None,
                patch_hunks: BTreeMap::new(), gold_patch_bytes: None,
            });
        }
    };

    let gold_patch_bytes = Some(raw_bytes);
    let base_f2p_ok = Some(run_base_f2p_check(
        repo_path, resolved_tests, runners_cfg, t0, git_present, git_hygiene_ok,
        test_integrity_ok, audited_files_set, &gold_patch_bytes, effective_trust, findings,
    )?);

    let (gold_ok, patched_sandbox) = apply_and_verify_gold_patch(
        repo_path, gp_path, gold_patch_bytes.as_deref().unwrap_or(&[]), resolved_tests,
        adapter_scripts, runners_cfg, opts.git_timeout_secs, t0, git_present, git_hygiene_ok,
        test_integrity_ok, base_f2p_ok, audited_files_set, &gold_patch_bytes, effective_trust, findings,
    )?;

    Ok(GoldPatchOutcome {
        base_f2p_ok,
        gold_patch_baseline_ok: Some(gold_ok),
        patched_sandbox,
        patch_hunks,
        gold_patch_bytes,
    })
}

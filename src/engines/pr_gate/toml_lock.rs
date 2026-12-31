//! Pillar 2A: Semantic base-vs-head `rebut.toml` self-tamper lock & monotonic fallback config.

use super::diff_setup::PreparedPrContext;
use super::trust_lock::enforce_runner_trust_policy;
use super::types::{PrGateFinding, PrGateOptions};
use crate::analyzers::git_diff::{
    git_show_bytes_at_ref, git_show_file_at_ref, normalize_security_rel_path,
};
use crate::foundation::config::RebutConfig;
use crate::foundation::text::normalize_rel_path;
use std::collections::HashSet;

pub(super) struct LockedPrConfig {
    pub(super) effective_trust: bool,
    pub(super) effective_config_bytes: Option<Vec<u8>>,
}

/// Semantic base-vs-head `rebut.toml` self-tamper check: catches deletion/rename of existing
/// `rebut.toml`, addition/modification of `[runners.custom]`/`[runners.protocol.*]` or
/// `sandbox_env_allowlist`, and any weakening of security controls regardless of formatting.
fn audit_rebut_toml_semantic_tamper(
    base_cfg_opt: Option<&RebutConfig>,
    prop_cfg_opt: Option<&RebutConfig>,
) -> Vec<PrGateFinding> {
    let mut findings = Vec::new();
    let push_err = |out: &mut Vec<PrGateFinding>, msg: String| {
        out.push(PrGateFinding {
            category: "security".to_string(),
            code: "UNTRUSTED_REBUT_CONFIG_MODIFIED".to_string(),
            severity: "error".to_string(),
            file: "rebut.toml".to_string(),
            line: Some(1),
            symbol: None,
            message: msg,
            remediation: Some(
                "Revert unauthorized security/runner edits to `rebut.toml`; governance configuration changes require human review outside untrusted PR execution."
                    .to_string(),
            ),
            witness: None,
        });
    };

    match (base_cfg_opt, prop_cfg_opt) {
        (Some(_), None) => {
            push_err(
                &mut findings,
                "`rebut.toml` was deleted or renamed away in this PR, silently disabling repository gate policy.".to_string(),
            );
            return findings;
        }
        (None, None) => return findings,
        _ => {}
    }

    let default_cfg = RebutConfig::default();
    let base = base_cfg_opt.unwrap_or(&default_cfg);
    let prop = prop_cfg_opt.unwrap_or(&default_cfg);

    if prop.runners.custom != base.runners.custom {
        push_err(
            &mut findings,
            "`rebut.toml` modified `[runners.custom]` in this PR (blocked to prevent untrusted RCE)."
                .to_string(),
        );
    }
    if prop.runners.protocol != base.runners.protocol {
        push_err(
            &mut findings,
            "`rebut.toml` modified `[runners.protocol.*]` in this PR (blocked to prevent untrusted protocol runner RCE)."
                .to_string(),
        );
    }
    let added_env: Vec<&String> = prop
        .runners
        .sandbox_env_allowlist
        .iter()
        .filter(|k| {
            !base
                .runners
                .sandbox_env_allowlist
                .iter()
                .any(|b| b.eq_ignore_ascii_case(k))
        })
        .collect();
    if !added_env.is_empty() {
        push_err(
            &mut findings,
            format!(
                "`rebut.toml` added `[runners].sandbox_env_allowlist` key(s) {:?} in this PR (blocked to prevent CI secret exfiltration).",
                added_env
            ),
        );
    }
    if (base.runners.sandbox && !prop.runners.sandbox)
        || (base.runners.sandbox_baseline && !prop.runners.sandbox_baseline)
    {
        push_err(
            &mut findings,
            "`rebut.toml` disabled `[runners].sandbox` or `sandbox_baseline` in this PR."
                .to_string(),
        );
    }
    if (base.gate.forbid_ai_shortcuts && !prop.gate.forbid_ai_shortcuts)
        || (base.gate.enforce_on_stop && !prop.gate.enforce_on_stop)
        || (base.gate.mode == "strict" && prop.gate.mode != "strict")
        || prop.gate.min_gradual_kill_rate + 1e-9 < base.gate.min_gradual_kill_rate
        || (!base.gate.skip_io_bound && prop.gate.skip_io_bound)
    {
        push_err(
            &mut findings,
            "`rebut.toml` weakened `[gate]` enforcement controls (`mode`, `forbid_ai_shortcuts`, `enforce_on_stop`, `min_gradual_kill_rate`, or `skip_io_bound`).".to_string(),
        );
    }
    let removed_hr: Vec<&String> = base
        .gate
        .high_risk_paths
        .iter()
        .filter(|p| !prop.gate.high_risk_paths.contains(*p))
        .collect();
    if !removed_hr.is_empty() {
        push_err(
            &mut findings,
            format!(
                "`rebut.toml` removed `[gate].high_risk_paths` glob(s) {:?} in this PR.",
                removed_hr
            ),
        );
    }
    let norm_set = |v: &[String]| -> HashSet<String> {
        v.iter().map(|s| normalize_rel_path(s)).collect()
    };
    let weakened_layers = base.architecture_layers.iter().any(|bl| {
        !prop.architecture_layers.iter().any(|pl| {
            if pl.name != bl.name {
                return false;
            }
            let prop_globs = norm_set(&pl.globs);
            let prop_forbid = norm_set(&pl.forbid_imports);
            bl.globs
                .iter()
                .all(|g| prop_globs.contains(&normalize_rel_path(g)))
                && bl
                    .forbid_imports
                    .iter()
                    .all(|f| prop_forbid.contains(&normalize_rel_path(f)))
        })
    });
    if weakened_layers {
        push_err(
            &mut findings,
            "`rebut.toml` removed or weakened `[[architecture_layers]]` / `[[architecture.layers]]` rules (`globs` or `forbid_imports`) in this PR."
                .to_string(),
        );
    }
    if prop.project.state_mode != base.project.state_mode {
        push_err(
            &mut findings,
            format!(
                "`rebut.toml` altered `[project].state_mode` (`{}` -> `{}`) in this PR, which can redirect certified test_graph and state storage.",
                base.project.state_mode, prop.project.state_mode
            ),
        );
    }
    if prop.runners.min_timeout_ms < base.runners.min_timeout_ms
        || prop.runners.max_timeout_ms < base.runners.max_timeout_ms
        || prop.runners.timeout_multiplier < base.runners.timeout_multiplier
        || prop.runners.fast_baseline_ms < base.runners.fast_baseline_ms
        || prop.runners.slow_baseline_skip_ms < base.runners.slow_baseline_skip_ms
    {
        push_err(
            &mut findings,
            "`rebut.toml` reduced runner timeout or baseline budget bounds (`min_timeout_ms`, `max_timeout_ms`, `timeout_multiplier`, `fast_baseline_ms`, or `slow_baseline_skip_ms`) in this PR."
                .to_string(),
        );
    }

    findings
}

fn build_monotonic_new_rebut_config(
    prop_cfg: RebutConfig,
    prop_raw: Option<String>,
) -> (RebutConfig, Option<Vec<u8>>) {
    let mut safe_cfg = RebutConfig::default();
    let mut strengthened = false;
    if prop_cfg.gate.mode == "strict" {
        safe_cfg.gate.mode = "strict".to_string();
        strengthened = true;
    }
    if prop_cfg.gate.min_gradual_kill_rate > safe_cfg.gate.min_gradual_kill_rate {
        safe_cfg.gate.min_gradual_kill_rate = prop_cfg.gate.min_gradual_kill_rate;
        strengthened = true;
    }
    for p in prop_cfg.gate.high_risk_paths {
        if !safe_cfg.gate.high_risk_paths.contains(&p) {
            safe_cfg.gate.high_risk_paths.push(p);
            strengthened = true;
        }
    }
    for layer in prop_cfg.architecture_layers {
        safe_cfg.architecture_layers.push(layer);
        strengthened = true;
    }
    if !prop_cfg.gate.skip_io_bound {
        safe_cfg.gate.skip_io_bound = false;
        strengthened = true;
    }
    if prop_cfg.runners.fast_baseline_ms > safe_cfg.runners.fast_baseline_ms {
        safe_cfg.runners.fast_baseline_ms = prop_cfg.runners.fast_baseline_ms;
        strengthened = true;
    }
    if prop_cfg.runners.slow_baseline_skip_ms > safe_cfg.runners.slow_baseline_skip_ms {
        safe_cfg.runners.slow_baseline_skip_ms = prop_cfg.runners.slow_baseline_skip_ms;
        strengthened = true;
    }
    safe_cfg.runners.slow_baseline_skip_ms = safe_cfg
        .runners
        .slow_baseline_skip_ms
        .max(safe_cfg.runners.fast_baseline_ms);
    let bytes = if strengthened {
        prop_raw.map(String::into_bytes)
    } else {
        None
    };
    (safe_cfg, bytes)
}

pub(super) fn lock_config_and_enforce_trust(
    ctx: &mut PreparedPrContext,
    opts: &PrGateOptions,
    findings: &mut Vec<PrGateFinding>,
) -> LockedPrConfig {
    let (rebut_toml_modified_in_diff, effective_config_bytes) =
        lock_rebut_toml_in_diff(ctx, findings);
    let effective_trust =
        enforce_runner_trust_policy(ctx, opts, rebut_toml_modified_in_diff, findings);
    LockedPrConfig {
        effective_trust,
        effective_config_bytes,
    }
}

fn lock_rebut_toml_in_diff(
    ctx: &mut PreparedPrContext,
    findings: &mut Vec<PrGateFinding>,
) -> (bool, Option<Vec<u8>>) {
    let rebut_toml_indices: Vec<usize> = ctx
        .diff
        .files
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            normalize_security_rel_path(&e.path) == "rebut.toml"
                || e.old_path
                    .as_deref()
                    .is_some_and(|op| normalize_security_rel_path(op) == "rebut.toml")
        })
        .map(|(i, _)| i)
        .collect();
    let rebut_toml_modified_in_diff = !rebut_toml_indices.is_empty();
    let mut base_rebut_cfg_for_fallback: Option<RebutConfig> = None;
    let mut monotonic_pr_rebut_bytes: Option<Vec<u8>> = None;

    if rebut_toml_modified_in_diff {
        for &idx in &rebut_toml_indices {
            let entry = &ctx.diff.files[idx];
            if entry.status != "D"
                && normalize_security_rel_path(&entry.path) == "rebut.toml"
                && normalize_rel_path(&entry.path) != "rebut.toml"
            {
                findings.push(PrGateFinding {
                    category: "security".to_string(),
                    code: "UNTRUSTED_REBUT_CONFIG_MODIFIED".to_string(),
                    severity: "error".to_string(),
                    file: entry.path.clone(),
                    line: Some(1),
                    symbol: None,
                    message: format!(
                        "Non-canonical governance config path `{}` added/modified in PR (blocked to prevent case-sensitivity shadowing of `rebut.toml`).",
                        entry.path
                    ),
                    remediation: Some(
                        "Remove non-canonical `rebut.toml` path variant; governance config must be lowercase `rebut.toml`."
                            .to_string(),
                    ),
                    witness: None,
                });
            }
        }

        let base_path_opt: Option<String> = rebut_toml_indices.iter().find_map(|&idx| {
            let e = &ctx.diff.files[idx];
            if e.old_path
                .as_deref()
                .is_some_and(|op| normalize_security_rel_path(op) == "rebut.toml")
            {
                e.old_path.clone()
            } else if e.status != "A" && normalize_security_rel_path(&e.path) == "rebut.toml" {
                Some(e.path.clone())
            } else {
                None
            }
        });
        let base_raw = base_path_opt
            .as_deref()
            .and_then(|bp| {
                ctx.git_blobs
                    .get(&(ctx.diff.merge_base.clone(), bp.to_string()))
                    .cloned()
                    .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, bp))
            })
            .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.merge_base, "rebut.toml"));

        let prop_path_opt: Option<String> = rebut_toml_indices.iter().find_map(|&idx| {
            let e = &ctx.diff.files[idx];
            if e.status != "D" && normalize_rel_path(&e.path) == "rebut.toml" {
                Some(e.path.clone())
            } else {
                None
            }
        });
        let prop_raw = prop_path_opt.as_deref().and_then(|pe| {
            if ctx.effective_worktree_mode {
                ctx.read_worktree_bounded(pe)
            } else {
                ctx.git_blobs
                    .get(&(ctx.diff.head_resolved.clone(), pe.to_string()))
                    .cloned()
                    .or_else(|| git_show_file_at_ref(&ctx.repo_root, &ctx.diff.head_resolved, pe))
                    .or_else(|| ctx.read_worktree_bounded(pe))
            }
        });

        let base_parsed = base_raw
            .as_deref()
            .and_then(|s| RebutConfig::parse_toml_checked(s).ok());
        if base_raw.is_some() && base_parsed.is_none() {
            findings.push(PrGateFinding {
                category: "security".to_string(),
                code: "UNTRUSTED_REBUT_CONFIG_MODIFIED".to_string(),
                severity: "error".to_string(),
                file: "rebut.toml".to_string(),
                line: Some(1),
                symbol: None,
                message: "Baseline `rebut.toml` at merge-base failed strict TOML/policy validation (fail-closed).".to_string(),
                remediation: Some("Fix baseline `rebut.toml` integrity on the target branch before modifying governance policy.".to_string()),
                witness: None,
            });
        }
        let prop_parsed = prop_raw
            .as_deref()
            .and_then(|s| RebutConfig::parse_toml_checked(s).ok());
        if prop_raw.is_some() && prop_parsed.is_none() {
            findings.push(PrGateFinding {
                category: "security".to_string(),
                code: "UNTRUSTED_REBUT_CONFIG_MODIFIED".to_string(),
                severity: "error".to_string(),
                file: "rebut.toml".to_string(),
                line: Some(1),
                symbol: None,
                message: "Proposed `rebut.toml` in PR failed strict TOML/policy validation (fail-closed).".to_string(),
                remediation: Some("Fix invalid TOML or policy values in `rebut.toml`.".to_string()),
                witness: None,
            });
        }
        let tamper_issues =
            audit_rebut_toml_semantic_tamper(base_parsed.as_ref(), prop_parsed.as_ref());
        let no_semantic_tamper = tamper_issues.is_empty();
        findings.extend(tamper_issues);
        if let Some(base_cfg) = base_parsed {
            base_rebut_cfg_for_fallback = Some(base_cfg);
        } else if base_raw.is_none() {
            let (safe_cfg, mono_bytes) = if no_semantic_tamper
                && let Some(prop_cfg) = prop_parsed
            {
                build_monotonic_new_rebut_config(prop_cfg, prop_raw)
            } else {
                (RebutConfig::default(), None)
            };
            monotonic_pr_rebut_bytes = mono_bytes;
            base_rebut_cfg_for_fallback = Some(safe_cfg);
        }
        ctx.cfg = base_rebut_cfg_for_fallback.unwrap_or_default();
    }

    let effective_config_bytes = if rebut_toml_modified_in_diff {
        git_show_bytes_at_ref(&ctx.repo_root, &ctx.diff.merge_base, "rebut.toml")
            .or(monotonic_pr_rebut_bytes)
    } else {
        ctx.head_rebut_toml_bytes.clone()
    };

    (rebut_toml_modified_in_diff, effective_config_bytes)
}

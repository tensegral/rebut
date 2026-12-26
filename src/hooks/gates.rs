use super::HookOutcome;
use super::policy::{
    ResolvedRepoPath, classify_state_path, enforce_agent_role_firewall, extract_hook_fields,
    is_high_risk_configured_path, is_protected_governance_path, is_skill_or_rule_file,
    resolve_canonical_repo_path,
};
use super::shell_parser::{
    enforce_always_on_shell_guard, enforce_bash_role_firewall, is_raw_test_runner_command,
};
use crate::ast_graph::{
    detect_language_for_ext, is_test_file_path, parse_source_content, read_bounded_source_file,
    sanitize_repo_relative_path, suggest_test_file,
};
use crate::blueprint::{assess_file_risk_tier, generate_blueprint, is_non_code_or_doc_path};
use crate::code_guard::check_code_files;
use crate::config::{
    RebutConfig, SessionState, normalize_rel_path, normalized_ast_sha256, now_utc_iso8601,
    sha256_hex,
};
use crate::models::SpecLockEntry;
use crate::skill_graph::record_learned_skill_binding;
use crate::spec_manager::{
    auto_capture_gradual_spec, compute_contract_sha256, load_module_spec,
    load_snapshots_for_source, parse_spec_markdown, record_spec_snapshot, source_file_from_spec,
    spec_file_for_source,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;

fn extract_proposed_full_test_content(
    repo_path: &Path,
    rel_file: &str,
    stdin_payload: &str,
) -> Result<Option<String>, String> {
    let val = match serde_json::from_str::<Value>(stdin_payload) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    if let Some(c) = val["tool_input"]["content"]
        .as_str()
        .or_else(|| val["tool_input"]["CodeContent"].as_str())
        .or_else(|| val["content"].as_str())
        .or_else(|| val["CodeContent"].as_str())
    {
        return Ok(Some(crate::config::normalize_line_endings(c)));
    }
    let single_old = val["tool_input"]["old_string"]
        .as_str()
        .or_else(|| val["tool_input"]["old_text"].as_str())
        .or_else(|| val["tool_input"]["old_str"].as_str())
        .or_else(|| val["tool_input"]["TargetContent"].as_str())
        .or_else(|| val["old_string"].as_str())
        .or_else(|| val["old_str"].as_str());
    let single_new = val["tool_input"]["new_string"]
        .as_str()
        .or_else(|| val["tool_input"]["new_text"].as_str())
        .or_else(|| val["tool_input"]["new_str"].as_str())
        .or_else(|| val["tool_input"]["ReplacementContent"].as_str())
        .or_else(|| val["new_string"].as_str())
        .or_else(|| val["new_str"].as_str());
    let multi_edits = val["tool_input"]["edits"]
        .as_array()
        .or_else(|| val["tool_input"]["ReplacementChunks"].as_array())
        .or_else(|| val["edits"].as_array());

    if single_old.is_none() && single_new.is_none() && multi_edits.is_none() {
        return Ok(None);
    }

    let abs_p = repo_path.join(rel_file);
    let Some(disk_raw) = read_bounded_source_file(&abs_p) else {
        return Err(format!(
            "Cannot read existing test file `{}` on disk to verify patch edit (fail-closed).",
            rel_file
        ));
    };
    let mut disk = crate::config::normalize_line_endings(&disk_raw);

    if let (Some(old_s), Some(new_s)) = (single_old, single_new) {
        let old_norm = crate::config::normalize_line_endings(old_s);
        let new_norm = crate::config::normalize_line_endings(new_s);
        let replace_all = val["tool_input"]["replace_all"]
            .as_bool()
            .or_else(|| val["tool_input"]["AllowMultiple"].as_bool())
            .or_else(|| val["replace_all"].as_bool())
            .unwrap_or(false);
        if old_norm.is_empty() || !disk.contains(&old_norm) {
            return Err(format!(
                "Edit `old_string` did not match current test file `{}` on disk (fail-closed).",
                rel_file
            ));
        }
        disk = if replace_all {
            disk.replace(&old_norm, &new_norm)
        } else {
            disk.replacen(&old_norm, &new_norm, 1)
        };
        return Ok(Some(disk));
    }

    if let Some(edits) = multi_edits {
        if edits.is_empty() {
            return Err(format!(
                "Empty `edits` array targeting test file `{}` (fail-closed).",
                rel_file
            ));
        }
        for (idx, ed) in edits.iter().enumerate() {
            let (Some(old_s), Some(new_s)) = (
                ed["old_string"]
                    .as_str()
                    .or_else(|| ed["old_text"].as_str())
                    .or_else(|| ed["old_str"].as_str())
                    .or_else(|| ed["TargetContent"].as_str()),
                ed["new_string"]
                    .as_str()
                    .or_else(|| ed["new_text"].as_str())
                    .or_else(|| ed["new_str"].as_str())
                    .or_else(|| ed["ReplacementContent"].as_str()),
            ) else {
                return Err(format!(
                    "Malformed edit entry #{} targeting test file `{}` (fail-closed).",
                    idx + 1,
                    rel_file
                ));
            };
            let old_norm = crate::config::normalize_line_endings(old_s);
            let new_norm = crate::config::normalize_line_endings(new_s);
            let replace_all = ed["replace_all"]
                .as_bool()
                .or_else(|| ed["AllowMultiple"].as_bool())
                .or_else(|| val["tool_input"]["replace_all"].as_bool())
                .unwrap_or(false);
            if old_norm.is_empty() || !disk.contains(&old_norm) {
                return Err(format!(
                    "Multi-edit entry #{} `old_string` did not match test file `{}` on disk (fail-closed).",
                    idx + 1,
                    rel_file
                ));
            }
            disk = if replace_all {
                disk.replace(&old_norm, &new_norm)
            } else {
                disk.replacen(&old_norm, &new_norm, 1)
            };
        }
        return Ok(Some(disk));
    }

    Err(format!(
        "Unresolvable edit payload targeting test file `{}` (fail-closed).",
        rel_file
    ))
}


fn format_blueprint_brief(bp: &crate::models::CodeBlueprint) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "[REBUT BLUEPRINT | {} | risk={}]",
        bp.target_file, bp.risk_tier
    ));
    lines.push(format!(
        "Spec file: `{}` (exists={})",
        bp.spec_file, bp.spec_exists
    ));
    if !bp.applicable_layer_rules.is_empty() {
        lines.push(format!("Layer rules: {}", bp.applicable_layer_rules.join(" | ")));
    }
    if !bp.sibling_archetype.common_guards.is_empty() {
        lines.push(format!(
            "Mandatory Sibling Guards: {}",
            bp.sibling_archetype.common_guards.join(", ")
        ));
    }
    if let Some(ref ret) = bp.sibling_archetype.common_return_style {
        lines.push(format!("Module Return Style: {}", ret));
    }
    if !bp.allowed_env_keys.is_empty() {
        lines.push(format!(
            "Allowed .env.example Keys: {}",
            bp.allowed_env_keys.join(", ")
        ));
    }
    if !bp.skill_map.all_skills_summary.is_empty() {
        lines.push("File Skill Union Summary (applies_to):".to_string());
        for sk in &bp.skill_map.all_skills_summary {
            let scope_disp = if sk.applies_to.is_empty() {
                "*".to_string()
            } else {
                sk.applies_to.join(", ")
            };
            lines.push(format!(
                "  - {} [{}]: {}",
                sk.skill_id, scope_disp, sk.description
            ));
        }
    }
    if !bp.skill_map.file_bound_skills.is_empty() {
        lines.push("File-Level Bound Skills (inherited by all functions):".to_string());
        for sk in &bp.skill_map.file_bound_skills {
            lines.push(format!("  - {}: {}", sk.skill_id, sk.description));
        }
    }
    if !bp.skill_map.file_suggested_skills.is_empty() {
        lines.push("Module/File Suggested Skills:".to_string());
        for sk in &bp.skill_map.file_suggested_skills {
            lines.push(format!(
                "  - [{}] {}: {} ({})",
                sk.scope,
                sk.skill_id,
                sk.description,
                sk.matched_reasons.join(", ")
            ));
        }
    }
    if !bp.skill_map.functions.is_empty() {
        lines.push("Function Skill Map:".to_string());
        for f_map in &bp.skill_map.functions {
            if f_map.bound_skills.is_empty() && f_map.suggested_skills.is_empty() {
                continue;
            }
            lines.push(format!("  [{}]", f_map.symbol));
            for b in &f_map.bound_skills {
                lines.push(format!(
                    "    * [BOUND | {}] {}: {} ({})",
                    b.scope,
                    b.skill_id,
                    b.description,
                    b.matched_reasons.join(", ")
                ));
            }
            for s in &f_map.suggested_skills {
                lines.push(format!(
                    "    * [SUGGESTED | {}] {}: {} ({})",
                    s.scope,
                    s.skill_id,
                    s.description,
                    s.matched_reasons.join(", ")
                ));
            }
        }
    }
    if !bp.skill_map.all_skills_summary.is_empty() {
        lines.push(
            "Tip: Run `rebut skill show <skill_id>` to load 100% untruncated SKILL.md instructions for your current goal."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn format_read_blueprint_brief(
    repo_path: &Path,
    rel_file: &str,
    bp: &crate::models::CodeBlueprint,
    read_range: Option<(usize, usize)>,
) -> String {
    let mut out = format_blueprint_brief(bp);
    let abs = repo_path.join(rel_file);
    let Some(content) = read_bounded_source_file(&abs) else {
        return out;
    };
    let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return out;
    };

    let parsed = parse_source_content(&content, rel_file, lang);
    let matched_fns: Vec<&crate::models::FunctionSpan> = parsed
        .functions
        .iter()
        .filter(|f| {
            let short = f.name.split('.').next_back().unwrap_or(&f.name);
            if short.starts_with("test_") {
                return false;
            }
            if let Some((rs, re)) = read_range {
                f.end >= rs && f.start <= re
            } else {
                true
            }
        })
        .collect();

    if matched_fns.is_empty() {
        return out;
    }

    let snaps = load_snapshots_for_source(repo_path, rel_file);
    let test_store = crate::test_graph::load_test_graph_store(repo_path);
    let norm_rel = normalize_rel_path(rel_file);
    let expand_all = read_range.is_some() || matched_fns.len() <= 5;

    let mut card_lines = Vec::new();
    match read_range {
        Some((rs, re)) if re < usize::MAX => card_lines.push(format!(
            "\nInline Function Spec Cards (L{}-L{}, {} matched):",
            rs,
            re,
            matched_fns.len()
        )),
        Some((rs, _)) => card_lines.push(format!(
            "\nInline Function Spec Cards (from L{}, {} matched):",
            rs,
            matched_fns.len()
        )),
        None => card_lines.push(format!(
            "\nInline Function Spec Cards ({} functions, adaptive budget):",
            matched_fns.len()
        )),
    }

    let memory_map = crate::memory_cls::GraphMemoryManager::load_memory_map(repo_path);

    for fn_span in &matched_fns {
        let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
        let ast_hash = normalized_ast_sha256(&fn_span.source, lang);
        let contract = bp.structured_specs.iter().find(|fc| {
            fc.symbol == fn_span.name || fc.symbol.split('.').next_back() == Some(short)
        });

        let latest_snap = snaps.iter().rev().find(|s| {
            let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
            c == short || c == fn_span.name
        });
        let latest_tb = test_store.bindings.iter().find(|tb| {
            normalize_rel_path(&tb.source_file) == norm_rel
                && crate::skill_graph::symbols_match(&tb.symbol_id, &fn_span.name)
        });

        let mut is_drift = false;
        let status_badge = if let Some(snap) = latest_snap
            && let Some(ref sealed) = snap.ast_sha256
            && sealed != &ast_hash
        {
            is_drift = true;
            format!(
                "[SPEC_DRIFT ({}->{})]",
                &sealed[..sealed.len().min(8)],
                &ast_hash[..ast_hash.len().min(8)]
            )
        } else if let Some(tb) = latest_tb
            && tb.ast_sha256 != ast_hash
        {
            is_drift = true;
            format!(
                "[SPEC_DRIFT ({}->{})]",
                &tb.ast_sha256[..tb.ast_sha256.len().min(8)],
                &ast_hash[..ast_hash.len().min(8)]
            )
        } else if latest_snap.is_some_and(|s| {
            s.verification_state == "TITANIUM_VERIFIED"
                && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
        }) || latest_tb.is_some_and(|tb| tb.proof_grade == "TITANIUM" && tb.ast_sha256 == ast_hash)
        {
            "[TITANIUM]".to_string()
        } else if latest_snap.is_some_and(|s| {
            s.verification_state == "SILVER_VERIFIED"
                && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
        }) || latest_tb.is_some_and(|tb| tb.proof_grade == "SILVER" && tb.ast_sha256 == ast_hash)
        {
            "[SILVER]".to_string()
        } else if latest_snap.is_some_and(|s| {
            s.verification_state == "NO_MUTANTS_VERIFIED"
                && s.ast_sha256.as_deref() == Some(ast_hash.as_str())
        }) || latest_tb
            .is_some_and(|tb| tb.proof_grade == "NO_MUTANTS" && tb.ast_sha256 == ast_hash)
        {
            "[NO_MUTANTS]".to_string()
        } else if contract.is_some_and(|c| c.is_legacy_unverified) {
            "[LEGACY_DRAFT]".to_string()
        } else if contract.is_some() {
            "[DRAFT_SPEC]".to_string()
        } else {
            "[UNSPECIFIED]".to_string()
        };

        let lessons = crate::memory_cls::GraphMemoryManager::pinned_lessons_from_map(
            &memory_map,
            Some(&fn_span.function_id),
        );
        let expand_full = expand_all || is_drift || !lessons.is_empty();

        if expand_full {
            card_lines.push(format!(
                "  ### FUNC:{} (L{}-L{}) {}",
                fn_span.name, fn_span.start, fn_span.end, status_badge
            ));
            if let Some(c) = contract {
                if !c.intent.trim().is_empty() {
                    card_lines.push(format!("    Intent: {}", c.intent.trim()));
                }
                if !c.guards.is_empty() {
                    card_lines.push(format!("    Guards: {}", c.guards.join("; ")));
                }
                if !c.constants.is_empty() {
                    card_lines.push(format!("    Constants: {}", c.constants.join(", ")));
                }
                let inv = c.side_effects_and_invariants.trim();
                if !inv.is_empty() && !inv.eq_ignore_ascii_case("none") {
                    card_lines.push(format!("    Invariants: {}", inv));
                }
                if !c.canonical_cases.is_empty() {
                    let cases: Vec<&str> =
                        c.canonical_cases.iter().take(4).map(String::as_str).collect();
                    card_lines.push(format!("    Canonical Cases: {}", cases.join(" | ")));
                }
            } else {
                card_lines.push("    Spec: none (run `rebut spec upsert` to lock contract)".to_string());
            }
            for lesson in lessons.iter().take(2) {
                card_lines.push(format!("    CLS Pitfall: {}", lesson.lesson));
            }
        } else {
            let intent_brief = contract
                .map(|c| c.intent.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("no spec contract");
            card_lines.push(format!(
                "  - FUNC:{} (L{}-L{}) {}: {}",
                fn_span.name, fn_span.start, fn_span.end, status_badge, intent_brief
            ));
        }
    }

    if !expand_all {
        card_lines.push(
            "  (Read with offset/limit or run `rebut spec show FUNC:<name>` to expand full 8-field cards.)"
                .to_string(),
        );
    }
    out.push_str(&card_lines.join("\n"));
    out
}

fn compute_file_fn_hashes(
    repo_path: &Path,
    rel_file: &str,
) -> HashMap<String, String> {
    let abs = repo_path.join(rel_file);
    let Some(content) = read_bounded_source_file(&abs) else {
        return HashMap::new();
    };
    let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return HashMap::new();
    };
    let parsed = parse_source_content(&content, rel_file, lang);
    let mut map = HashMap::new();
    for f in parsed.functions {
        map.insert(f.name, sha256_hex(f.source.trim().as_bytes()));
    }
    map
}

fn detect_changed_functions(
    old_hashes: &HashMap<String, String>,
    new_content: &str,
    rel_file: &str,
    lang: &str,
) -> (Vec<String>, bool) {
    let parsed = parse_source_content(new_content, rel_file, lang);
    let has_any_fn = !parsed.functions.is_empty();
    let mut changed = Vec::new();
    for f in parsed.functions {
        let h = sha256_hex(f.source.trim().as_bytes());
        if old_hashes.get(&f.name) != Some(&h) {
            changed.push(f.name);
        }
    }
    (changed, has_any_fn)
}

fn learn_skills_for_edit(
    repo_path: &Path,
    rel_file: &str,
    old_hashes: &HashMap<String, String>,
    new_content: &str,
    active_skills: &[String],
    reason_prefix: &str,
) {
    if active_skills.is_empty() {
        return;
    }
    let ext = Path::new(rel_file)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("py");
    let Some(lang) = detect_language_for_ext(ext) else {
        return;
    };
    let (changed_fns, has_any_fn) = detect_changed_functions(old_hashes, new_content, rel_file, lang);
    if !changed_fns.is_empty() {
        for sk in active_skills {
            for fn_name in &changed_fns {
                let sym = format!("FUNC:{}", fn_name);
                if let Err(e) = record_learned_skill_binding(
                    repo_path,
                    sk,
                    rel_file,
                    Some(&sym),
                    &format!("{} ({}::{})", reason_prefix, rel_file, sym),
                ) {
                    crate::diag::warn("state", e);
                }
            }
        }
    } else if !has_any_fn {
        for sk in active_skills {
            if let Err(e) = record_learned_skill_binding(
                repo_path,
                sk,
                rel_file,
                None,
                &format!("{} ({})", reason_prefix, rel_file),
            ) {
                crate::diag::warn("state", e);
            }
        }
    }
}

fn gather_modified_source_files(repo_path: &Path, state: &SessionState) -> Vec<String> {
    let mut set = HashSet::new();
    let mut out = Vec::new();

    for f in &state.modified_files {
        let norm = normalize_rel_path(f);
        if !norm.is_empty()
            && !is_test_file_path(&norm)
            && !is_non_code_or_doc_path(&norm)
            && repo_path.join(&norm).is_file()
            && set.insert(norm.clone())
        {
            out.push(norm);
        }
    }

    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = Command::new("git").args(&args).current_dir(repo_path).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line)
                        && !is_test_file_path(&safe)
                        && !is_non_code_or_doc_path(&safe)
                        && repo_path.join(&safe).is_file()
                        && set.insert(safe.clone())
                    {
                        out.push(safe);
                    }
                }
            }
        }
    }

    out.sort();
    out
}

fn normalize_case_for_spec_diff(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_breaking_reason_for_symbol(spec_txt: &str, symbol: &str) -> Option<String> {
    let short = symbol.split('.').next_back().unwrap_or(symbol);
    let mut in_target_block = false;
    let mut in_header = true;
    let mut block_lines: Vec<&str> = Vec::new();
    let mut header_lines: Vec<&str> = Vec::new();

    for line in spec_txt.lines() {
        let trimmed = line.trim();
        if let Some(h) = trimmed.strip_prefix("## ") {
            in_header = false;
            if let Some(raw_sym) = h.trim().strip_prefix("FUNC:") {
                let sym_clean = raw_sym
                    .replace("[LEGACY_UNVERIFIED]", "")
                    .trim()
                    .trim_matches('`')
                    .to_string();
                let sym_short = sym_clean.split('.').next_back().unwrap_or(&sym_clean);
                in_target_block = sym_clean == symbol || sym_short == short;
                continue;
            }
            in_target_block = false;
            continue;
        }
        if in_header {
            header_lines.push(line);
        } else if in_target_block {
            block_lines.push(line);
        }
    }

    let parse_lines = |lines: &[&str]| -> Option<String> {
        for line in lines {
            let trimmed = line.trim();
            let lower = trimmed.to_ascii_lowercase();
            if let Some(rest) = trimmed
                .strip_prefix("- **")
                .or_else(|| trimmed.strip_prefix("* **"))
                && let Some((key, val)) = rest.split_once("**:")
                && key.trim().eq_ignore_ascii_case("breaking reason")
            {
                let v = val.trim().trim_matches('`').trim();
                if !v.is_empty() && !matches!(v.to_ascii_lowercase().as_str(), "none" | "n/a" | "-") {
                    return Some(v.to_string());
                }
            }
            if let Some(pos) = lower.find("<!-- allow-breaking:") {
                let after = &trimmed[pos + "<!-- allow-breaking:".len()..];
                let inner = after.split("-->").next().unwrap_or(after).trim();
                if !inner.is_empty()
                    && !matches!(inner.to_ascii_lowercase().as_str(), "none" | "n/a" | "-")
                {
                    return Some(inner.to_string());
                }
            }
        }
        None
    };

    parse_lines(&block_lines).or_else(|| parse_lines(&header_lines))
}

fn is_binding_qualifying_for_stop(
    repo_path: &Path,
    tb: &crate::models::TestProofBinding,
    ast_hash: &str,
    risk_tier: &str,
) -> bool {
    if tb.ast_sha256 != ast_hash {
        return false;
    }
    let tf = normalize_rel_path(&tb.test_file);
    let disk_test_content = if !tf.is_empty() {
        read_bounded_source_file(&repo_path.join(&tf))
    } else {
        None
    };
    if !tb.verified_test_functions.is_empty() {
        let Some(ref tc) = disk_test_content else {
            return false;
        };
        if crate::test_integrity::binding_has_test_drift(tb, tc) {
            return false;
        }
    }
    let has_real_assertions = if !tb.verified_test_functions.is_empty() {
        tb.verified_test_functions.iter().any(|f| f.has_assertions)
    } else {
        !tf.is_empty()
            && disk_test_content
                .as_deref()
                .is_some_and(|tc| crate::mutation_gate::test_content_has_assertions(tc, &tf))
    };
    let entry_trap_passed = tb.mutation_gate_status.as_deref() == Some("verified_no_mutants");
    crate::models::is_proof_qualifying(
        &tb.proof_grade,
        tb.mutation_score,
        risk_tier,
        has_real_assertions,
        entry_trap_passed,
    )
}

pub(super) fn collect_unverified_modified_function_cmds(
    repo_path: &Path,
    state: &SessionState,
    test_store: &crate::test_graph::TestGraphStore,
    candidates: &[String],
) -> Vec<String> {
    let mut missing_verify_cmds = Vec::new();
    for rel_file in candidates {
        let abs = repo_path.join(rel_file);
        let Some(content) = read_bounded_source_file(&abs) else {
            continue;
        };
        let f_risk = assess_file_risk_tier(repo_path, rel_file, Some(&content), 0);
        if f_risk == "LOW" {
            continue;
        }
        let ext = abs.extension().and_then(|s| s.to_str()).unwrap_or("py");
        let Some(lang) = detect_language_for_ext(ext) else {
            continue;
        };
        let parsed = parse_source_content(&content, rel_file, lang);
        let snaps = load_snapshots_for_source(repo_path, rel_file);
        let norm_rel = normalize_rel_path(rel_file);

        for fn_span in &parsed.functions {
            let short = fn_span.name.split('.').next_back().unwrap_or(&fn_span.name);
            if short.starts_with("test_")
                || matches!(short, "__init__" | "__repr__" | "new" | "default")
            {
                continue;
            }
            let reg_tests = crate::test_graph::get_registered_test_files(
                repo_path,
                rel_file,
                Some(&fn_span.name),
            );
            let target_test = reg_tests
                .first()
                .cloned()
                .unwrap_or_else(|| suggest_test_file(rel_file));
            let ast_hash = normalized_ast_sha256(&fn_span.source, lang);

            let matching_bindings: Vec<&crate::models::TestProofBinding> = test_store
                .bindings
                .iter()
                .filter(|tb| {
                    normalize_rel_path(&tb.source_file) == norm_rel
                        && crate::skill_graph::symbols_match(&tb.symbol_id, &fn_span.name)
                })
                .collect();

            let in_test_graph = matching_bindings
                .iter()
                .any(|tb| is_binding_qualifying_for_stop(repo_path, tb, &ast_hash, &f_risk));

            let has_non_qualifying_current_binding = !in_test_graph
                && matching_bindings
                    .iter()
                    .any(|tb| tb.ast_sha256 == ast_hash);

            let session_val = state
                .verified_targets
                .get(&format!("{}::{}", norm_rel, short))
                .or_else(|| state.verified_targets.get(&format!("{}::{}", norm_rel, fn_span.name)))
                .or_else(|| state.verified_targets.get(&format!("{}::FUNC:{}", norm_rel, short)))
                .or_else(|| state.verified_targets.get(&format!("{}::FUNC:{}", norm_rel, fn_span.name)))
                .or_else(|| state.verified_targets.get(&norm_rel));

            let in_session = session_val.is_some_and(|raw| {
                let grade = if let Some((g, hash)) = raw.split_once(':') {
                    if hash != ast_hash {
                        return false;
                    }
                    g
                } else {
                    raw.as_str()
                };
                match grade {
                    "TITANIUM" | "HUNK_NO_MUTANTS" => !has_non_qualifying_current_binding,
                    "SILVER" => in_test_graph && !has_non_qualifying_current_binding,
                    "NO_MUTANTS" => {
                        !has_non_qualifying_current_binding
                            && crate::models::is_proof_qualifying(
                                "NO_MUTANTS",
                                None,
                                &f_risk,
                                true,
                                true,
                            )
                    }
                    _ => false,
                }
            });

            let in_snapshot = snaps.iter().rev().any(|s| {
                let c = s.symbol_id.strip_prefix("FUNC:").unwrap_or(&s.symbol_id);
                if c != short && c != fn_span.name {
                    return false;
                }
                if s.ast_sha256.as_deref() != Some(ast_hash.as_str()) {
                    return false;
                }
                match s.verification_state.as_str() {
                    "TITANIUM_VERIFIED" => !has_non_qualifying_current_binding,
                    "SILVER_VERIFIED" => in_test_graph && !has_non_qualifying_current_binding,
                    "NO_MUTANTS_VERIFIED" => {
                        !has_non_qualifying_current_binding
                            && crate::models::is_proof_qualifying(
                                "NO_MUTANTS",
                                None,
                                &f_risk,
                                true,
                                true,
                            )
                    }
                    _ => false,
                }
            });

            if !in_session && !in_snapshot && !in_test_graph {
                missing_verify_cmds.push(format!(
                    "rebut verify-proof --target \"{}\" --test \"{}\" --file \"{}\" --mutation-check --json",
                    fn_span.function_id, target_test, rel_file
                ));
            }
        }
    }
    missing_verify_cmds
}

fn gather_test_files_for_blind_stop(
    repo_path: &Path,
    state: &SessionState,
    test_store: &crate::test_graph::TestGraphStore,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_if_test = |rel: &str| {
        let norm = normalize_rel_path(rel);
        if !norm.is_empty()
            && (is_test_file_path(&norm) || crate::test_graph::is_registered_test_file(repo_path, &norm))
            && repo_path.join(&norm).is_file()
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    };

    for tb in &test_store.bindings {
        push_if_test(&tb.test_file);
    }
    for f in &state.modified_files {
        push_if_test(f);
    }
    if repo_path.join(".git").exists() {
        for args in [
            vec!["diff", "--name-only", "HEAD", "--"],
            vec!["diff", "--cached", "--name-only", "--"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            if let Ok(cmd_out) = Command::new("git").args(&args).current_dir(repo_path).output()
                && cmd_out.status.success()
            {
                for line in String::from_utf8_lossy(&cmd_out.stdout).lines() {
                    if let Some(safe) = sanitize_repo_relative_path(repo_path, line) {
                        push_if_test(&safe);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

pub fn run_hook_event(repo_path: &Path, event: &str, stdin_payload: &str) -> HookOutcome {
    let ev_lower = event.trim().to_lowercase();
    let cfg = match RebutConfig::load_strict(repo_path) {
        Ok(c) => c,
        Err(err) => {
            let reason = format!(
                "INVALID_REBUT_TOML: {} Fix TOML syntax or `[gate].mode` (`gradual` | `strict`) in `rebut.toml`.",
                err
            );
            crate::diag::warn("config", &reason);
            crate::audit::record_audit_event(
                repo_path,
                "INVALID_REBUT_TOML",
                Some("rebut.toml"),
                None,
                &reason,
                None,
            );
            return HookOutcome {
                exit_code: 2,
                stdout_json: Some(json!({
                    "decision": "block",
                    "code": "INVALID_REBUT_TOML",
                    "reason": reason,
                })),
                stderr_msg: Some(reason),
            };
        }
    };

    match ev_lower.as_str() {
        "pre-tool" | "pretooluse" | "before-read-file" | "beforereadfile" => {
            let fields = extract_hook_fields(stdin_payload);
            let tool_name = fields.tool_name;
            let raw_file = fields.raw_file;
            let proposed = fields.proposed;
            let is_full_file = fields.is_full_file;
            let read_range = fields.read_range;
            let agent_role = fields.agent_role;

            let tool_l = tool_name.to_lowercase();
            let is_shell_tool = tool_l.contains("bash")
                || tool_l.contains("shell")
                || tool_l.contains("command")
                || tool_l.contains("terminal")
                || ev_lower.contains("shell");

            if is_shell_tool {
                if let Some(ref cmd_str) = fields.shell_command {
                    if let Some(blocked) = enforce_always_on_shell_guard(
                        repo_path,
                        &cfg,
                        agent_role.as_deref(),
                        cmd_str,
                    ) {
                        return blocked;
                    }
                    if let Some(ref role) = agent_role
                        && let Some(blocked) =
                            enforce_bash_role_firewall(repo_path, &cfg, role, cmd_str)
                    {
                        return blocked;
                    }
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let is_read =
                tool_l.contains("read") || tool_l.contains("view") || ev_lower.contains("read");
            let is_delete = tool_l.contains("delete") || tool_l.contains("remove");
            let is_patch_tool = tool_l.contains("patch");
            let is_write = tool_l.contains("write")
                || tool_l.contains("edit")
                || is_patch_tool
                || tool_l.contains("create_file")
                || is_delete
                || tool_l.contains("replace")
                || tool_l.contains("rename")
                || tool_l.contains("move")
                || tool_l.contains("copy");

            // Check any additional paths inside multi-file `apply_patch` payloads first
            if is_write {
                for extra_raw in &fields.extra_patch_paths {
                    let extra_sm = classify_state_path(repo_path, &cfg, extra_raw);
                    match resolve_canonical_repo_path(repo_path, extra_raw) {
                        ResolvedRepoPath::Outside(out_p) => {
                            if let Some(ref sm) = extra_sm {
                                if sm.is_protected_state {
                                    return HookOutcome::block(
                                        repo_path,
                                        "PROTECTED_GOVERNANCE_PATCH_WRITE",
                                        "PROTECTED_GOVERNANCE_PATH",
                                        "PreToolUse",
                                        agent_role.as_deref(),
                                        Some(&sm.display_path),
                                        format!(
                                            "REBUT GOVERNANCE GUARD: Patch targeting protected governance path `{}` is blocked (human-only).",
                                            sm.display_path
                                        ),
                                        "Governance ledgers and config files are human-only.",
                                    );
                                }
                            } else {
                                return HookOutcome::block(
                                    repo_path,
                                    "PATH_TRAVERSAL_PATCH_WRITE",
                                    "PATH_TRAVERSAL_BLOCKED",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(extra_raw),
                                    format!(
                                        "REBUT PATH TRAVERSAL GUARD: Patch path `{}` resolves outside repository (`{}`).",
                                        extra_raw,
                                        out_p.display()
                                    ),
                                    "Keep all file patches inside the repository root.",
                                );
                            }
                        }
                        ResolvedRepoPath::Unresolvable(_) => {
                            return HookOutcome::block(
                                repo_path,
                                "PATH_TRAVERSAL_PATCH_WRITE",
                                "PATH_TRAVERSAL_BLOCKED",
                                "PreToolUse",
                                agent_role.as_deref(),
                                Some(extra_raw),
                                format!(
                                    "REBUT PATH TRAVERSAL GUARD: Unresolvable patch target `{}` blocked (fail-closed).",
                                    extra_raw
                                ),
                                "Provide a valid repo-relative path.",
                            );
                        }
                        ResolvedRepoPath::Inside(ep) => {
                            if is_protected_governance_path(&cfg, &ep)
                                || extra_sm.as_ref().is_some_and(|m| m.is_protected_state)
                            {
                                return HookOutcome::block(
                                    repo_path,
                                    "PROTECTED_GOVERNANCE_PATCH_WRITE",
                                    "PROTECTED_GOVERNANCE_PATH",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(&ep),
                                    format!(
                                        "REBUT GOVERNANCE GUARD: Patch targeting protected governance path `{}` is blocked (human-only).",
                                        ep
                                    ),
                                    "Governance files are human-only and cannot be modified by agent patches.",
                                );
                            }
                            let ep_is_test = is_test_file_path(&ep)
                                || crate::test_graph::is_registered_test_file(repo_path, &ep);
                            let ep_is_rs = ep.to_ascii_lowercase().ends_with(".rs");
                            let ep_has_inline_rust = ep_is_rs
                                && (read_bounded_source_file(&repo_path.join(&ep)).is_some_and(
                                    |b| {
                                        !crate::test_integrity::extract_rust_inline_test_cases(
                                            &b, &ep,
                                        )
                                        .is_empty()
                                    },
                                ) || (is_patch_tool
                                    && (stdin_payload.contains("#[test]")
                                        || stdin_payload.contains("::test]")
                                        || stdin_payload.contains("::test(")
                                        || stdin_payload.contains("#[rstest"))));
                            if ep_is_test || ep_has_inline_rust {
                                return HookOutcome::block(
                                    repo_path,
                                    "OPAQUE_TEST_PATCH_BLOCK",
                                    "REGRESSION_TEST_DROPPED",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(&ep),
                                    format!(
                                        "REBUT TEST INTEGRITY GUARD: Multi-target or opaque `{}` targeting test/inline-test file `{}` is blocked (fail-closed).",
                                        tool_name, ep
                                    ),
                                    "Edit test files individually with Write/Edit tools providing explicit content/old_string/new_string so AST anti-tamper validation runs.",
                                );
                            }
                            if let Some(ref role) = agent_role {
                                let sp_pref = format!(
                                    "{}/",
                                    normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/')
                                );
                                let ep_spec = extra_sm.as_ref().is_some_and(|m| m.is_spec_doc)
                                    || (ep.starts_with(&sp_pref) && ep.ends_with(".spec.md"));
                                let ep_gov = extra_sm.as_ref().is_some_and(|m| m.is_governed_state);
                                let ep_prot =
                                    extra_sm.as_ref().is_some_and(|m| m.is_protected_state);
                                let ep_test = is_test_file_path(&ep)
                                    || crate::test_graph::is_registered_test_file(repo_path, &ep);
                                let ep_skill = is_skill_or_rule_file(&ep).is_some();
                                let ep_non_code = is_non_code_or_doc_path(&ep);
                                if let Some(blocked) = enforce_agent_role_firewall(
                                    repo_path,
                                    role,
                                    &ep,
                                    false,
                                    true,
                                    ep_spec,
                                    ep_gov,
                                    ep_prot,
                                    ep_test,
                                    ep_skill,
                                    ep_non_code,
                                ) {
                                    return blocked;
                                }
                            }
                        }
                    }
                }
            }

            let state_match = classify_state_path(repo_path, &cfg, &raw_file);
            let rel_file = match resolve_canonical_repo_path(repo_path, &raw_file) {
                ResolvedRepoPath::Inside(r) if r != "." => r,
                ResolvedRepoPath::Outside(out_p) => {
                    if let Some(sm) = state_match {
                        if is_write && sm.is_protected_state {
                            return HookOutcome::block(
                                repo_path,
                                "PROTECTED_GOVERNANCE_FILE_WRITE",
                                "PROTECTED_GOVERNANCE_PATH",
                                "PreToolUse",
                                agent_role.as_deref(),
                                Some(&sm.display_path),
                                format!(
                                    "REBUT GOVERNANCE GUARD: Direct write to protected governance path `{}` is blocked (human-only).",
                                    sm.display_path
                                ),
                                "Use sanctioned `rebut` CLI commands or ask a human operator.",
                            );
                        }
                        if let Some(ref role) = agent_role
                            && let Some(blocked) = enforce_agent_role_firewall(
                                repo_path,
                                role,
                                &sm.display_path,
                                is_read,
                                is_write,
                                sm.is_spec_doc,
                                sm.is_governed_state,
                                sm.is_protected_state,
                                false,
                                false,
                                true,
                            )
                        {
                            return blocked;
                        }
                        return HookOutcome {
                            exit_code: 0,
                            stdout_json: None,
                            stderr_msg: None,
                        };
                    }
                    if is_write || agent_role.as_deref() == Some("verifier_blind") {
                        return HookOutcome::block(
                            repo_path,
                            "PATH_TRAVERSAL_OUTSIDE_REPO",
                            "PATH_TRAVERSAL_BLOCKED",
                            "PreToolUse",
                            agent_role.as_deref(),
                            Some(&raw_file),
                            format!(
                                "REBUT PATH TRAVERSAL GUARD: Path `{}` resolves outside repository (`{}`).",
                                raw_file,
                                out_p.display()
                            ),
                            "Restrict file operations to paths inside the repository root.",
                        );
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                ResolvedRepoPath::Inside(_) | ResolvedRepoPath::Unresolvable(_) => {
                    if !raw_file.trim().is_empty()
                        && (is_write || agent_role.as_deref() == Some("verifier_blind"))
                    {
                        return HookOutcome::block(
                            repo_path,
                            "PATH_TRAVERSAL_UNRESOLVABLE",
                            "PATH_TRAVERSAL_BLOCKED",
                            "PreToolUse",
                            agent_role.as_deref(),
                            Some(&raw_file),
                            format!(
                                "REBUT PATH TRAVERSAL GUARD: Path `{}` could not be canonically resolved inside repository (fail-closed).",
                                raw_file
                            ),
                            "Provide a valid repo-relative path.",
                        );
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
            };

            let mut state = SessionState::load(repo_path);

            // Track SKILL.md / rule reads so subsequent code edits learn Skill -> File edges automatically
            let specs_prefix = format!(
                "{}/",
                normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/')
            );
            let is_spec_doc = state_match.as_ref().is_some_and(|m| m.is_spec_doc)
                || (rel_file.starts_with(&specs_prefix) && rel_file.ends_with(".spec.md"));
            let is_governed_state = state_match.as_ref().is_some_and(|m| m.is_governed_state);
            let is_protected_state = is_protected_governance_path(&cfg, &rel_file)
                || state_match.as_ref().is_some_and(|m| m.is_protected_state);
            let is_skill_doc = is_skill_or_rule_file(&rel_file).is_some();
            let is_test_doc = is_test_file_path(&rel_file)
                || crate::test_graph::is_registered_test_file(repo_path, &rel_file);
            let is_non_code_doc = is_non_code_or_doc_path(&rel_file);

            // ALWAYS-ON Protected Governance Path Guard — enforced EVEN in single-agent mode (`agent_role == None`)!
            if is_write && is_protected_state {
                return HookOutcome::block(
                    repo_path,
                    "PROTECTED_GOVERNANCE_FILE_WRITE",
                    "PROTECTED_GOVERNANCE_PATH",
                    "PreToolUse",
                    agent_role.as_deref(),
                    Some(&rel_file),
                    format!(
                        "REBUT GOVERNANCE GUARD: Direct write to protected governance path `{}` is blocked (human-only).",
                        rel_file
                    ),
                    "Governance files (`rebut.toml`, `.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/rules/**`, `.git/hooks/**`, `.github/workflows/rebut-gate.yml`, `.rebut/**`, `test_graph.json`, `.snapshots/**`) are human-only.",
                );
            }

            if let Some(ref role) = agent_role
                && let Some(blocked) = enforce_agent_role_firewall(
                    repo_path,
                    role,
                    &rel_file,
                    is_read,
                    is_write,
                    is_spec_doc,
                    is_governed_state,
                    is_protected_state,
                    is_test_doc,
                    is_skill_doc,
                    is_non_code_doc,
                )
            {
                return blocked;
            }

            if let Some(skill_id) = is_skill_or_rule_file(&rel_file) {
                SessionState::push_unique(&mut state.active_read_skills, &skill_id);
                if let Err(e) = state.save(repo_path) {
                    crate::diag::warn("state", e);
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            // Always allow editing structured spec docs
            if is_spec_doc {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            if is_test_doc {
                if is_write {
                    if is_delete {
                        return HookOutcome::block(
                            repo_path,
                            "TEST_FILE_DELETE_BLOCK",
                            "REGRESSION_TEST_DROPPED",
                            "PreToolUse",
                            agent_role.as_deref(),
                            Some(&rel_file),
                            format!(
                                "REBUT ADDITIVE REGRESSION GUARD BLOCKED: Deleting test file `{}` via `{}` is blocked.",
                                rel_file, tool_name
                            ),
                            "Do not delete test files while their corresponding source code exists.",
                        );
                    }
                    match extract_proposed_full_test_content(repo_path, &rel_file, stdin_payload) {
                        Err(err_reason) => {
                            return HookOutcome::block(
                                repo_path,
                                "UNRESOLVABLE_TEST_EDIT",
                                "REGRESSION_TEST_DROPPED",
                                "PreToolUse",
                                agent_role.as_deref(),
                                Some(&rel_file),
                                format!(
                                    "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): {}",
                                    rel_file, err_reason
                                ),
                                "Provide a valid full-file write or matching old_string/new_string edit so AST anti-tamper checks can run.",
                            );
                        }
                        Ok(None) if is_patch_tool || is_delete => {
                            return HookOutcome::block(
                                repo_path,
                                "OPAQUE_TEST_PATCH_BLOCK",
                                "REGRESSION_TEST_DROPPED",
                                "PreToolUse",
                                agent_role.as_deref(),
                                Some(&rel_file),
                                format!(
                                    "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): Opaque `{}` edits on test files (new or existing) cannot be AST-verified.",
                                    rel_file, tool_name
                                ),
                                "Use Write or Edit with explicit content/old_string/new_string on test files.",
                            );
                        }
                        Ok(Some(proposed_full)) => {
                            let mut reg_issues = crate::test_graph::audit_test_file_regression(
                                repo_path,
                                &rel_file,
                                &proposed_full,
                                &state.breaking_approved_targets,
                            );
                            if reg_issues.is_empty()
                                && !crate::test_graph::is_registered_test_file(repo_path, &rel_file)
                            {
                                let disk_baseline =
                                    read_bounded_source_file(&repo_path.join(&rel_file));
                                reg_issues.extend(
                                    crate::test_integrity::audit_test_diff_regression_with_repo(
                                        &rel_file,
                                        disk_baseline.as_deref(),
                                        Some(&proposed_full),
                                        false,
                                        None,
                                        &[],
                                        Some(repo_path),
                                    )
                                    .into_iter()
                                    .filter(|i| i.severity == "error"),
                                );
                            }
                            if !reg_issues.is_empty() {
                                let lines: Vec<String> = reg_issues
                                    .iter()
                                    .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                                    .collect();
                                let msg = format!(
                                    "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}`:\n{}",
                                    rel_file,
                                    lines.join("\n")
                                );
                                let mut outcome = HookOutcome::block(
                                    repo_path,
                                    "TEST_INTEGRITY_REGRESSION_BLOCK",
                                    "REGRESSION_TEST_DROPPED",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(&rel_file),
                                    msg,
                                    "Fix all test integrity/anti-tamper violations before editing the test file.",
                                );
                                if let Some(ref mut v) = outcome.stdout_json {
                                    v["issues"] = json!(reg_issues);
                                }
                                return outcome;
                            }
                        }
                        Ok(None) => {
                            // Fail-closed for opaque write schemas (e.g. unknown fields targeting a registered/existing test file)
                            if crate::test_graph::is_registered_test_file(repo_path, &rel_file)
                                || tool_l.contains("rename")
                                || tool_l.contains("move")
                                || tool_l.contains("copy")
                            {
                                return HookOutcome::block(
                                    repo_path,
                                    "UNRESOLVABLE_TEST_WRITE",
                                    "REGRESSION_TEST_DROPPED",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(&rel_file),
                                    format!(
                                        "REBUT ADDITIVE REGRESSION GUARD BLOCKED `{}` (FAIL-CLOSED): `{}` provided no verifiable test content.",
                                        rel_file, tool_name
                                    ),
                                    "Use Write/Edit with explicit content or old_string/new_string.",
                                );
                            }
                        }
                    }
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            // Also guard inline Rust `#[test]` / `#[tokio::test]` / `#[rstest]` inside `src/*.rs` files!
            if is_write && rel_file.to_ascii_lowercase().ends_with(".rs") {
                let disk_baseline = read_bounded_source_file(&repo_path.join(&rel_file));
                let has_disk_inline = disk_baseline.as_deref().is_some_and(|b| {
                    !crate::test_integrity::extract_rust_inline_test_cases(b, &rel_file).is_empty()
                });
                let patch_adds_inline_rust = is_patch_tool
                    && (stdin_payload.contains("#[test]")
                        || stdin_payload.contains("::test]")
                        || stdin_payload.contains("::test(")
                        || stdin_payload.contains("#[rstest"));
                if (has_disk_inline && (is_patch_tool || is_delete)) || patch_adds_inline_rust {
                    return HookOutcome::block(
                        repo_path,
                        "OPAQUE_INLINE_RUST_TEST_PATCH_BLOCK",
                        "REGRESSION_TEST_DROPPED",
                        "PreToolUse",
                        agent_role.as_deref(),
                        Some(&rel_file),
                        format!(
                            "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): Opaque `{}` on a Rust file containing inline `#[test]` cases cannot be AST-verified.",
                            rel_file, tool_name
                        ),
                        "Use Write/Edit with explicit content or old_string/new_string.",
                    );
                }
                match extract_proposed_full_test_content(repo_path, &rel_file, stdin_payload) {
                    Err(err_reason) if has_disk_inline => {
                        return HookOutcome::block(
                            repo_path,
                            "UNRESOLVABLE_INLINE_RUST_TEST_EDIT",
                            "REGRESSION_TEST_DROPPED",
                            "PreToolUse",
                            agent_role.as_deref(),
                            Some(&rel_file),
                            format!(
                                "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): {}",
                                rel_file, err_reason
                            ),
                            "Provide matching old_string/new_string or full file content so inline Rust test integrity can be verified.",
                        );
                    }
                    Ok(Some(proposed_full)) => {
                        let has_prop_inline = !crate::test_integrity::extract_rust_inline_test_cases(
                            &proposed_full,
                            &rel_file,
                        )
                        .is_empty();
                        if has_disk_inline || has_prop_inline {
                            let inline_issues: Vec<_> =
                                crate::test_integrity::audit_test_diff_regression_with_repo(
                                    &rel_file,
                                    disk_baseline.as_deref(),
                                    Some(&proposed_full),
                                    false,
                                    None,
                                    &[],
                                    Some(repo_path),
                                )
                                .into_iter()
                                .filter(|i| i.severity == "error")
                                .collect();
                            if !inline_issues.is_empty() {
                                let lines: Vec<String> = inline_issues
                                    .iter()
                                    .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                                    .collect();
                                let msg = format!(
                                    "REBUT INLINE RUST TEST GUARD BLOCKED `{}`:\n{}",
                                    rel_file,
                                    lines.join("\n")
                                );
                                let mut outcome = HookOutcome::block(
                                    repo_path,
                                    "INLINE_RUST_TEST_REGRESSION_BLOCK",
                                    "REGRESSION_TEST_DROPPED",
                                    "PreToolUse",
                                    agent_role.as_deref(),
                                    Some(&rel_file),
                                    msg,
                                    "Restore inline Rust `#[test]` attributes and assertions before editing.",
                                );
                                if let Some(ref mut v) = outcome.stdout_json {
                                    v["issues"] = json!(inline_issues);
                                }
                                return outcome;
                            }
                        }
                    }
                    Ok(None) if has_disk_inline => {
                        return HookOutcome::block(
                            repo_path,
                            "UNRESOLVABLE_INLINE_RUST_TEST_EDIT",
                            "REGRESSION_TEST_DROPPED",
                            "PreToolUse",
                            agent_role.as_deref(),
                            Some(&rel_file),
                            format!(
                                "REBUT INLINE RUST TEST GUARD BLOCKED `{}` (FAIL-CLOSED): `{}` provided no verifiable content for file containing inline `#[test]` cases.",
                                rel_file, tool_name
                            ),
                            "Use Write/Edit with explicit content or old_string/new_string.",
                        );
                    }
                    _ => {}
                }
            }

            if is_non_code_or_doc_path(&rel_file) {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            if is_read || (!is_write && !tool_l.is_empty()) {
                let bp = generate_blueprint(repo_path, &rel_file, None, "edit", None);
                let brief = format_read_blueprint_brief(repo_path, &rel_file, &bp, read_range);
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": brief,
                            "blueprint": bp,
                        }
                    })),
                    stderr_msg: None,
                };
            }

            // Write / Edit on a production source file
            let old_hashes = compute_file_fn_hashes(repo_path, &rel_file);
            state.pre_edit_fn_hashes.insert(rel_file.clone(), old_hashes.clone());
            if let Err(e) = state.save(repo_path) {
                crate::diag::warn("state", e);
            }

            if is_full_file
                && let Some(ref prop) = proposed
                && !state.active_read_skills.is_empty()
            {
                learn_skills_for_edit(
                    repo_path,
                    &rel_file,
                    &old_hashes,
                    prop,
                    &state.active_read_skills,
                    "Auto-learned by hook: read SKILL.md prior to editing function",
                );
            }

            let prelim_risk =
                assess_file_risk_tier(repo_path, &rel_file, proposed.as_deref(), 0);
            let strict_pre_gate = cfg.gate.mode.eq_ignore_ascii_case("strict")
                || is_high_risk_configured_path(&cfg, &rel_file);

            if !strict_pre_gate {
                SessionState::push_unique(&mut state.blueprinted_files, &rel_file);
                if let Err(e) = state.save(repo_path) {
                    crate::diag::warn("state", e);
                }
                let bp = generate_blueprint(repo_path, &rel_file, None, "edit", None);
                let brief = format_blueprint_brief(&bp);
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: Some(json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "additionalContext": format!(
                                "REBUT GRADUAL CAPTURE CONTEXT (non-blocking):\n{}",
                                brief
                            ),
                            "blueprint": bp,
                        }
                    })),
                    stderr_msg: None,
                };
            }

            if prelim_risk != "LOW"
                && cfg.project.cold_write_bounce
                && !state.blueprinted_files.contains(&rel_file)
                && !state.bounced_files.contains(&rel_file)
            {
                SessionState::push_unique(&mut state.bounced_files, &rel_file);
                SessionState::push_unique(&mut state.blueprinted_files, &rel_file);
                if let Err(e) = state.save(repo_path) {
                    crate::diag::warn("state", e);
                }

                let bp = generate_blueprint(repo_path, &rel_file, None, "create", None);
                let brief = format_blueprint_brief(&bp);
                let msg = format!(
                    "REBUT CONTROL GATE (ColdWriteBounce): Before writing `{}` blindly, review its active skills, layer rules, and sibling archetype below, then ensure `{}` is written first.\n\n{}",
                    rel_file, bp.spec_file, brief
                );
                crate::audit::record_audit_event_with_role(
                    repo_path,
                    "COLD_WRITE_BOUNCE",
                    agent_role.as_deref(),
                    Some(&rel_file),
                    None,
                    &msg,
                    Some(json!({ "risk_tier": prelim_risk, "spec_file": bp.spec_file })),
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "reason": msg,
                        "blueprint": bp,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            if prelim_risk != "LOW" && cfg.gate.spec_before_code {
                let expected_spec = spec_file_for_source(&cfg.project.specs_dir, &rel_file);
                let parsed_spec = load_module_spec(repo_path, &rel_file);
                let Some(spec_mod) = parsed_spec else {
                    let msg = format!(
                        "REBUT SPEC-BEFORE-CODE GATE: `{}` is `{}` risk and lacks a structured 8-field spec at `{}`. Create `{}` (via `rebut spec upsert` or Write) defining `# Module Spec` + `## FUNC:<symbol>` (`Signature`, `Intent`, `Inputs`, `Output & Errors`, `Guards`, `Constants`, `Side Effects & Invariants`, `Canonical Cases`) before editing production code.",
                        rel_file, prelim_risk, expected_spec, expected_spec
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        Some(&rel_file),
                        None,
                        &msg,
                        Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                        stderr_msg: Some(msg),
                    };
                };

                if !spec_mod.validation_errors.is_empty() {
                    let msg = format!(
                        "REBUT SPEC-BEFORE-CODE GATE: `{}` has incomplete 8-field spec errors: {:?}. Complete the spec before modifying `{}`.",
                        spec_mod.spec_file, spec_mod.validation_errors, rel_file
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        Some(&rel_file),
                        None,
                        &msg,
                        Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                        stderr_msg: Some(msg),
                    };
                }

                // If proposed code introduces non-test functions not yet covered in spec_mod, require spec update first
                if let Some(ref prop) = proposed {
                    let ext = Path::new(&rel_file)
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("py");
                    if let Some(lang) = detect_language_for_ext(ext) {
                        let prop_parsed = parse_source_content(prop, &rel_file, lang);
                        let mut missing_syms = Vec::new();
                        for f in &prop_parsed.functions {
                            let short = f.name.split('.').next_back().unwrap_or(&f.name);
                            if short.starts_with("test_")
                                || matches!(short, "__init__" | "__repr__" | "main" | "fmt")
                            {
                                continue;
                            }
                            let covered = spec_mod.functions.iter().any(|sf| {
                                sf.symbol == f.name
                                    || sf.symbol.split('.').next_back() == Some(short)
                            });
                            if !covered && (is_full_file || !prop_parsed.functions.is_empty()) {
                                missing_syms.push(f.name.clone());
                            }
                        }
                        if !missing_syms.is_empty() {
                            let msg = format!(
                                "REBUT SPEC-BEFORE-CODE GATE: New/modified function(s) {:?} in `{}` do not yet have `## FUNC:<name>` contracts in `{}`. Document their 8-field spec first.",
                                missing_syms, rel_file, spec_mod.spec_file
                            );
                            crate::audit::record_audit_event_with_role(
                                repo_path,
                                "HOOK_BLOCKED",
                                agent_role.as_deref(),
                                Some(&rel_file),
                                None,
                                &msg,
                                Some(json!({ "code": "SPEC_BEFORE_CODE", "hook_event": "PreToolUse" })),
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({ "decision": "block", "reason": msg })),
                                stderr_msg: Some(msg),
                            };
                        }
                    }
                }
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            }
        }

        "post-tool" | "posttooluse" | "after-file-edit" | "afterfileedit"
        | "after-shell-execution" | "aftershellexecution" => {
            let fields = extract_hook_fields(stdin_payload);
            let tool_l = fields.tool_name.to_lowercase();
            let is_shell_tool = tool_l.contains("bash")
                || tool_l.contains("shell")
                || tool_l.contains("command")
                || tool_l.contains("terminal")
                || ev_lower.contains("shell");

            if (is_shell_tool || fields.raw_file.trim().is_empty())
                && let Some(ref cmd_str) = fields.shell_command
                && is_raw_test_runner_command(cmd_str)
            {
                let state = SessionState::load(repo_path);
                let candidates = gather_modified_source_files(repo_path, &state);
                if !candidates.is_empty() {
                    let test_store = crate::test_graph::load_test_graph_store(repo_path);
                    let missing = collect_unverified_modified_function_cmds(
                        repo_path,
                        &state,
                        &test_store,
                        &candidates,
                    );
                    if !missing.is_empty() {
                        let msg = format!(
                            "REBUT TEST GOVERNANCE NUDGE: Raw test command (`{}`) ran while {} modified function(s) still lack TITANIUM AST mutation proof. Seal them before finishing:\n- {}",
                            cmd_str.trim(),
                            missing.len(),
                            missing.join("\n- ")
                        );
                        return HookOutcome {
                            exit_code: 0,
                            stdout_json: Some(json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "PostToolUse",
                                    "additionalContext": msg,
                                    "required_verifications": missing,
                                }
                            })),
                            stderr_msg: None,
                        };
                    }
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let raw_file = fields.raw_file;
            let state_match = classify_state_path(repo_path, &cfg, &raw_file);
            let rel_file_opt = match resolve_canonical_repo_path(repo_path, &raw_file) {
                ResolvedRepoPath::Inside(r) if r != "." => Some(r),
                ResolvedRepoPath::Outside(out_p) if state_match.is_none() => {
                    return HookOutcome::block(
                        repo_path,
                        "PATH_TRAVERSAL_POST_TOOL",
                        "PATH_TRAVERSAL_BLOCKED",
                        "PostToolUse",
                        fields.agent_role.as_deref(),
                        Some(&raw_file),
                        format!(
                            "REBUT PATH TRAVERSAL GUARD (PostToolUse): Path `{}` resolves outside repository (`{}`).",
                            raw_file,
                            out_p.display()
                        ),
                        "Keep file edits inside the repository root.",
                    );
                }
                _ => None,
            };

            let specs_prefix = format!("{}/", normalize_rel_path(&cfg.project.specs_dir).trim_end_matches('/'));
            let is_in_repo_spec = rel_file_opt
                .as_deref()
                .is_some_and(|r| r.starts_with(&specs_prefix) && r.ends_with(".spec.md"));
            let is_state_spec = state_match.as_ref().is_some_and(|m| m.is_spec_doc);

            if is_state_spec || is_in_repo_spec {
                let (spec_abs_path, spec_disp, src_rel) = if let Some(ref sm) = state_match
                    && sm.is_spec_doc
                {
                    let src_rel = sm
                        .source_rel_for_spec
                        .clone()
                        .unwrap_or_else(|| sm.display_path.clone());
                    (sm.abs_path.clone(), sm.display_path.clone(), src_rel)
                } else if let Some(ref rel_file) = rel_file_opt {
                    let src_rel = source_file_from_spec(&cfg.project.specs_dir, rel_file)
                        .unwrap_or_else(|| rel_file.clone());
                    (repo_path.join(rel_file), rel_file.clone(), src_rel)
                } else {
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                };

                if let Some(spec_txt) = read_bounded_source_file(&spec_abs_path) {
                    let parsed = parse_spec_markdown(&spec_txt, &spec_disp, &src_rel);
                    if !parsed.validation_errors.is_empty() {
                        let msg = format!(
                            "REBUT SPEC VALIDATION FAILED in `{}`: {:?}",
                            spec_disp, parsed.validation_errors
                        );
                        return HookOutcome {
                            exit_code: 0,
                            stdout_json: Some(json!({
                                "hookSpecificOutput": {
                                    "hookEventName": "PostToolUse",
                                    "additionalContext": msg,
                                    "validation_errors": parsed.validation_errors,
                                }
                            })),
                            stderr_msg: None,
                        };
                    }

                    // Detect breaking spec edits vs latest non-legacy snapshot before recording any snapshot
                    let existing_snaps = load_snapshots_for_source(repo_path, &parsed.source_file);
                    let mut breaking_reasons: HashMap<String, String> = HashMap::new();
                    for fc in &parsed.functions {
                        if fc.is_legacy_unverified {
                            continue;
                        }
                        if let Some(prev) = existing_snaps.iter().rfind(|s| {
                            crate::skill_graph::symbols_match(&s.symbol_id, &fc.symbol)
                                && !s.contract.is_legacy_unverified
                                && s.verification_state != "ARCHIVED"
                        }) {
                            let sig_changed =
                                prev.contract.signature.trim() != fc.signature.trim();
                            let new_cases_norm: HashSet<String> = fc
                                .canonical_cases
                                .iter()
                                .map(|c| normalize_case_for_spec_diff(c))
                                .collect();
                            let dropped_cases: Vec<String> = prev
                                .contract
                                .canonical_cases
                                .iter()
                                .filter(|c| {
                                    let nc = normalize_case_for_spec_diff(c);
                                    !nc.is_empty()
                                        && nc != "Pending human specification review"
                                        && !new_cases_norm.contains(&nc)
                                })
                                .cloned()
                                .collect();
                            if sig_changed || !dropped_cases.is_empty() {
                                let role_allowed = fields
                                    .agent_role
                                    .as_deref()
                                    .is_none_or(|r| matches!(r, "architect" | "planner"));
                                let reason_opt =
                                    extract_breaking_reason_for_symbol(&spec_txt, &fc.symbol);
                                if !role_allowed || reason_opt.is_none() {
                                    let msg = if !role_allowed {
                                        format!(
                                            "REBUT BREAKING SPEC CHANGE BLOCKED in `{}` (`FUNC:{}`): role `{}` is not permitted to make breaking spec edits.",
                                            spec_disp,
                                            fc.symbol,
                                            fields.agent_role.as_deref().unwrap_or("unknown")
                                        )
                                    } else {
                                        format!(
                                            "REBUT BREAKING SPEC CHANGE BLOCKED in `{}` (`FUNC:{}`): Signature or Canonical Cases were altered/removed without `- **Breaking Reason**: <reason>` or `<!-- allow-breaking: <reason> -->`.",
                                            spec_disp, fc.symbol
                                        )
                                    };
                                    crate::audit::record_audit_event_with_role(
                                        repo_path,
                                        "HOOK_BLOCKED",
                                        fields.agent_role.as_deref(),
                                        Some(&parsed.source_file),
                                        Some(&format!("FUNC:{}", fc.symbol)),
                                        &msg,
                                        Some(json!({
                                            "code": "BREAKING_SPEC_CHANGE",
                                            "hook_event": "PostToolUse",
                                            "signature_changed": sig_changed,
                                            "dropped_canonical_cases": dropped_cases,
                                        })),
                                    );
                                    return HookOutcome {
                                        exit_code: 2,
                                        stdout_json: Some(json!({
                                            "decision": "block",
                                            "code": "BREAKING_SPEC_CHANGE",
                                            "symbol": fc.symbol,
                                            "signature_changed": sig_changed,
                                            "dropped_canonical_cases": dropped_cases,
                                            "reason": msg,
                                        })),
                                        stderr_msg: Some(msg),
                                    };
                                }
                                if let Some(rsn) = reason_opt {
                                    breaking_reasons.insert(fc.symbol.clone(), rsn);
                                }
                            }
                        }
                    }

                    let mut state = SessionState::load(repo_path);
                    SessionState::push_unique(&mut state.updated_spec_files, &parsed.source_file);
                    SessionState::push_unique(&mut state.blueprinted_files, &parsed.source_file);
                    let mut snapped = 0usize;
                    for fc in &parsed.functions {
                        if !fc.is_legacy_unverified {
                            let (vstate, snap_reason, is_breaking_approved) =
                                if let Some(rsn) = breaking_reasons.get(&fc.symbol) {
                                    ("BREAKING_DRAFT", rsn.as_str(), true)
                                } else {
                                    ("DRAFT", "Spec updated via editor tool", false)
                                };
                            if let Ok(Some(_)) = record_spec_snapshot(
                                repo_path,
                                &parsed.source_file,
                                fc,
                                None,
                                vstate,
                                snap_reason,
                            ) {
                                snapped += 1;
                            }
                            if is_breaking_approved {
                                let target_ref = format!("{}::FUNC:{}", parsed.source_file, fc.symbol);
                                SessionState::push_unique(
                                    &mut state.breaking_approved_targets,
                                    &target_ref,
                                );
                                crate::audit::record_audit_event_with_role(
                                    repo_path,
                                    "BREAKING_SPEC_APPROVED",
                                    fields.agent_role.as_deref(),
                                    Some(&parsed.source_file),
                                    Some(&format!("FUNC:{}", fc.symbol)),
                                    snap_reason,
                                    Some(json!({
                                        "source": "PostToolUse",
                                        "verification_state": "BREAKING_DRAFT",
                                    })),
                                );
                            }
                            let key = format!("{}::{}", parsed.source_file, fc.symbol);
                            state.spec_locks.insert(
                                key,
                                SpecLockEntry {
                                    source_file: parsed.source_file.clone(),
                                    symbol: Some(fc.symbol.clone()),
                                    locked_signature: Some(fc.signature.clone()),
                                    locked_constants: fc.constants.clone(),
                                    locked_guards: fc.guards.clone(),
                                    spec_sha256: Some(compute_contract_sha256(fc)),
                                    locked_at_utc: now_utc_iso8601(),
                                },
                            );
                        }
                    }
                    if let Err(e) = state.save(repo_path) {
                        crate::diag::warn("state", e);
                    }
                    let msg = format!(
                        "REBUT SPEC LOCKED: Validated 8-field spec `{}` ({} function contracts, {} new snapshot(s) recorded).",
                        spec_disp,
                        parsed.functions.len(),
                        snapped
                    );
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: Some(json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PostToolUse",
                                "additionalContext": msg,
                            }
                        })),
                        stderr_msg: None,
                    };
                }
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let Some(rel_file) = rel_file_opt else {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            };

            if is_non_code_or_doc_path(&rel_file)
                || is_test_file_path(&rel_file)
                || crate::test_graph::is_registered_test_file(repo_path, &rel_file)
            {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let mut state = SessionState::load(repo_path);
            SessionState::push_unique(&mut state.modified_files, &rel_file);
            let target_prefix = format!("{}::", rel_file);
            state
                .verified_targets
                .retain(|k, _| k != &rel_file && !k.starts_with(&target_prefix));
            let old_hashes = state
                .pre_edit_fn_hashes
                .remove(&rel_file)
                .unwrap_or_default();
            if !state.active_read_skills.is_empty()
                && let Some(disk_content) = read_bounded_source_file(&repo_path.join(&rel_file))
            {
                learn_skills_for_edit(
                    repo_path,
                    &rel_file,
                    &old_hashes,
                    &disk_content,
                    &state.active_read_skills,
                    "Auto-learned by hook: post-tool function edit association",
                );
            }
            if let Err(e) = state.save(repo_path) {
                crate::diag::warn("state", e);
            }

            let captured_spec = if cfg.gate.mode.eq_ignore_ascii_case("gradual")
                && !is_high_risk_configured_path(&cfg, &rel_file)
            {
                auto_capture_gradual_spec(repo_path, &rel_file)
            } else {
                None
            };

            let report = check_code_files(repo_path, std::slice::from_ref(&rel_file));
            let mut context_msg = if report.passed {
                format!(
                    "REBUT CHECK-CODE PASSED (`{}` | risk={}): 0 violations.",
                    rel_file, report.risk_tier
                )
            } else {
                let items: Vec<String> = report
                    .violations
                    .iter()
                    .map(|v| format!("- [{}] {}: {} ({})", v.rule_id, v.file, v.message, v.remediation))
                    .collect();
                format!(
                    "REBUT CHECK-CODE VIOLATIONS in `{}` (risk={}):\n{}",
                    rel_file,
                    report.risk_tier,
                    items.join("\n")
                )
            };
            if let Some(ref spec_rel) = captured_spec {
                context_msg.push_str(&format!(
                    "\nREBUT GRADUAL CAPTURE: Auto-captured draft function contract(s) in `{}`.",
                    spec_rel
                ));
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: Some(json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": context_msg,
                        "check_report": report,
                    }
                })),
                stderr_msg: None,
            }
        }

        "stop" | "pre-commit" | "precommit" => {
            let fields = extract_hook_fields(stdin_payload);
            let agent_role = fields.agent_role;
            let state = SessionState::load(repo_path);
            let test_store = crate::test_graph::load_test_graph_store(repo_path);

            match agent_role.as_deref() {
                Some("architect") | Some("planner") => {
                    let val = crate::spec_manager::validate_specs_in_repo(repo_path, None);
                    let has_errors = !val["passed"].as_bool().unwrap_or(false)
                        || val["errors"]
                            .as_array()
                            .is_some_and(|arr| !arr.is_empty());
                    if has_errors {
                        let msg = format!(
                            "REBUT {} GATE BLOCKED (SPEC_VALIDATION_FAILED): 8-field spec validation errors detected:\n{}",
                            ev_lower.to_uppercase(),
                            serde_json::to_string_pretty(&val["errors"]).unwrap_or_default()
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "SPEC_VALIDATION_FAILED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "SPEC_VALIDATION_FAILED",
                                "reason": msg,
                                "validation": val,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("coder") | Some("worker") => {
                    let candidates = gather_modified_source_files(repo_path, &state);
                    if !candidates.is_empty() {
                        let report = check_code_files(repo_path, &candidates);
                        if !report.passed {
                            let items: Vec<String> = report
                                .violations
                                .iter()
                                .filter(|v| v.severity == "error")
                                .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                                .collect();
                            let msg = format!(
                                "REBUT {} GATE BLOCKED (CODE_GUARD_CATCH: {} violation(s)):\n{}",
                                ev_lower.to_uppercase(),
                                items.len().max(report.unverified_business_rules.len()),
                                items.join("\n")
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({
                                    "decision": "block",
                                    "code": "CODE_GUARD_CATCH",
                                    "reason": msg,
                                    "check_report": report,
                                })),
                                stderr_msg: Some(msg),
                            };
                        }
                    }
                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("verifier_blind") => {
                    let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                        repo_path,
                        &state.breaking_approved_targets,
                    );
                    if !reg_issues.is_empty() {
                        let items: Vec<String> = reg_issues
                            .iter()
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "REBUT {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                            ev_lower.to_uppercase(),
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "REGRESSION_TEST_DROPPED",
                                "reason": msg,
                                "issues": reg_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    let test_files = gather_test_files_for_blind_stop(repo_path, &state, &test_store);
                    let mut missing_assertion_issues = Vec::new();
                    for tf in test_files {
                        let Some(content) = read_bounded_source_file(&repo_path.join(&tf)) else {
                            continue;
                        };
                        let test_fns =
                            crate::test_graph::extract_verified_test_functions(&content, &tf);
                        if test_fns.is_empty() {
                            if !crate::test_graph::body_contains_assertions(&content) {
                                missing_assertion_issues.push(format!(
                                    "- `{}` contains 0 test functions and no assertions",
                                    tf
                                ));
                            }
                        } else {
                            for vf in test_fns {
                                if !vf.has_assertions {
                                    missing_assertion_issues.push(format!(
                                        "- `{}::{}` has zero assertions",
                                        tf, vf.name
                                    ));
                                }
                            }
                        }
                    }
                    if !missing_assertion_issues.is_empty() {
                        let msg = format!(
                            "REBUT {} GATE BLOCKED (TEST_MISSING_ASSERTIONS):\n{}",
                            ev_lower.to_uppercase(),
                            missing_assertion_issues.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "TEST_MISSING_ASSERTIONS", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "TEST_MISSING_ASSERTIONS",
                                "reason": msg,
                                "missing_assertions": missing_assertion_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                Some("verifier") => {
                    let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                        repo_path,
                        &state.breaking_approved_targets,
                    );
                    if !reg_issues.is_empty() {
                        let items: Vec<String> = reg_issues
                            .iter()
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "REBUT {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                            ev_lower.to_uppercase(),
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "REGRESSION_TEST_DROPPED",
                                "reason": msg,
                                "issues": reg_issues,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    let candidates = gather_modified_source_files(repo_path, &state);
                    if !candidates.is_empty() {
                        let report = check_code_files(repo_path, &candidates);
                        if !report.passed {
                            let items: Vec<String> = report
                                .violations
                                .iter()
                                .filter(|v| v.severity == "error")
                                .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                                .collect();
                            let msg = format!(
                                "REBUT {} GATE BLOCKED (CODE_GUARD_CATCH: {} violation(s)):\n{}",
                                ev_lower.to_uppercase(),
                                items.len().max(report.unverified_business_rules.len()),
                                items.join("\n")
                            );
                            return HookOutcome {
                                exit_code: 2,
                                stdout_json: Some(json!({
                                    "decision": "block",
                                    "code": "CODE_GUARD_CATCH",
                                    "reason": msg,
                                    "check_report": report,
                                })),
                                stderr_msg: Some(msg),
                            };
                        }

                        if cfg.gate.enforce_on_stop {
                            let missing_verify_cmds = collect_unverified_modified_function_cmds(
                                repo_path,
                                &state,
                                &test_store,
                                &candidates,
                            );
                            if !missing_verify_cmds.is_empty() {
                                let msg = format!(
                                    "REBUT {} GATE BLOCKED (MUTATION_PROOF_REQUIRED): Modified production function(s) require runtime + AST mutation proof before completion:\n- {}",
                                    ev_lower.to_uppercase(),
                                    missing_verify_cmds.join("\n- ")
                                );
                                crate::audit::record_audit_event_with_role(
                                    repo_path,
                                    "HOOK_BLOCKED",
                                    agent_role.as_deref(),
                                    None,
                                    None,
                                    &msg,
                                    Some(json!({ "code": "MUTATION_PROOF_REQUIRED", "hook_event": ev_lower })),
                                );
                                return HookOutcome {
                                    exit_code: 2,
                                    stdout_json: Some(json!({
                                        "decision": "block",
                                        "code": "MUTATION_PROOF_REQUIRED",
                                        "reason": msg,
                                        "required_verifications": missing_verify_cmds,
                                    })),
                                    stderr_msg: Some(msg),
                                };
                            }
                        }
                    }

                    let doc_report = crate::doctor::run_doctor(repo_path, false);
                    if doc_report.error_count > 0 {
                        let items: Vec<String> = doc_report
                            .issues
                            .iter()
                            .filter(|i| i.severity == "error")
                            .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                            .collect();
                        let msg = format!(
                            "REBUT {} GATE BLOCKED (DOCTOR_UNHEALTHY: {} error(s)):\n{}",
                            ev_lower.to_uppercase(),
                            doc_report.error_count,
                            items.join("\n")
                        );
                        crate::audit::record_audit_event_with_role(
                            repo_path,
                            "HOOK_BLOCKED",
                            agent_role.as_deref(),
                            None,
                            None,
                            &msg,
                            Some(json!({ "code": "DOCTOR_UNHEALTHY", "hook_event": ev_lower })),
                        );
                        return HookOutcome {
                            exit_code: 2,
                            stdout_json: Some(json!({
                                "decision": "block",
                                "code": "DOCTOR_UNHEALTHY",
                                "reason": msg,
                                "doctor_report": doc_report,
                            })),
                            stderr_msg: Some(msg),
                        };
                    }

                    return HookOutcome {
                        exit_code: 0,
                        stdout_json: None,
                        stderr_msg: None,
                    };
                }
                _ => {}
            }

            let reg_issues = crate::test_graph::audit_all_registered_tests_on_disk(
                repo_path,
                &state.breaking_approved_targets,
            );
            if !reg_issues.is_empty() {
                let items: Vec<String> = reg_issues
                    .iter()
                    .map(|i| format!("- [{}] {}: {}", i.code, i.target, i.message))
                    .collect();
                let msg = format!(
                    "REBUT {} GATE BLOCKED (REGRESSION_TEST_DROPPED):\n{}",
                    ev_lower.to_uppercase(),
                    items.join("\n")
                );
                crate::audit::record_audit_event_with_role(
                    repo_path,
                    "HOOK_BLOCKED",
                    agent_role.as_deref(),
                    None,
                    None,
                    &msg,
                    Some(json!({ "code": "REGRESSION_TEST_DROPPED", "hook_event": ev_lower })),
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "code": "REGRESSION_TEST_DROPPED",
                        "reason": msg,
                        "issues": reg_issues,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            let candidates = gather_modified_source_files(repo_path, &state);
            if candidates.is_empty() {
                return HookOutcome {
                    exit_code: 0,
                    stdout_json: None,
                    stderr_msg: None,
                };
            }

            let report = check_code_files(repo_path, &candidates);
            if !report.passed {
                let items: Vec<String> = report
                    .violations
                    .iter()
                    .filter(|v| v.severity == "error")
                    .map(|v| format!("- [{}] {}: {}", v.rule_id, v.file, v.message))
                    .collect();
                let msg = format!(
                    "REBUT {} GATE BLOCKED ({} static violation(s) / unverified business rules):\n{}",
                    ev_lower.to_uppercase(),
                    items.len().max(report.unverified_business_rules.len()),
                    items.join("\n")
                );
                return HookOutcome {
                    exit_code: 2,
                    stdout_json: Some(json!({
                        "decision": "block",
                        "code": "CODE_GUARD_CATCH",
                        "reason": msg,
                        "check_report": report,
                    })),
                    stderr_msg: Some(msg),
                };
            }

            if cfg.gate.enforce_on_stop && matches!(report.risk_tier.as_str(), "MEDIUM" | "HIGH") {
                let missing_verify_cmds = collect_unverified_modified_function_cmds(
                    repo_path,
                    &state,
                    &test_store,
                    &candidates,
                );

                if !missing_verify_cmds.is_empty() {
                    let msg = format!(
                        "REBUT {} GATE BLOCKED (risk={}): Modified production function(s) require runtime + AST mutation proof before completion:\n- {}",
                        ev_lower.to_uppercase(),
                        report.risk_tier,
                        missing_verify_cmds.join("\n- ")
                    );
                    crate::audit::record_audit_event_with_role(
                        repo_path,
                        "HOOK_BLOCKED",
                        agent_role.as_deref(),
                        None,
                        None,
                        &msg,
                        Some(json!({ "code": "MUTATION_PROOF_REQUIRED", "hook_event": ev_lower })),
                    );
                    return HookOutcome {
                        exit_code: 2,
                        stdout_json: Some(json!({
                            "decision": "block",
                            "code": "MUTATION_PROOF_REQUIRED",
                            "reason": msg,
                            "required_verifications": missing_verify_cmds,
                        })),
                        stderr_msg: Some(msg),
                    };
                }
            }

            HookOutcome {
                exit_code: 0,
                stdout_json: None,
                stderr_msg: None,
            }
        }

        _ => HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        },
    }
}


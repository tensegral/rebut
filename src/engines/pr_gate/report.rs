//! Human compact summary, GitHub workflow annotations, idempotent Markdown PR comment
//! (including `### Waivers Applied`), and atomic `--out-json`/`--out-markdown` persistence.

use super::types::{
    PR_GATE_COMMENT_MARKER, PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY, PR_GATE_MAX_MARKDOWN_BYTES,
    PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD, PrGateFinding, PrGateReport,
};
use crate::foundation::fs_util::write_bytes_atomic;
use std::collections::HashSet;
use std::path::Path;

fn sort_findings_by_priority(findings: &[PrGateFinding]) -> Vec<&PrGateFinding> {
    let mut ordered: Vec<&PrGateFinding> = findings.iter().collect();
    ordered.sort_by_key(|f| match (f.severity.as_str(), f.code == "SURVIVING_MUTANT") {
        ("error", false) => 0u8,
        ("error", true) => 1u8,
        ("warning", false) => 2u8,
        ("warning", true) => 3u8,
        _ => 4u8,
    });
    ordered
}

/// Formats a crisp 5-12 line (<200 token) summary for `rebut verify` CLI output.
/// Always prioritizes blocking `error` findings strictly ahead of `warning` findings.
pub fn format_verify_compact(report: &PrGateReport) -> String {
    let badge = match report.exit_code {
        0 => "PASS",
        1 => "REJECT",
        _ => "ERROR",
    };
    let impact_total = report.impact_test_results.len();
    let impact_passed = report.impact_test_results.iter().filter(|r| r.passed).count();
    let mut_total = report.summary.mutants_killed + report.summary.mutants_survived;
    let waived_total: usize = report
        .waivers_applied
        .iter()
        .map(|w| w.matched_findings)
        .sum();
    let waived_suffix = if waived_total > 0 {
        format!(", waived={}", waived_total)
    } else {
        String::new()
    };

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "REBUT VERIFY: {} (errors={}, warnings={}, targets={}, killed={}/{}, impact={}/{}{}, {}ms)",
        badge,
        report.summary.errors,
        report.summary.warnings,
        report.summary.targets_mutated,
        report.summary.mutants_killed,
        mut_total,
        impact_passed,
        impact_total,
        waived_suffix,
        report.timing_ms
    ));

    if let Some(info) = report
        .findings
        .iter()
        .find(|f| f.code == "NO_WORKTREE_CHANGES")
    {
        lines.push(format!("  [INFO] {}", info.message));
        return lines.join("\n");
    }

    let trunc120 = |s: &str| -> String {
        if s.chars().count() <= 120 {
            s.to_string()
        } else {
            let t: String = s.chars().take(117).collect();
            format!("{}...", t)
        }
    };

    let mut err_other: Vec<&PrGateFinding> = Vec::new();
    let mut err_mutants: Vec<&PrGateFinding> = Vec::new();
    let mut warnings: Vec<&PrGateFinding> = Vec::new();
    let mut waived_infos: Vec<&PrGateFinding> = Vec::new();
    let ordered_findings = sort_findings_by_priority(&report.findings);

    for f in ordered_findings {
        if f.severity == "info" {
            if f.code == "WAIVED_FINDING" {
                waived_infos.push(f);
            }
            continue;
        }
        if f.code == "SURVIVING_MUTANT" && f.severity == "error" {
            err_mutants.push(f);
        } else if f.severity == "error" {
            err_other.push(f);
        } else {
            warnings.push(f);
        }
    }

    let mut hidden_errors = 0usize;
    for (idx, f) in err_other.iter().enumerate() {
        if idx >= 5 {
            hidden_errors += 1;
            continue;
        }
        let loc = match f.line {
            Some(ln) => format!("{}:{}", f.file, ln),
            None => f.file.clone(),
        };
        lines.push(format!("  [{}] {} | {}", f.code, loc, trunc120(&f.message)));
    }

    let mut hidden_mutants = 0usize;
    for (idx, f) in err_mutants.iter().enumerate() {
        if idx >= 5 {
            hidden_mutants += 1;
            continue;
        }
        let loc = match f.line {
            Some(ln) => format!("{}:{}", f.file, ln),
            None => f.file.clone(),
        };
        if let Some(ref w) = f.witness {
            if w.kind == "runtime_counterexample" {
                let h = w.head_outcome.as_deref().unwrap_or("?");
                let m = w.mutant_outcome.as_deref().unwrap_or("?");
                lines.push(format!(
                    "  [SURVIVING_MUTANT] {} | witness: {} => head={} vs mut={}",
                    loc, w.inputs_repr, h, m
                ));
            } else {
                lines.push(format!(
                    "  [SURVIVING_MUTANT] {} | hint: {}",
                    loc,
                    trunc120(&w.hint)
                ));
            }
        } else {
            lines.push(format!("  [SURVIVING_MUTANT] {} | {}", loc, trunc120(&f.message)));
        }
    }

    let mut hidden_warnings = 0usize;
    let warn_cap = if err_other.is_empty() && err_mutants.is_empty() {
        5
    } else {
        3
    };
    let advisory_survivors = warnings
        .iter()
        .filter(|f| f.code == "SURVIVING_MUTANT")
        .count();
    if report.exit_code == 0 && advisory_survivors > 0 {
        lines.push(format!(
            "  ADVISORY: {} unwitnessed surviving mutant(s) on partial-kill target(s) (pass --strict to block)",
            advisory_survivors
        ));
    }
    for (idx, f) in warnings.iter().enumerate() {
        if idx >= warn_cap {
            hidden_warnings += 1;
            continue;
        }
        let loc = match f.line {
            Some(ln) => format!("{}:{}", f.file, ln),
            None => f.file.clone(),
        };
        if f.code == "SURVIVING_MUTANT" {
            if let Some(ref w) = f.witness
                && !w.hint.is_empty()
            {
                lines.push(format!(
                    "  [ADVISORY SURVIVING_MUTANT] {} | hint: {}",
                    loc,
                    trunc120(&w.hint)
                ));
            } else {
                lines.push(format!(
                    "  [ADVISORY SURVIVING_MUTANT] {} | {}",
                    loc,
                    trunc120(&f.message)
                ));
            }
        } else {
            lines.push(format!("  [{}] {} | {}", f.code, loc, trunc120(&f.message)));
        }
    }

    for f in waived_infos.iter().take(3) {
        let loc = match f.line {
            Some(ln) => format!("{}:{}", f.file, ln),
            None => f.file.clone(),
        };
        lines.push(format!("  [WAIVED_FINDING] {} | {}", loc, trunc120(&f.message)));
    }

    let mut omitted_parts = Vec::new();
    if hidden_errors > 0 {
        omitted_parts.push(format!("+{} error(s)", hidden_errors));
    }
    if hidden_mutants > 0 {
        omitted_parts.push(format!("+{} surviving mutant(s)", hidden_mutants));
    }
    if hidden_warnings > 0 {
        omitted_parts.push(format!("+{} warning(s)", hidden_warnings));
    }
    if !omitted_parts.is_empty() {
        lines.push(format!(
            "  ... {} omitted (run with --json for full details)",
            omitted_parts.join(", ")
        ));
    }

    lines.join("\n")
}

pub fn escape_github_annotation_property(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

pub fn escape_github_annotation_message(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Formats GitHub workflow command annotations (`::error` / `::warning`),
/// properly escaping `%`, `\r`, `\n`, `:`, `,` and capping at 10 errors + 10 warnings.
pub fn format_github_annotations(report: &PrGateReport) -> Vec<String> {
    let mut out = Vec::new();
    let mut err_count = 0usize;
    let mut warn_count = 0usize;
    let ordered_findings = sort_findings_by_priority(&report.findings);

    for f in ordered_findings {
        if f.severity == "info" {
            continue;
        }
        let is_err = f.severity == "error";
        if is_err {
            if err_count >= PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY {
                continue;
            }
            err_count += 1;
        } else {
            if warn_count >= PR_GATE_MAX_ANNOTATIONS_PER_SEVERITY {
                continue;
            }
            warn_count += 1;
        }

        let level = if is_err { "error" } else { "warning" };
        let mut props = Vec::new();
        if !f.file.is_empty() && f.file != "." {
            props.push(format!("file={}", escape_github_annotation_property(&f.file)));
        }
        if let Some(ln) = f.line {
            props.push(format!("line={}", ln));
        }
        props.push(format!("title={}", escape_github_annotation_property(&f.code)));

        let msg = escape_github_annotation_message(&f.message);
        out.push(format!("::{} {}::{}", level, props.join(","), msg));
    }

    out
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\r', "").replace('\n', " ")
}

fn truncate_utf8_to_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn append_waivers_markdown_section(md: &mut String, report: &PrGateReport) {
    if report.waivers_applied.is_empty() {
        return;
    }
    md.push_str("\n### Waivers Applied\n\n");
    md.push_str("| ID | Rule | Path | Approver | Expires UTC | Matched |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- | :---: |\n");
    for w in &report.waivers_applied {
        md.push_str(&format!(
            "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |\n",
            escape_md_cell(&w.id),
            escape_md_cell(&w.rule),
            escape_md_cell(&w.path),
            escape_md_cell(&w.approver),
            escape_md_cell(&w.expires_utc),
            w.matched_findings
        ));
    }
}

/// Formats an idempotent Markdown PR Comment / Job Summary starting with `<!-- rebut-pr-gate -->`,
/// enforcing the Google `<= 7 * #files` surviving mutant display cap and a hard 55,000-byte limit.
pub fn format_pr_gate_markdown(report: &PrGateReport) -> String {
    let mut md = String::new();
    md.push_str(PR_GATE_COMMENT_MARKER);
    md.push('\n');

    let badge = match report.verdict.as_str() {
        "pass" => "PASS",
        "fail" => "FAIL",
        _ => "ERROR",
    };
    md.push_str(&format!(
        "## Rebut PR Gate — `{}` (v{})\n\n",
        badge, report.tool_version
    ));

    if report.exit_code == 2 {
        md.push_str("> **Configuration / Git Error (exit code `2`)**\n\n");
        let ordered_findings = sort_findings_by_priority(&report.findings);
        for f in ordered_findings {
            md.push_str(&format!("- **`{}`**: {}\n", f.code, f.message));
            if let Some(ref rem) = f.remediation {
                md.push_str(&format!("  - **Fix**: {}\n", rem));
            }
        }
        md.push('\n');
        return enforce_markdown_byte_cap(md);
    }

    md.push_str("| Metric | Value |\n| :--- | :--- |\n");
    md.push_str(&format!("| Verdict | `{}` (exit `{}`) |\n", badge, report.exit_code));
    md.push_str(&format!("| Errors | `{}` |\n", report.summary.errors));
    md.push_str(&format!("| Warnings | `{}` |\n", report.summary.warnings));
    if let Some(ref d) = report.diff {
        let mb_short: String = d.merge_base.chars().take(10).collect();
        let hd_short: String = d.head.chars().take(10).collect();
        md.push_str(&format!(
            "| Diff Range | `{}...{}` ({} file(s) changed) |\n",
            mb_short, hd_short, d.files_changed
        ));
        if d.is_docs_or_non_code_only {
            md.push_str("| Scope | Docs / non-code changes only (fast-pass) |\n");
        }
    }
    if report.summary.targets_mutated > 0
        || report.summary.mutants_killed > 0
        || report.summary.mutants_survived > 0
    {
        md.push_str(&format!(
            "| Mutation Testing | `{}` target(s), `{}` killed, `{}` survived |\n",
            report.summary.targets_mutated,
            report.summary.mutants_killed,
            report.summary.mutants_survived
        ));
    }
    if !report.waivers_applied.is_empty() {
        let total_waived: usize = report
            .waivers_applied
            .iter()
            .map(|w| w.matched_findings)
            .sum();
        md.push_str(&format!(
            "| Waivers Applied | `{}` waiver(s) (`{}` finding(s)) |\n",
            report.waivers_applied.len(),
            total_waived
        ));
    }
    md.push_str(&format!("| Duration | `{} ms` |\n\n", report.timing_ms));

    if report.findings.is_empty() {
        md.push_str(
            "All changed lines and tests passed Rebut PR Gate with 0 errors and 0 warnings.\n",
        );
        append_waivers_markdown_section(&mut md, report);
        return enforce_markdown_byte_cap(md);
    }

    let mutated_files: HashSet<&str> = report
        .findings
        .iter()
        .filter(|f| f.code == "SURVIVING_MUTANT")
        .map(|f| f.file.as_str())
        .collect();
    let mutant_cap = mutated_files.len().max(1) * PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD;
    let mut shown_mutants = 0usize;
    let mut omitted_mutants = 0usize;

    md.push_str("### Findings\n\n");
    md.push_str("| Severity | Rule | Location | Message |\n");
    md.push_str("| :--- | :--- | :--- | :--- |\n");

    let ordered_findings = sort_findings_by_priority(&report.findings);
    for f in ordered_findings {
        if f.code == "SURVIVING_MUTANT" {
            if shown_mutants >= mutant_cap {
                omitted_mutants += 1;
                continue;
            }
            shown_mutants += 1;
        }
        let loc = match f.line {
            Some(ln) => format!("`{}:{}`", f.file, ln),
            None => format!("`{}`", f.file),
        };
        let msg_with_witness = match f.witness.as_ref() {
            Some(w) if w.kind == "runtime_counterexample" => {
                let h = w.head_outcome.as_deref().unwrap_or("?");
                let m = w.mutant_outcome.as_deref().unwrap_or("?");
                format!(
                    "{} — witness: `{} => head={} vs mut={}`",
                    f.message, w.inputs_repr, h, m
                )
            }
            Some(w) if !w.hint.trim().is_empty() => format!("{} — hint: `{}`", f.message, w.hint),
            _ => f.message.clone(),
        };
        md.push_str(&format!(
            "| `{}` | `{}` | {} | {} |\n",
            escape_md_cell(&f.severity),
            escape_md_cell(&f.code),
            escape_md_cell(&loc),
            escape_md_cell(&msg_with_witness)
        ));
    }

    if omitted_mutants > 0 {
        md.push_str(&format!(
            "\n> _{} additional surviving mutant(s) omitted (Google display cap: <= {} per mutated file). See full JSON report._\n",
            omitted_mutants, PR_GATE_MAX_MUTANTS_PER_FILE_IN_MD
        ));
    }

    append_waivers_markdown_section(&mut md, report);
    enforce_markdown_byte_cap(md)
}

fn enforce_markdown_byte_cap(md: String) -> String {
    if md.len() <= PR_GATE_MAX_MARKDOWN_BYTES {
        return md;
    }
    const FOOTER: &str = "\n\n> _Output truncated to stay within the 55,000-byte GitHub comment limit. See full JSON report for complete findings._\n";
    let budget = PR_GATE_MAX_MARKDOWN_BYTES.saturating_sub(FOOTER.len());
    let mut truncated = truncate_utf8_to_bytes(&md, budget).to_string();
    truncated.push_str(FOOTER);
    truncated
}

/// Writes `--out-json` and `--out-markdown` unconditionally (including on exit code `2`),
/// creating parent directories as needed.
pub fn write_pr_gate_outputs(
    report: &PrGateReport,
    out_json: Option<&str>,
    out_markdown: Option<&str>,
) -> Result<(), String> {
    if let Some(json_path) = out_json {
        let p = Path::new(json_path);
        let payload = serde_json::to_string_pretty(report)
            .map_err(|e| format!("Failed to serialize PR gate JSON: {}", e))?;
        write_bytes_atomic(p, payload.as_bytes(), false)
            .map_err(|e| format!("Failed to write PR gate JSON to {}: {}", json_path, e))?;
    }
    if let Some(md_path) = out_markdown {
        let p = Path::new(md_path);
        let md = format_pr_gate_markdown(report);
        write_bytes_atomic(p, md.as_bytes(), false)
            .map_err(|e| format!("Failed to write PR gate Markdown to {}: {}", md_path, e))?;
    }
    Ok(())
}

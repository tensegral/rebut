use super::validate::{
    McpServerConfig, mcp_role_block, resolve_mcp_role_with_config, validate_mcp_tool_args,
};
use crate::engines::blind::extract_blind_context;
use crate::engines::hooks::{check_proof_certification_role, check_verify_role};
use crate::foundation::audit::{
    build_audit_report_summary, format_audit_report_markdown, read_audit_events,
};
use crate::analyzers::mutation::MicroMutationGate;
use crate::engines::pr_gate::{PrGateOptions, format_verify_compact, run_pr_gate};
use serde_json::{Value, json};
use std::path::Path;

pub fn tool_definitions() -> Value {
    tool_definitions_for_mode(true)
}

/// Default mode (`full == false`) advertises exact 2 tools (`rebut_verify`, `rebut_blind`).
/// `--full` mode (`full == true`) advertises exact 4 tools (`+ rebut_verify_proof`, `rebut_audit_report`).
pub fn tool_definitions_for_mode(full: bool) -> Value {
    let mut tools = vec![
        json!({
            "name": "rebut_verify",
            "description": "Deterministic proof-carrying verification gate: runs anti-tamper, hunk CodeGuard, hunk-scoped AST mutation, counterexample witness, and 2-hop caller impact tests on working-tree (or --base) changes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": { "type": "string", "description": "Optional git base ref (default: live working tree vs HEAD)" },
                    "fast": { "type": "boolean", "description": "Layer-1 <50ms static + anti-tamper check only" },
                    "max_targets": { "type": "integer", "description": "Max changed functions to mutate (default 8, max 100)" },
                    "max_mutants": { "type": "integer", "description": "Max viable AST mutants per target (default 8, max 256)" },
                    "strict": { "type": "boolean", "description": "Enforce 100%-kill blocking on every surviving mutant" },
                    "verbose": { "type": "boolean", "description": "Return full PrGateReport JSON instead of lean compact summary" },
                    "agent_role": { "type": "string", "description": "Optional agent role (cannot override locked session role)" }
                }
            }
        }),
        json!({
            "name": "rebut_blind",
            "description": "Extract 5-channel zero-leak blind signature & spec context for independent Maker–Checker test authoring without exposing production code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target symbol (FUNC:<file>::<symbol> or FILE:<file>)" },
                    "file": { "type": "string", "description": "Repository-relative file path" },
                    "spec": { "type": "string", "description": "Optional explicit spec text or safe repo-relative doc path" },
                    "agent_role": { "type": "string" }
                }
            }
        }),
    ];

    if full {
        tools.push(json!({
            "name": "rebut_verify_proof",
            "description": "Execute target tests and live AST mutation verification, recording verified proofs into docs/specs/test_graph.json.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string" },
                    "test": { "type": "string" },
                    "file": { "type": "string" },
                    "mutation_check": { "type": "boolean" },
                    "max_mutants": { "type": "integer" },
                    "pytest_args": { "type": "string" },
                    "agent_role": { "type": "string" }
                },
                "required": ["target", "test"]
            }
        }));
        tools.push(json!({
            "name": "rebut_audit_report",
            "description": "Read governance and mutation proof telemetry from audit_events.jsonl and return summary JSON and Markdown.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "event_type": { "type": "string", "description": "Optional filter by event_type" },
                    "role": { "type": "string", "description": "Optional filter by agent role" },
                    "limit": { "type": "integer", "description": "Optional max number of recent events" },
                    "markdown": { "type": "boolean", "description": "Include rendered Markdown report" },
                    "agent_role": { "type": "string" }
                }
            }
        }));
    }

    Value::Array(tools)
}

pub fn dispatch_mcp_tool(repo_path: &Path, name: &str, args: &Value) -> (Value, bool) {
    let cfg = McpServerConfig::from_env(true);
    dispatch_mcp_tool_with_config(repo_path, name, args, &cfg)
}

pub fn dispatch_mcp_tool_with_config(
    repo_path: &Path,
    name: &str,
    args: &Value,
    config: &McpServerConfig,
) -> (Value, bool) {
    let resolved_role = match resolve_mcp_role_with_config(repo_path, config, name, args) {
        Ok(r) => r,
        Err(err_resp) => return err_resp,
    };
    if let Err(err_resp) = validate_mcp_tool_args(repo_path, name, args, resolved_role.as_deref()) {
        return err_resp;
    }

    match name {
        "rebut_verify" => {
            let fast = args["fast"].as_bool().unwrap_or(false);
            if let Err(msg) = check_verify_role(resolved_role.as_deref(), fast) {
                return mcp_role_block(
                    repo_path,
                    resolved_role.as_deref().unwrap_or("unknown"),
                    "rebut_verify",
                    None,
                    None,
                    msg,
                );
            }
            let strict = args["strict"].as_bool().unwrap_or(false);
            let verbose = args["verbose"].as_bool().unwrap_or(false);
            // NEVER accept `trust_repo_config` from MCP client tool arguments!
            let opts = PrGateOptions::for_verify_with_options(
                args["base"].as_str().map(ToString::to_string),
                fast,
                args["max_targets"].as_u64().unwrap_or(8).min(100) as usize,
                args["max_mutants"].as_u64().unwrap_or(8).clamp(1, 256) as usize,
                strict,
                config.trust_repo_config,
            );
            let report = run_pr_gate(repo_path, &opts);
            let is_err = report.exit_code != 0;
            if verbose {
                (json!(report), is_err)
            } else {
                (
                    json!({
                        "verdict": report.verdict,
                        "exit_code": report.exit_code,
                        "compact_summary": format_verify_compact(&report),
                        "summary": report.summary,
                        "consolidated_verdict": report.consolidated_verdict,
                    }),
                    is_err,
                )
            }
        }
        "rebut_blind" => {
            let ctx = extract_blind_context(
                repo_path,
                args["target"].as_str(),
                args["file"].as_str(),
                args["spec"].as_str(),
            );
            let is_err = ctx.status == "error";
            (json!(ctx), is_err)
        }
        "rebut_verify_proof" => {
            if let Err(msg) = check_proof_certification_role(resolved_role.as_deref()) {
                return mcp_role_block(
                    repo_path,
                    resolved_role.as_deref().unwrap_or("unknown"),
                    "rebut_verify_proof",
                    args["file"].as_str(),
                    args["target"].as_str(),
                    msg,
                );
            }
            if !config.full {
                return (
                    json!({
                        "status": "error",
                        "code": "MCP_TOOL_DISABLED",
                        "message": "Tool `rebut_verify_proof` requires `rebut mcp serve --full`."
                    }),
                    true,
                );
            }
            let res = MicroMutationGate::verify_proof_with_trust(
                repo_path,
                args["target"].as_str().unwrap_or(""),
                args["test"].as_str().unwrap_or(""),
                args["file"].as_str(),
                args["mutation_check"].as_bool().unwrap_or(true),
                args["max_mutants"].as_u64().unwrap_or(8).clamp(1, 256) as usize,
                args["pytest_args"].as_str(),
                false,
                None,
                config.trust_repo_config,
            );
            let is_err = res.proof_status != "pass";
            (json!(res), is_err)
        }
        "rebut_audit_report" | "audit_report" => {
            if resolved_role.as_deref() == Some("verifier_blind") {
                return mcp_role_block(
                    repo_path,
                    "verifier_blind",
                    "rebut_audit_report",
                    None,
                    None,
                    "REBUT ROLE FIREWALL (`verifier_blind`): `rebut_audit_report` exposes coder file paths and events and is blocked in blind verification mode.".to_string(),
                );
            }
            if !config.full {
                return (
                    json!({
                        "status": "error",
                        "code": "MCP_TOOL_DISABLED",
                        "message": "Tool `rebut_audit_report` requires `rebut mcp serve --full`."
                    }),
                    true,
                );
            }
            let event_type = args["event_type"].as_str();
            let role_filter = args["role"].as_str();
            let limit = args["limit"].as_u64().map(|n| n as usize);
            let events = read_audit_events(repo_path, event_type, role_filter, limit);
            let summary = build_audit_report_summary(&events);
            let markdown = format_audit_report_markdown(repo_path, &events);
            (
                json!({
                    "status": "success",
                    "events_count": events.len(),
                    "summary": summary,
                    "events": events,
                    "markdown": markdown,
                }),
                false,
            )
        }
        _ => (
            json!({ "status": "error", "message": format!("Unknown MCP tool '{}'", name) }),
            true,
        ),
    }
}

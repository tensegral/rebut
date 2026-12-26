use crate::ast_graph::extract_scoped_context_with_options;
use crate::audit::{
    build_audit_report_summary, format_audit_report_markdown, read_audit_events,
    record_audit_event_with_role,
};
use crate::blueprint::generate_blueprint;
use crate::code_guard::check_code_files;
use crate::config::{current_agent_role, normalize_agent_role};
use crate::doctor::{
    archive_symbol_across_graphs, migrate_symbol_across_graphs, run_doctor_with_options,
};
use crate::mutation_gate::MicroMutationGate;
use crate::pr_gate::{PrGateOptions, format_verify_compact, run_pr_gate};
use crate::skill_graph::{
    add_skill_to_graph, bind_skill_with_symbol, catalog_global_skills,
    create_micro_skill_with_symbol, inspect_skills_for_target, list_all_skills_json,
    remove_skill_from_graph, show_skill_full, sync_skill_graph, unbind_skill_with_symbol_ex,
};
use crate::spec_manager::{
    UpsertSpecRequest, bootstrap_spec, search_specs, show_spec, spec_diff, spec_history,
    upsert_spec, validate_specs_in_repo,
};
use crate::test_graph::{list_test_graph_json, show_test_bindings_json, unbind_test_json};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

fn read_mcp_frame<R: BufRead>(reader: &mut R) -> Option<(String, bool)> {
    let mut first_line = String::new();
    loop {
        first_line.clear();
        let n = reader.read_line(&mut first_line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = first_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            return Some((trimmed.to_string(), false));
        }

        // Parse Content-Length framed headers
        let mut content_len: Option<usize> = None;
        let mut cur_line = first_line.clone();
        loop {
            let t = cur_line.trim();
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
                && let Ok(len) = v.trim().parse::<usize>()
            {
                content_len = Some(len);
            }
            cur_line.clear();
            let read_h = reader.read_line(&mut cur_line).ok()?;
            if read_h == 0 {
                return None;
            }
        }

        if let Some(len) = content_len {
            let mut buf = vec![0u8; len.min(16 * 1024 * 1024)];
            reader.read_exact(&mut buf).ok()?;
            return Some((String::from_utf8_lossy(&buf).to_string(), true));
        }
    }
}

fn write_mcp_frame<W: Write>(writer: &mut W, payload: &Value, use_content_length: bool) -> bool {
    let Ok(serialized) = serde_json::to_string(payload) else {
        return false;
    };
    if use_content_length {
        let header = format!("Content-Length: {}\r\n\r\n", serialized.len());
        writer.write_all(header.as_bytes()).is_ok()
            && writer.write_all(serialized.as_bytes()).is_ok()
            && writer.flush().is_ok()
    } else {
        writeln!(writer, "{}", serialized).is_ok() && writer.flush().is_ok()
    }
}

pub fn tool_definitions() -> Value {
    tool_definitions_for_mode(true)
}

pub fn tool_definitions_for_mode(full: bool) -> Value {
    let core_tools = vec![
        json!({
            "name": "rebut_verify",
            "description": "Zero-config verification kernel: runs anti-tamper, hunk CodeGuard, hunk-scoped AST mutation, counterexample witness, and 2-hop caller impact tests on working-tree (or --base) changes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": { "type": "string", "description": "Optional git base ref (default: live working tree vs HEAD)" },
                    "fast": { "type": "boolean", "description": "Layer-1 <50ms static + anti-tamper check only" },
                    "max_targets": { "type": "integer", "description": "Max changed functions to mutate (default 8, max 100)" },
                    "max_mutants": { "type": "integer", "description": "Max viable AST mutants per target (default 8, max 256)" },
                    "verbose": { "type": "boolean", "description": "Return full PrGateReport JSON instead of lean compact summary" },
                    "agent_role": { "type": "string", "description": "Optional agent role (overridden by REBUT_AGENT_ROLE env)" }
                }
            }
        }),
        json!({
            "name": "rebut_scoped_context",
            "description": "Extract scoped AST context, sibling guard hints, integration slice, failure memory, or blind black-box context (`blind: true`) without reading full files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target symbol (FUNC:<file>::<symbol> or FILE:<file>)" },
                    "file": { "type": "string", "description": "Repository-relative file path" },
                    "blind": { "type": "boolean", "description": "Strip production source code for independent black-box test authoring" },
                    "spec": { "type": "string", "description": "Optional explicit spec text or path" },
                    "agent_role": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "rebut_doctor",
            "description": "Audit repository hygiene, container security/secrets, and graph drift (or migrate/archive orphaned symbols).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["audit", "fix", "migrate", "archive"] },
                    "container": { "type": "boolean", "description": "Include Dockerfile, localhost bind, CDN, and secret leak checks" },
                    "from": { "type": "string" },
                    "to": { "type": "string" },
                    "target": { "type": "string" },
                    "reason": { "type": "string" },
                    "agent_role": { "type": "string" }
                }
            }
        }),
    ];

    if !full {
        return Value::Array(core_tools);
    }

    let mut all = core_tools;
    if let Value::Array(extra) = full_extra_tool_definitions() {
        all.extend(extra);
    }
    Value::Array(all)
}

fn full_extra_tool_definitions() -> Value {
    json!([
        {
            "name": "rebut_blueprint",
            "description": "Extract pre-code implementation blueprint (function-level & file-level skill map with descriptions, 8-field spec, sibling archetype, layer rules, .env.example keys) and record Spec Lock.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Repository-relative file path" },
                    "symbol": { "type": "string", "description": "Optional target function name" },
                    "intent": { "type": "string", "description": "create | edit | test | review" },
                    "spec": { "type": "string", "description": "Optional explicit spec text or path" }
                },
                "required": ["file"]
            }
        },
        {
            "name": "rebut_spec_upsert",
            "description": "Create or update an 8-field self-contained function contract in docs/specs/<file>.spec.md and record an immutable snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_file": { "type": "string" },
                    "symbol": { "type": "string" },
                    "signature": { "type": "string" },
                    "intent": { "type": "string" },
                    "inputs": { "type": "array", "items": { "type": "string" } },
                    "returns": { "type": "string" },
                    "raises": { "type": "string" },
                    "guards": { "type": "array", "items": { "type": "string" } },
                    "constants": { "type": "array", "items": { "type": "string" } },
                    "side_effects_and_invariants": { "type": "string" },
                    "canonical_cases": { "type": "array", "items": { "type": "string" } },
                    "domain": { "type": "string" },
                    "types_and_imports": { "type": "string" },
                    "module_invariants": { "type": "string" },
                    "env_keys": { "type": "array", "items": { "type": "string" } },
                    "reason": { "type": "string" },
                    "allow_breaking": { "type": "boolean" }
                },
                "required": ["source_file", "symbol", "signature", "intent", "returns"]
            }
        },
        {
            "name": "rebut_spec_query",
            "description": "Query structured specs and snapshot history in the graph (show, search, history, diff, bootstrap, validate).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["show", "search", "history", "diff", "bootstrap", "validate"] },
                    "query": { "type": "string" },
                    "file": { "type": "string" },
                    "rev": { "type": "integer" },
                    "from_rev": { "type": "integer" },
                    "to_rev": { "type": "integer" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "rebut_inspect_skills",
            "description": "Progressive disclosure Step 1: inspect ALL bound and suggested skills + descriptions grouped by function and file (zero Top-K cutoff, zero slicing).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file": { "type": "string", "description": "Repository-relative file path" },
                    "symbol": { "type": "string", "description": "Optional target function (FUNC:<name>)" }
                },
                "required": ["file"]
            }
        },
        {
            "name": "rebut_show_skill",
            "description": "Progressive disclosure Step 2: load 100% untruncated SKILL.md instructions and companion files for a chosen skill_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "skill_id": { "type": "string" }
                },
                "required": ["skill_id"]
            }
        },
        {
            "name": "rebut_manage_skill_graph",
            "description": "Actively manage Skill-in-Graph in docs/specs/skill_graph.json: catalog global skills, add/remove skills (with optional --vendor), bind/unbind at function or file level, or create Local Micro-Skills.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["catalog", "add", "remove", "bind", "unbind", "create", "list", "sync"] },
                    "skill_id": { "type": "string" },
                    "query": { "type": "string" },
                    "vendor": { "type": "boolean" },
                    "target": { "type": "string", "description": "Repo-relative file or glob pattern" },
                    "symbol": { "type": "string", "description": "Optional target function (FUNC:<name>)" },
                    "rules": { "type": "string" },
                    "description": { "type": "string" },
                    "persist": { "type": "boolean" },
                    "reason": { "type": "string" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "rebut_check_code",
            "description": "Run static code guard (<50ms): Spec Signature check, Spec Lock literals, missing guards, layer violations, caller arity breakage, .env drift, and AI shortcuts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "files": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["files"]
            }
        },
        {
            "name": "rebut_verify_proof",
            "description": "Execute tests (direct or 1-3 hop slice) and live AST mutation verification, sealing verified snapshots and updating docs/specs/test_graph.json automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string" },
                    "test": { "type": "string" },
                    "file": { "type": "string" },
                    "mutation_check": { "type": "boolean" },
                    "max_mutants": { "type": "integer" },
                    "pytest_args": { "type": "string" }
                },
                "required": ["target", "test"]
            }
        },
        {
            "name": "rebut_manage_test_graph",
            "description": "Inspect or manage verified Test-in-Graph bindings in docs/specs/test_graph.json (list, show, bind via verify-proof, unbind).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "show", "bind", "unbind"] },
                    "query": { "type": "string" },
                    "target": { "type": "string" },
                    "test": { "type": "string" },
                    "file": { "type": "string" },
                    "mutation_check": { "type": "boolean" },
                    "max_mutants": { "type": "integer" },
                    "pytest_args": { "type": "string" }
                },
                "required": ["action"]
            }
        },
        {
            "name": "rebut_audit_report",
            "description": "Read governance and mutation proof telemetry from audit_events.jsonl and return summary JSON and Markdown (`# Governance & Mutation Proof Summary`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "event_type": { "type": "string", "description": "Optional filter by event_type" },
                    "role": { "type": "string", "description": "Optional filter by agent role" },
                    "limit": { "type": "integer", "description": "Optional max number of recent events" },
                    "markdown": { "type": "boolean", "description": "Include rendered Markdown report" }
                }
            }
        }
    ])
}

fn resolve_mcp_role(args: &Value) -> Option<String> {
    current_agent_role()
        .or_else(|| args["agent_role"].as_str().and_then(normalize_agent_role))
}

fn mcp_role_block(
    repo_path: &Path,
    role: &str,
    action: &str,
    file: Option<&str>,
    symbol: Option<&str>,
    reason: String,
) -> (Value, bool) {
    record_audit_event_with_role(
        repo_path,
        "ROLE_FIREWALL_VIOLATION",
        Some(role),
        file,
        symbol,
        &reason,
        Some(json!({ "source": "mcp", "action": action, "role": role })),
    );
    (
        json!({
            "status": "error",
            "code": "ROLE_FIREWALL_VIOLATION",
            "role": role,
            "message": reason,
        }),
        true,
    )
}

fn str_vec_arg(args: &Value, key: &str) -> Vec<String> {
    args[key]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub fn dispatch_mcp_tool(repo_path: &Path, name: &str, args: &Value) -> (Value, bool) {
    let resolved_role = resolve_mcp_role(args);
    match name {
        "rebut_blueprint" => {
            let file = args["file"].as_str().unwrap_or("");
            if resolved_role.as_deref() == Some("verifier_blind") {
                return mcp_role_block(
                    repo_path,
                    "verifier_blind",
                    "rebut_blueprint",
                    Some(file),
                    args["symbol"].as_str(),
                    "REBUT ROLE FIREWALL (`verifier_blind`): `rebut_blueprint` leaks production source archetypes and is blocked in blind verification mode. Use `rebut_scoped_context` with `blind: true`.".to_string(),
                );
            }
            let sym = args["symbol"].as_str();
            let intent = args["intent"].as_str().unwrap_or("edit");
            let spec = args["spec"].as_str();
            let res = generate_blueprint(repo_path, file, sym, intent, spec);
            (json!(res), false)
        }
        "rebut_spec_upsert" => {
            let source_file = args["source_file"].as_str().unwrap_or("");
            let symbol = args["symbol"].as_str().unwrap_or("");
            if let Some(ref role) = resolved_role
                && !matches!(role.as_str(), "architect" | "planner")
            {
                return mcp_role_block(
                    repo_path,
                    role,
                    "rebut_spec_upsert",
                    Some(source_file),
                    Some(symbol),
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may call `rebut_spec_upsert`.",
                        role
                    ),
                );
            }
            let req = UpsertSpecRequest {
                source_file: source_file.to_string(),
                symbol: symbol.to_string(),
                domain: args["domain"].as_str().map(ToString::to_string),
                types_and_imports: args["types_and_imports"].as_str().map(ToString::to_string),
                module_invariants: args["module_invariants"].as_str().map(ToString::to_string),
                env_keys: str_vec_arg(args, "env_keys"),
                signature: args["signature"].as_str().unwrap_or("").to_string(),
                intent: args["intent"].as_str().unwrap_or("").to_string(),
                inputs: str_vec_arg(args, "inputs"),
                returns: args["returns"].as_str().unwrap_or("").to_string(),
                raises: args["raises"].as_str().map(ToString::to_string),
                guards: str_vec_arg(args, "guards"),
                constants: str_vec_arg(args, "constants"),
                side_effects_and_invariants: args["side_effects_and_invariants"]
                    .as_str()
                    .unwrap_or("pure")
                    .to_string(),
                canonical_cases: str_vec_arg(args, "canonical_cases"),
                reason: args["reason"].as_str().map(ToString::to_string),
                allow_breaking: args["allow_breaking"].as_bool().unwrap_or(false),
            };
            let res = upsert_spec(repo_path, &req);
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_spec_query" => {
            let action = args["action"].as_str().unwrap_or("show");
            let query = args["query"]
                .as_str()
                .or_else(|| args["file"].as_str())
                .unwrap_or("");
            let res = match action {
                "show" => show_spec(repo_path, query, args["rev"].as_u64().map(|r| r as usize)),
                "search" => search_specs(repo_path, query),
                "history" => spec_history(repo_path, query),
                "diff" => spec_diff(
                    repo_path,
                    query,
                    args["from_rev"].as_u64().unwrap_or(1) as usize,
                    args["to_rev"].as_u64().unwrap_or(2) as usize,
                ),
                "bootstrap" => {
                    if let Some(ref role) = resolved_role
                        && !matches!(role.as_str(), "architect" | "planner")
                    {
                        return mcp_role_block(
                            repo_path,
                            role,
                            "rebut_spec_query:bootstrap",
                            Some(query),
                            None,
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `rebut_spec_query` `bootstrap`.",
                                role
                            ),
                        );
                    }
                    bootstrap_spec(repo_path, query)
                }
                "validate" => validate_specs_in_repo(
                    repo_path,
                    args["file"].as_str().or_else(|| args["query"].as_str()),
                ),
                _ => json!({ "status": "error", "message": format!("Unknown spec action: {}", action) }),
            };
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_inspect_skills" | "rebut_route_skills" => {
            let file = args["file"].as_str().unwrap_or("");
            let sym = args["symbol"].as_str();
            let res = inspect_skills_for_target(repo_path, file, sym);
            (json!(res), false)
        }
        "rebut_show_skill" => {
            let sid = args["skill_id"]
                .as_str()
                .or_else(|| args["skill"].as_str())
                .unwrap_or("");
            let res = show_skill_full(repo_path, sid);
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_manage_skill_graph" => {
            let action = args["action"].as_str().unwrap_or("list");
            let sid = args["skill_id"]
                .as_str()
                .or_else(|| args["skill"].as_str())
                .or_else(|| args["name"].as_str())
                .unwrap_or("");
            let target = args["target"]
                .as_str()
                .or_else(|| args["file"].as_str())
                .unwrap_or("");
            let sym = args["symbol"].as_str();
            let is_mutator = matches!(action, "add" | "remove" | "bind" | "unbind" | "create" | "sync");
            if is_mutator
                && let Some(ref role) = resolved_role
                && !matches!(role.as_str(), "architect" | "planner")
            {
                return mcp_role_block(
                    repo_path,
                    role,
                    &format!("rebut_manage_skill_graph:{}", action),
                    if target.is_empty() { None } else { Some(target) },
                    sym,
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may mutate the skill graph (`{}`).",
                        role, action
                    ),
                );
            }
            let res = match action {
                "catalog" => catalog_global_skills(repo_path, args["query"].as_str()),
                "add" => add_skill_to_graph(
                    repo_path,
                    sid,
                    args["vendor"].as_bool().unwrap_or(false),
                    if target.is_empty() { None } else { Some(target) },
                    sym,
                    args["reason"].as_str(),
                ),
                "remove" => remove_skill_from_graph(repo_path, sid),
                "bind" => {
                    let persist = args["persist"].as_bool().unwrap_or(false);
                    if persist && resolved_role.is_some() {
                        return mcp_role_block(
                            repo_path,
                            resolved_role.as_deref().unwrap_or("agent"),
                            "rebut_manage_skill_graph:bind:persist",
                            Some("rebut.toml"),
                            sym,
                            "REBUT GOVERNANCE GUARD: `rebut.toml` is human-only; omit `persist: true` when binding skills via agent MCP.".to_string(),
                        );
                    }
                    bind_skill_with_symbol(
                        repo_path,
                        sid,
                        target,
                        sym,
                        persist,
                        args["reason"].as_str(),
                    )
                }
                "unbind" => unbind_skill_with_symbol_ex(
                    repo_path,
                    sid,
                    target,
                    sym,
                    resolved_role.is_none(),
                ),
                "create" => create_micro_skill_with_symbol(
                    repo_path,
                    sid,
                    args["description"].as_str().unwrap_or(""),
                    target,
                    sym,
                    args["rules"].as_str().unwrap_or(""),
                ),
                "list" => list_all_skills_json(repo_path),
                "sync" => sync_skill_graph(repo_path),
                _ => json!({ "status": "error", "message": format!("Unknown skill graph action: {}", action) }),
            };
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_bind_skill" => {
            let action = args["action"].as_str().unwrap_or("bind");
            let sid = args["skill_id"].as_str().unwrap_or("");
            let target = args["target"].as_str().unwrap_or("");
            let sym = args["symbol"].as_str();
            if let Some(ref role) = resolved_role
                && !matches!(role.as_str(), "architect" | "planner")
            {
                return mcp_role_block(
                    repo_path,
                    role,
                    &format!("rebut_bind_skill:{}", action),
                    if target.is_empty() { None } else { Some(target) },
                    sym,
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may call `rebut_bind_skill`.",
                        role
                    ),
                );
            }
            let persist = args["persist"].as_bool().unwrap_or(false);
            if action != "unbind" && persist && resolved_role.is_some() {
                return mcp_role_block(
                    repo_path,
                    resolved_role.as_deref().unwrap_or("agent"),
                    "rebut_bind_skill:persist",
                    Some("rebut.toml"),
                    sym,
                    "REBUT GOVERNANCE GUARD: `rebut.toml` is human-only; omit `persist: true` when binding skills via agent MCP.".to_string(),
                );
            }
            let res = if action == "unbind" {
                unbind_skill_with_symbol_ex(repo_path, sid, target, sym, resolved_role.is_none())
            } else {
                bind_skill_with_symbol(
                    repo_path,
                    sid,
                    target,
                    sym,
                    persist,
                    args["reason"].as_str(),
                )
            };
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_create_micro_skill" => {
            let target = args["target"].as_str().unwrap_or("");
            if let Some(ref role) = resolved_role
                && !matches!(role.as_str(), "architect" | "planner")
            {
                return mcp_role_block(
                    repo_path,
                    role,
                    "rebut_create_micro_skill",
                    if target.is_empty() { None } else { Some(target) },
                    args["symbol"].as_str(),
                    format!(
                        "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may call `rebut_create_micro_skill`.",
                        role
                    ),
                );
            }
            let res = create_micro_skill_with_symbol(
                repo_path,
                args["name"].as_str().unwrap_or(""),
                args["description"].as_str().unwrap_or(""),
                target,
                args["symbol"].as_str(),
                args["rules"].as_str().unwrap_or(""),
            );
            let is_err = res["status"].as_str() == Some("error");
            (res, is_err)
        }
        "rebut_check_code" => {
            let files = str_vec_arg(args, "files");
            if resolved_role.as_deref() == Some("verifier_blind") {
                return mcp_role_block(
                    repo_path,
                    "verifier_blind",
                    "rebut_check_code",
                    files.first().map(String::as_str),
                    None,
                    "REBUT ROLE FIREWALL (`verifier_blind`): `rebut_check_code` inspects production source code and is blocked in blind verification mode.".to_string(),
                );
            }
            let res = check_code_files(repo_path, &files);
            let is_err = !res.passed;
            (json!(res), is_err)
        }
        "rebut_scoped_context" => {
            let force_blind = resolved_role.as_deref() == Some("verifier_blind");
            let blind = force_blind || args["blind"].as_bool().unwrap_or(false);
            let ctx = extract_scoped_context_with_options(
                repo_path,
                args["target"].as_str(),
                args["file"].as_str(),
                true,
                blind,
                args["spec"].as_str(),
            );
            (json!(ctx), ctx.status == "error")
        }
        "rebut_verify" => {
            if let Err(msg) =
                crate::hooks::check_proof_certification_role(resolved_role.as_deref())
            {
                return mcp_role_block(
                    repo_path,
                    resolved_role.as_deref().unwrap_or("unknown"),
                    "rebut_verify",
                    None,
                    None,
                    msg,
                );
            }
            let fast = args["fast"].as_bool().unwrap_or(false);
            let verbose = args["verbose"].as_bool().unwrap_or(false);
            let opts = PrGateOptions::for_verify(
                args["base"].as_str().map(ToString::to_string),
                fast,
                args["max_targets"].as_u64().unwrap_or(8).min(100) as usize,
                args["max_mutants"].as_u64().unwrap_or(8).clamp(1, 256) as usize,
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
        "rebut_verify_proof" => {
            if let Err(msg) =
                crate::hooks::check_proof_certification_role(resolved_role.as_deref())
            {
                return mcp_role_block(
                    repo_path,
                    resolved_role.as_deref().unwrap_or("unknown"),
                    "rebut_verify_proof",
                    args["file"].as_str(),
                    args["target"].as_str(),
                    msg,
                );
            }
            let res = MicroMutationGate::verify_proof(
                repo_path,
                args["target"].as_str().unwrap_or(""),
                args["test"].as_str().unwrap_or(""),
                args["file"].as_str(),
                args["mutation_check"].as_bool().unwrap_or(true),
                args["max_mutants"].as_u64().unwrap_or(8) as usize,
                args["pytest_args"].as_str(),
            );
            let is_err = res.proof_status != "pass";
            (json!(res), is_err)
        }
        "rebut_manage_test_graph" => {
            let action = args["action"].as_str().unwrap_or("list");
            match action {
                "list" => (list_test_graph_json(repo_path), false),
                "show" => {
                    let q = args["query"]
                        .as_str()
                        .or_else(|| args["target"].as_str())
                        .or_else(|| args["file"].as_str())
                        .unwrap_or("");
                    let res = show_test_bindings_json(repo_path, q);
                    (res, false)
                }
                "bind" => {
                    if let Err(msg) =
                        crate::hooks::check_proof_certification_role(resolved_role.as_deref())
                    {
                        return mcp_role_block(
                            repo_path,
                            resolved_role.as_deref().unwrap_or("unknown"),
                            "rebut_manage_test_graph:bind",
                            args["file"].as_str(),
                            args["target"].as_str(),
                            msg,
                        );
                    }
                    let res = MicroMutationGate::verify_proof(
                        repo_path,
                        args["target"].as_str().unwrap_or(""),
                        args["test"].as_str().unwrap_or(""),
                        args["file"].as_str(),
                        args["mutation_check"].as_bool().unwrap_or(true),
                        args["max_mutants"].as_u64().unwrap_or(8) as usize,
                        args["pytest_args"].as_str(),
                    );
                    let is_err = res.proof_status != "pass";
                    (json!(res), is_err)
                }
                "unbind" => {
                    let target = args["target"].as_str().unwrap_or("");
                    let file_arg = args["file"].as_str();
                    if let Some(ref role) = resolved_role
                        && !matches!(role.as_str(), "architect" | "planner")
                    {
                        return mcp_role_block(
                            repo_path,
                            role,
                            "rebut_manage_test_graph:unbind",
                            file_arg,
                            Some(target),
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may unbind regression tests (`{}`).",
                                role, target
                            ),
                        );
                    }
                    let res = unbind_test_json(
                        repo_path,
                        target,
                        args["test"].as_str().unwrap_or(""),
                        file_arg,
                    );
                    let is_err = res["status"].as_str() == Some("error");
                    (res, is_err)
                }
                _ => (
                    json!({ "status": "error", "message": format!("Unknown test graph action: {}", action) }),
                    true,
                ),
            }
        }
        "rebut_doctor" => {
            let action = args["action"].as_str().unwrap_or("audit");
            let container = args["container"].as_bool().unwrap_or(false);
            match action {
                "audit" => {
                    let report = run_doctor_with_options(repo_path, false, container);
                    let is_err = report.error_count > 0;
                    (json!(report), is_err)
                }
                "fix" => {
                    if let Some(ref role) = resolved_role
                        && !matches!(role.as_str(), "architect" | "planner")
                    {
                        return mcp_role_block(
                            repo_path,
                            role,
                            "rebut_doctor:fix",
                            None,
                            None,
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `rebut_doctor` `fix`.",
                                role
                            ),
                        );
                    }
                    let report = run_doctor_with_options(repo_path, true, container);
                    let is_err = report.error_count > 0;
                    (json!(report), is_err)
                }
                "migrate" => {
                    if let Some(ref role) = resolved_role
                        && !matches!(role.as_str(), "architect" | "planner")
                    {
                        return mcp_role_block(
                            repo_path,
                            role,
                            "rebut_doctor:migrate",
                            None,
                            args["from"].as_str(),
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `rebut_doctor` `migrate`.",
                                role
                            ),
                        );
                    }
                    let res = migrate_symbol_across_graphs(
                        repo_path,
                        args["from"].as_str().unwrap_or(""),
                        args["to"].as_str().unwrap_or(""),
                        args["reason"].as_str(),
                    );
                    let is_err = res["status"].as_str() == Some("error");
                    (res, is_err)
                }
                "archive" => {
                    if let Some(ref role) = resolved_role
                        && !matches!(role.as_str(), "architect" | "planner")
                    {
                        return mcp_role_block(
                            repo_path,
                            role,
                            "rebut_doctor:archive",
                            None,
                            args["target"].as_str(),
                            format!(
                                "REBUT ROLE FIREWALL (`{}`): Only `architect` or `planner` may run `rebut_doctor` `archive`.",
                                role
                            ),
                        );
                    }
                    let res = archive_symbol_across_graphs(
                        repo_path,
                        args["target"].as_str().unwrap_or(""),
                        args["reason"].as_str(),
                    );
                    let is_err = res["status"].as_str() == Some("error");
                    (res, is_err)
                }
                _ => (
                    json!({ "status": "error", "message": format!("Unknown doctor action: {}", action) }),
                    true,
                ),
            }
        }
        "rebut_audit_report" | "audit_report" => {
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

pub fn handle_mcp_request(repo_path: &Path, req: &Value) -> Option<Value> {
    handle_mcp_request_with_options(repo_path, req, true)
}

pub fn handle_mcp_request_with_options(
    repo_path: &Path,
    req: &Value,
    full: bool,
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req["method"].as_str().unwrap_or("");

    // Notifications carry no `id` or use `notifications/*`
    if method.starts_with("notifications/") || id.as_ref().is_none_or(Value::is_null) {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "rebut",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": tool_definitions_for_mode(full)
            }
        }),
        "tools/call" => {
            let tool_name = req["params"]["name"].as_str().unwrap_or("");
            let args = &req["params"]["arguments"];
            let (payload, is_err) = dispatch_mcp_tool(repo_path, tool_name, args);
            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_err
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {}", method)
            }
        }),
    };

    Some(resp)
}

pub fn serve_mcp_streams<R: BufRead, W: Write>(
    repo_path: &Path,
    reader: R,
    writer: W,
) {
    serve_mcp_streams_with_options(repo_path, reader, writer, true);
}

pub fn serve_mcp_streams_with_options<R: BufRead, W: Write>(
    repo_path: &Path,
    mut reader: R,
    mut writer: W,
    full: bool,
) {
    while let Some((raw_body, use_content_length)) = read_mcp_frame(&mut reader) {
        let Ok(req) = serde_json::from_str::<Value>(&raw_body) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            let _ = write_mcp_frame(&mut writer, &err, use_content_length);
            continue;
        };
        if let Some(resp) = handle_mcp_request_with_options(repo_path, &req, full)
            && !write_mcp_frame(&mut writer, &resp, use_content_length)
        {
            break;
        }
    }
}

pub fn serve_mcp_stdio(repo_path: &Path) {
    serve_mcp_stdio_with_options(repo_path, false);
}

pub fn serve_mcp_stdio_with_options(repo_path: &Path, full: bool) {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    serve_mcp_streams_with_options(repo_path, reader, writer, full);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_mcp_role_firewall_blind_lock_container_and_audit_report() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/app.py"),
            "SECRET = \"sk-realSecretTokenValue1234567890\"\n\ndef calc(x: int) -> int:\n    return x + 1\n",
        )
        .expect("write app");

        // tools/list default mode returns 3 core tools; --full mode returns all 13 unique tools
        let default_tools = tool_definitions_for_mode(false);
        let default_arr = default_tools.as_array().expect("default tools array");
        assert_eq!(default_arr.len(), 3);
        let default_names: Vec<&str> = default_arr
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            default_names,
            vec!["rebut_verify", "rebut_scoped_context", "rebut_doctor"]
        );

        let tools = tool_definitions();
        let arr = tools.as_array().expect("tools array");
        assert_eq!(arr.len(), 13);
        assert!(arr.iter().any(|t| t["name"] == "rebut_audit_report"));
        let doc_tool = arr
            .iter()
            .find(|t| t["name"] == "rebut_doctor")
            .expect("doctor tool");
        assert!(doc_tool["inputSchema"]["properties"]["container"].is_object());

        // coder blocked on rebut_spec_upsert, rebut_doctor:archive, rebut_manage_test_graph:unbind
        let (res_upsert, err_upsert) = dispatch_mcp_tool(
            repo,
            "rebut_spec_upsert",
            &json!({ "agent_role": "coder", "source_file": "src/app.py", "symbol": "calc" }),
        );
        assert!(err_upsert);
        assert_eq!(res_upsert["code"], "ROLE_FIREWALL_VIOLATION");

        let (res_arch, err_arch) = dispatch_mcp_tool(
            repo,
            "rebut_doctor",
            &json!({ "agent_role": "coder", "action": "archive", "target": "src/app.py::FUNC:calc" }),
        );
        assert!(err_arch);
        assert_eq!(res_arch["code"], "ROLE_FIREWALL_VIOLATION");

        let (res_unbind, err_unbind) = dispatch_mcp_tool(
            repo,
            "rebut_manage_test_graph",
            &json!({ "agent_role": "worker", "action": "unbind", "target": "FUNC:calc", "test": "tests/test_app.py" }),
        );
        assert!(err_unbind);
        assert_eq!(res_unbind["code"], "ROLE_FIREWALL_VIOLATION");

        // verifier_blind forces blind=true on rebut_scoped_context even if blind=false passed
        let (ctx_val, ctx_err) = dispatch_mcp_tool(
            repo,
            "rebut_scoped_context",
            &json!({ "agent_role": "verifier_blind", "target": "FUNC:calc", "file": "src/app.py", "blind": false }),
        );
        assert!(!ctx_err);
        assert_eq!(ctx_val["blind_mode"], true);

        // rebut_doctor with container=true detects HARDCODED_SECRET_LEAK without Dockerfile
        let (doc_val, doc_err) = dispatch_mcp_tool(
            repo,
            "rebut_doctor",
            &json!({ "action": "audit", "container": true }),
        );
        assert!(doc_err);
        assert!(
            doc_val["issues"]
                .as_array()
                .expect("issues")
                .iter()
                .any(|i| i["code"] == "HARDCODED_SECRET_LEAK")
        );

        // rebut_audit_report + alias audit_report return summary + markdown
        let (rep1, err1) = dispatch_mcp_tool(repo, "rebut_audit_report", &json!({ "markdown": true }));
        assert!(!err1);
        assert_eq!(rep1["summary"]["event_counts"]["ROLE_FIREWALL_VIOLATION"], 3);
        assert!(rep1["markdown"]
            .as_str()
            .unwrap_or("")
            .starts_with("# Governance & Mutation Proof Summary"));

        let (rep2, err2) = dispatch_mcp_tool(repo, "audit_report", &json!({}));
        assert!(!err2);
        assert_eq!(rep2["events_count"], 3);
    }
}

use super::args::{AuditSubcommands, HookSubcommands, McpSubcommands, print_json};
use crate::engines::hooks::{
    check_non_blind_role, install_ci_workflow, install_hooks, run_hook_event,
};
use crate::foundation::audit::{
    build_audit_report_summary, format_audit_report_markdown, read_audit_events,
};
use crate::foundation::config::{
    RebutConfig, SessionState, current_agent_role, ensure_rebut_gitignore,
};
use crate::foundation::fs_util::write_bytes_atomic;
use crate::interface::mcp::{McpServerConfig, parse_strict_mcp_role, serve_mcp_stdio_with_config};
use std::io::{IsTerminal, Read};
use std::path::Path;

pub(super) fn cmd_init(path: String, hooks: String, ci: bool, external_state: bool) {
    if let Some(role) = current_agent_role() {
        print_json(&serde_json::json!({
            "status": "error", "code": "ROLE_FIREWALL_BLOCK",
            "message": format!("REBUT ROLE FIREWALL (`{}`): `rebut init` mutates governance config/hooks and is human-only.", role),
        }));
        std::process::exit(1);
    }
    let repo = Path::new(&path);
    let toml_existed = repo.join("rebut.toml").exists();
    let effective_state_mode = if toml_existed {
        match RebutConfig::load_strict(repo) {
            Ok(mut cfg) => {
                if external_state && cfg.project.state_mode != "external" {
                    cfg.project.state_mode = "external".to_string();
                    if let Err(e) = cfg.save(repo) {
                        print_json(&serde_json::json!({
                            "status": "error",
                            "message": e,
                        }));
                        std::process::exit(1);
                    }
                }
                cfg.project.state_mode
            }
            Err(e) => {
                print_json(&serde_json::json!({
                    "status": "error",
                    "code": "INVALID_REBUT_TOML",
                    "message": e,
                }));
                std::process::exit(2);
            }
        }
    } else {
        let mut cfg = RebutConfig::default();
        if external_state {
            cfg.project.state_mode = "external".to_string();
        }
        if let Err(e) = cfg.save(repo) {
            print_json(&serde_json::json!({
                "status": "error",
                "message": e,
            }));
            std::process::exit(1);
        }
        cfg.project.state_mode
    };
    ensure_rebut_gitignore(repo);
    let hook_res = if hooks.eq_ignore_ascii_case("none") {
        serde_json::json!({ "status": "skipped" })
    } else {
        install_hooks(repo, &hooks)
    };
    let ci_res = if ci {
        install_ci_workflow(repo)
    } else {
        serde_json::json!({ "status": "skipped" })
    };
    print_json(&serde_json::json!({
        "status": "success",
        "config_file": "rebut.toml",
        "config_created": !toml_existed,
        "state_mode": effective_state_mode,
        "hooks": hook_res,
        "ci_workflow": ci_res,
    }));
}

pub(super) fn cmd_hook(sub: HookSubcommands) {
    match sub {
        HookSubcommands::Install {
            target,
            path,
            json: _,
        } => {
            if let Some(role) = current_agent_role() {
                print_json(&serde_json::json!({
                    "status": "error", "code": "ROLE_FIREWALL_BLOCK",
                    "message": format!("REBUT ROLE FIREWALL (`{}`): `rebut hook install` is human-only.", role),
                }));
                std::process::exit(1);
            }
            print_json(&install_hooks(Path::new(&path), &target));
        }
        HookSubcommands::Run {
            event,
            payload,
            path,
        } => {
            let raw_stdin = if let Some(p) = payload {
                p
            } else {
                let mut buf = String::new();
                let stdin = std::io::stdin();
                if !stdin.is_terminal() {
                    let _ = stdin.lock().read_to_string(&mut buf);
                }
                buf
            };
            let outcome = run_hook_event(Path::new(&path), &event, &raw_stdin);
            if let Some(ref j) = outcome.stdout_json {
                print_json(j);
            }
            if let Some(ref err) = outcome.stderr_msg {
                eprintln!("{}", err);
            }
            if outcome.exit_code != 0 {
                std::process::exit(outcome.exit_code);
            }
        }
        HookSubcommands::ResetSession { path, json: _ } => {
            if let Some(role) = current_agent_role() {
                print_json(&serde_json::json!({
                    "status": "error", "code": "ROLE_FIREWALL_BLOCK",
                    "message": format!("REBUT ROLE FIREWALL (`{}`): `rebut hook reset-session` is human-only.", role),
                }));
                std::process::exit(1);
            }
            match SessionState::reset(Path::new(&path)) {
                Ok(()) => print_json(&serde_json::json!({ "status": "success", "message": "Session state cleared." })),
                Err(e) => print_json(&serde_json::json!({ "status": "error", "message": e })),
            }
        }
    }
}

pub(super) fn cmd_mcp(sub: McpSubcommands) {
    match sub {
        McpSubcommands::Serve {
            path,
            full,
            trust_repo_config,
            role,
        } => {
            let mut cfg = McpServerConfig::from_env(full);
            cfg.trust_repo_config = cfg.trust_repo_config || trust_repo_config;
            if let Some(ref env_role) = cfg.locked_role
                && let Err(msg) = parse_strict_mcp_role(env_role)
            {
                eprintln!("INVALID_AGENT_ROLE: {}", msg);
                std::process::exit(2);
            }
            if let Some(ref raw_role) = role {
                match parse_strict_mcp_role(raw_role) {
                    Ok(norm_role) => {
                        if let Some(ref env_role) = cfg.locked_role
                            && norm_role.as_deref() != Some(env_role.as_str())
                        {
                            eprintln!(
                                "ROLE_FIREWALL_BLOCK: `--role {}` cannot override locked `REBUT_AGENT_ROLE={}`.",
                                raw_role, env_role
                            );
                            std::process::exit(1);
                        }
                        cfg.locked_role = norm_role;
                    }
                    Err(msg) => {
                        eprintln!("INVALID_AGENT_ROLE: {}", msg);
                        std::process::exit(2);
                    }
                }
            }
            serve_mcp_stdio_with_config(Path::new(&path), &cfg);
        }
    }
}

pub(super) fn cmd_audit(sub: AuditSubcommands) {
    if let Err(msg) = check_non_blind_role(current_agent_role().as_deref()) {
        print_json(&serde_json::json!({
            "status": "error",
            "code": "ROLE_FIREWALL_BLOCK",
            "message": msg,
        }));
        std::process::exit(1);
    }
    match sub {
        AuditSubcommands::List {
            event_type,
            role,
            limit,
            path,
            json: _,
        } => {
            let events = read_audit_events(
                Path::new(&path),
                event_type.as_deref(),
                role.as_deref(),
                limit,
            );
            print_json(&serde_json::json!({
                "status": "success",
                "count": events.len(),
                "events": events,
            }));
        }
        AuditSubcommands::Report {
            markdown,
            out,
            path,
            json,
        } => {
            let repo = Path::new(&path);
            let events = read_audit_events(repo, None, None, None);
            let summary = build_audit_report_summary(&events);
            let md = format_audit_report_markdown(repo, &events);
            if let Some(ref out_file) = out {
                let out_p = Path::new(out_file);
                let body = if markdown || out_file.to_ascii_lowercase().ends_with(".md") {
                    md.clone()
                } else {
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "success",
                        "summary": summary,
                        "events_count": events.len(),
                        "events": events,
                    }))
                    .unwrap_or_else(|_| "{}".to_string())
                };
                if let Err(e) = write_bytes_atomic(out_p, body.as_bytes(), false) {
                    print_json(&serde_json::json!({
                        "status": "error",
                        "message": format!("Failed to write audit report to {}: {}", out_file, e),
                    }));
                    std::process::exit(1);
                }
            }
            if markdown && !json {
                println!("{}", md);
            } else {
                let mut payload = serde_json::json!({
                    "status": "success",
                    "events_count": events.len(),
                    "summary": summary,
                });
                if markdown {
                    payload["markdown"] = serde_json::json!(md);
                }
                if let Some(out_file) = out {
                    payload["output_file"] = serde_json::json!(out_file);
                }
                print_json(&payload);
            }
        }
    }
}

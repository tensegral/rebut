mod dispatch;
mod validate;

pub use dispatch::{
    dispatch_mcp_tool, dispatch_mcp_tool_with_config, tool_definitions, tool_definitions_for_mode,
};
pub use validate::{McpServerConfig, parse_strict_mcp_role};

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;

const MAX_MCP_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_MCP_HEADER_LINES: usize = 64;

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf).ok()?;
    if n == 0 || buf.len() > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn read_mcp_frame<R: BufRead>(reader: &mut R) -> Option<(String, bool)> {
    loop {
        let first_line = read_bounded_line(reader, MAX_MCP_FRAME_BYTES)?;
        let trimmed = first_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            return Some((trimmed.to_string(), false));
        }

        let mut content_len: Option<usize> = None;
        let mut cur_line = first_line;
        let mut header_count = 0usize;
        loop {
            let t = cur_line.trim();
            if t.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_MCP_HEADER_LINES {
                return None;
            }
            if let Some((k, v)) = t.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
                && let Ok(len) = v.trim().parse::<usize>()
            {
                content_len = Some(len);
            }
            cur_line = read_bounded_line(reader, 8192)?;
        }

        if let Some(len) = content_len {
            if len > MAX_MCP_FRAME_BYTES {
                return None;
            }
            let mut buf = vec![0u8; len];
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

pub fn handle_mcp_request(repo_path: &Path, req: &Value) -> Option<Value> {
    handle_mcp_request_with_options(repo_path, req, true)
}

pub fn handle_mcp_request_with_options(
    repo_path: &Path,
    req: &Value,
    full: bool,
) -> Option<Value> {
    let cfg = McpServerConfig::from_env(full);
    handle_mcp_request_with_config(repo_path, req, &cfg)
}

pub fn handle_mcp_request_with_config(
    repo_path: &Path,
    req: &Value,
    config: &McpServerConfig,
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req["method"].as_str().unwrap_or("");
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
                "tools": tool_definitions_for_mode(config.full)
            }
        }),
        "tools/call" => {
            let tool_name = req["params"]["name"].as_str().unwrap_or("");
            let args = &req["params"]["arguments"];
            let (payload, is_err) =
                dispatch_mcp_tool_with_config(repo_path, tool_name, args, config);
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

pub fn serve_mcp_streams<R: BufRead, W: Write>(repo_path: &Path, reader: R, writer: W) {
    serve_mcp_streams_with_options(repo_path, reader, writer, true);
}

pub fn serve_mcp_streams_with_options<R: BufRead, W: Write>(
    repo_path: &Path,
    reader: R,
    writer: W,
    full: bool,
) {
    let cfg = McpServerConfig::from_env(full);
    serve_mcp_streams_with_config(repo_path, reader, writer, &cfg);
}

pub fn serve_mcp_streams_with_config<R: BufRead, W: Write>(
    repo_path: &Path,
    mut reader: R,
    mut writer: W,
    config: &McpServerConfig,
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
        if let Some(resp) = handle_mcp_request_with_config(repo_path, &req, config)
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
    let cfg = McpServerConfig::from_env(full);
    serve_mcp_stdio_with_config(repo_path, &cfg);
}

pub fn serve_mcp_stdio_with_config(repo_path: &Path, config: &McpServerConfig) {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    serve_mcp_streams_with_config(repo_path, reader, writer, config);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_mcp_focused_surface_role_firewall_and_blind_context() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(
            repo.join("src/app.py"),
            "def calc(x: int = 42) -> int:\n    \"\"\"secret doc\"\"\"\n    return x + 1\n",
        )
        .expect("write app");

        // Default mode: exact 2 tools; --full mode: exact 4 tools
        let default_tools = tool_definitions_for_mode(false);
        let default_names: Vec<&str> = default_tools
            .as_array()
            .expect("default array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(default_names, vec!["rebut_verify", "rebut_blind"]);

        let full_tools = tool_definitions();
        let full_names: Vec<&str> = full_tools
            .as_array()
            .expect("full array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            full_names,
            vec![
                "rebut_verify",
                "rebut_blind",
                "rebut_verify_proof",
                "rebut_audit_report"
            ]
        );

        // Removed legacy tools return Unknown MCP tool error
        let (unk, is_err) = dispatch_mcp_tool(repo, "rebut_doctor", &json!({}));
        assert!(is_err);
        assert!(unk["message"].as_str().unwrap_or("").contains("Unknown MCP tool"));

        // D2: verifier_blind blocked on rebut_verify (even fast=true), rebut_verify_proof, rebut_audit_report
        for (tool, args) in [
            ("rebut_verify", json!({ "agent_role": "verifier_blind", "fast": true })),
            (
                "rebut_verify_proof",
                json!({ "agent_role": "verifier_blind", "target": "FUNC:calc", "test": "tests/test_app.py" }),
            ),
            ("rebut_audit_report", json!({ "agent_role": "verifier_blind" })),
        ] {
            let (res, err) = dispatch_mcp_tool(repo, tool, &args);
            assert!(err, "{} must block verifier_blind", tool);
            assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
        }

        // D2: coder blocked on full rebut_verify, blocked on rebut_verify_proof
        let (c_full, c_err) = dispatch_mcp_tool(
            repo,
            "rebut_verify",
            &json!({ "agent_role": "coder", "fast": false }),
        );
        assert!(c_err);
        assert_eq!(c_full["code"], "ROLE_FIREWALL_VIOLATION");

        // rebut_blind enforces 5 zero-leak channels (strips body, docstring, default = 42)
        let (b_val, b_err) = dispatch_mcp_tool(
            repo,
            "rebut_blind",
            &json!({ "agent_role": "verifier_blind", "target": "FUNC:calc", "file": "src/app.py" }),
        );
        assert!(!b_err, "rebut_blind must succeed: {}", b_val);
        assert_eq!(b_val["blind_mode"], true);
        assert_eq!(b_val["source_code"], "");
        assert_eq!(b_val["docstring"], "");
        assert!(!b_val["signature"].as_str().unwrap_or("").contains("42"));

        // rebut_audit_report & alias audit_report return summary + markdown
        let (rep1, err1) =
            dispatch_mcp_tool(repo, "rebut_audit_report", &json!({ "markdown": true }));
        assert!(!err1);
        assert_eq!(rep1["summary"]["event_counts"]["ROLE_FIREWALL_VIOLATION"], 4);
        assert!(
            rep1["markdown"]
                .as_str()
                .unwrap_or("")
                .starts_with("# Governance & Mutation Proof Summary")
        );
        let (rep2, err2) = dispatch_mcp_tool(repo, "audit_report", &json!({}));
        assert!(!err2);
        assert_eq!(rep2["events_count"], 4);
    }
}

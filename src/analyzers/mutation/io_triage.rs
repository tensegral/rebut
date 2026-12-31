//! Pure-Core Triage (`ROADMAP.md` §1.1 step 4a, §3.2, `AC-F6`, `W4-D4`).
//!
//! Static Tree-sitter AST + import-gated + dead-branch-safe + same-scope 1-hop callee
//! classifier separating pure logic from stateful/I/O shells (DB/ORM, Network/HTTP/Sockets,
//! FS writes/deletes, Subprocess/Shell). Explicitly exempts logging & pure read-only ops.

use super::ast_util::{find_fn_ast_node, parse_core4_tree};
use crate::foundation::ts_lang::node_text_str as node_text;
use crate::foundation::types::FunctionSpan;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IoTriageResult {
    pub is_io_bound: bool,
    pub category: Option<&'static str>,
    pub matched_signal: Option<String>,
    pub via_callee: Option<String>,
}

#[derive(Debug, Default)]
struct FileImports {
    /// Imported module roots (lowercased for Python/JS/Rust; exact Go package paths).
    modules: HashSet<String>,
    /// Local alias -> canonical `(module, symbol)` (e.g. `run -> ("subprocess", "run")`).
    symbol_aliases: HashMap<String, (String, String)>,
    /// Local module alias -> canonical module (e.g. `sp -> "subprocess"`).
    module_aliases: HashMap<String, String>,
}

fn collect_imports_from_root(root: Node<'_>, src: &str, tag: &str) -> FileImports {
    let mut imp = FileImports::default();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let kind = node.kind();
        let text = node_text(node, src).trim();
        match tag {
            "python" => {
                if kind == "import_statement" {
                    if let Some(rest) = text.strip_prefix("import ") {
                        for part in rest.split(',') {
                            let p = part.trim();
                            if let Some((orig, alias)) = p.split_once(" as ") {
                                let m = orig.trim().to_string();
                                let top = m.split('.').next().unwrap_or(&m).to_string();
                                imp.modules.insert(m.clone());
                                imp.modules.insert(top);
                                imp.module_aliases.insert(alias.trim().to_string(), m);
                            } else if !p.is_empty() {
                                let top = p.split('.').next().unwrap_or(p).to_string();
                                imp.modules.insert(p.to_string());
                                imp.modules.insert(top);
                            }
                        }
                    }
                    continue;
                } else if kind == "import_from_statement" {
                    if let Some(rest) = text.strip_prefix("from ")
                        && let Some((mod_part, sym_part)) = rest.split_once(" import ")
                    {
                        let m = mod_part.trim().to_string();
                        let top = m.split('.').next().unwrap_or(&m).to_string();
                        imp.modules.insert(m.clone());
                        imp.modules.insert(top);
                        let cleaned = sym_part.trim().trim_matches(|c| c == '(' || c == ')');
                        for item in cleaned.split(',') {
                            let it = item.trim();
                            if it.is_empty() {
                                continue;
                            }
                            if let Some((orig, alias)) = it.split_once(" as ") {
                                imp.symbol_aliases
                                    .insert(alias.trim().to_string(), (m.clone(), orig.trim().to_string()));
                            } else {
                                imp.symbol_aliases
                                    .insert(it.to_string(), (m.clone(), it.to_string()));
                            }
                        }
                    }
                    continue;
                }
            }
            "javascript" | "typescript" | "tsx" => {
                if kind == "import_statement" {
                    if let Some(from_idx) = text.rfind(" from ") {
                        let raw_mod = text[from_idx + 6..]
                            .trim()
                            .trim_end_matches(';')
                            .trim()
                            .trim_matches(|c| c == '"' || c == '\'');
                        let norm_mod = raw_mod.strip_prefix("node:").unwrap_or(raw_mod).to_string();
                        imp.modules.insert(norm_mod.clone());
                        if let Some(base) = norm_mod.split('/').next() {
                            imp.modules.insert(base.to_string());
                        }
                        let lhs = text[..from_idx].trim().strip_prefix("import ").unwrap_or("").trim();
                        if let Some(br_start) = lhs.find('{')
                            && let Some(br_end) = lhs.rfind('}')
                        {
                            for item in lhs[br_start + 1..br_end].split(',') {
                                let it = item.trim();
                                if let Some((orig, alias)) = it.split_once(" as ") {
                                    imp.symbol_aliases.insert(
                                        alias.trim().to_string(),
                                        (norm_mod.clone(), orig.trim().to_string()),
                                    );
                                } else if !it.is_empty() {
                                    imp.symbol_aliases
                                        .insert(it.to_string(), (norm_mod.clone(), it.to_string()));
                                }
                            }
                        } else if let Some(star_alias) = lhs.strip_prefix("* as ") {
                            imp.module_aliases
                                .insert(star_alias.trim().to_string(), norm_mod.clone());
                        } else if !lhs.is_empty() && !lhs.contains('{') {
                            imp.module_aliases.insert(lhs.to_string(), norm_mod.clone());
                        }
                    }
                    continue;
                } else if kind == "variable_declarator"
                    && let Some(req_pos) = text.find("require(")
                    && let Some(end_p) = text[req_pos + 8..].find(')')
                {
                    let after = &text[req_pos + 8..];
                    let raw_mod = after[..end_p]
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'');
                    let norm_mod = raw_mod.strip_prefix("node:").unwrap_or(raw_mod).to_string();
                    imp.modules.insert(norm_mod.clone());
                    if let Some(base) = norm_mod.split('/').next() {
                        imp.modules.insert(base.to_string());
                    }
                    if let Some(eq) = text.find('=') {
                        let lhs = text[..eq].trim();
                        if lhs.starts_with('{') && lhs.ends_with('}') {
                            for item in lhs[1..lhs.len() - 1].split(',') {
                                let it = item.trim();
                                if let Some((orig, alias)) = it.split_once(':') {
                                    imp.symbol_aliases.insert(
                                        alias.trim().to_string(),
                                        (norm_mod.clone(), orig.trim().to_string()),
                                    );
                                } else if !it.is_empty() {
                                    imp.symbol_aliases
                                        .insert(it.to_string(), (norm_mod.clone(), it.to_string()));
                                }
                            }
                        } else if !lhs.is_empty() {
                            imp.module_aliases.insert(lhs.to_string(), norm_mod);
                        }
                    }
                }
            }
            "rust" => {
                if kind == "use_declaration" {
                    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                    for marker in [
                        "std::process",
                        "tokio::process",
                        "std::fs",
                        "tokio::fs",
                        "std::net",
                        "tokio::net",
                        "reqwest",
                        "hyper",
                        "sqlx",
                        "diesel",
                        "redis",
                    ] {
                        if compact.contains(marker) {
                            imp.modules.insert(marker.to_string());
                        }
                    }
                    if compact.contains("std::process::Command")
                        || compact.contains("tokio::process::Command")
                        || compact.contains("process::{") && compact.contains("Command")
                    {
                        imp.symbol_aliases.insert(
                            "Command".to_string(),
                            ("std::process".to_string(), "Command".to_string()),
                        );
                    }
                    if compact.contains("std::net::TcpStream")
                        || compact.contains("tokio::net::TcpStream")
                    {
                        imp.symbol_aliases.insert(
                            "TcpStream".to_string(),
                            ("std::net".to_string(), "TcpStream".to_string()),
                        );
                    }
                    if compact.contains("std::net::UdpSocket")
                        || compact.contains("tokio::net::UdpSocket")
                    {
                        imp.symbol_aliases.insert(
                            "UdpSocket".to_string(),
                            ("std::net".to_string(), "UdpSocket".to_string()),
                        );
                    }
                    continue;
                }
            }
            "go" if kind == "import_spec" => {
                let cleaned = text.trim();
                let (alias_opt, path_part) = if let Some((a, p)) = cleaned.split_once(' ') {
                    (Some(a.trim()), p.trim())
                } else {
                    (None, cleaned)
                };
                let pkg = path_part.trim_matches(|c| c == '"' || c == '`').to_string();
                let pkg_name = pkg.rsplit('/').next().unwrap_or(&pkg).to_string();
                imp.modules.insert(pkg.clone());
                imp.modules.insert(pkg_name.clone());
                if let Some(a) = alias_opt
                    && !matches!(a, "." | "_")
                {
                    imp.module_aliases.insert(a.to_string(), pkg);
                }
                continue;
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    imp
}

fn strip_outer_parens(mut s: &str) -> &str {
    s = s.trim();
    while s.starts_with('(') && s.ends_with(')') && s.len() >= 2 {
        s = s[1..s.len() - 1].trim();
    }
    s
}

fn is_constant_false_cond(cond_text: &str) -> bool {
    let s = strip_outer_parens(cond_text);
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        s,
        "False"
            | "false"
            | "0"
            | "None"
            | "null"
            | "undefined"
            | "nil"
            | "\"\""
            | "''"
            | "[]"
            | "{}"
            | "not True"
            | "not 1"
    ) || matches!(
        compact.as_str(),
        "!true" | "!1" | "1==2" | "0==1" | "2==1" | "1==0" | "1!=1" | "0!=0" | "false==true"
    )
}

fn is_constant_true_cond(cond_text: &str) -> bool {
    let s = strip_outer_parens(cond_text);
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(s, "True" | "true" | "1" | "not False" | "not 0")
        || matches!(
            compact.as_str(),
            "!false" | "!0" | "1==1" | "0==0" | "true==true"
        )
}

fn is_nested_fn_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "lambda"
            | "closure_expression"
            | "func_literal"
    )
}

fn is_unconditional_terminator(kind: &str) -> bool {
    matches!(
        kind,
        "return_statement"
            | "raise_statement"
            | "throw_statement"
            | "break_statement"
            | "continue_statement"
    )
}

fn collect_fn_params_and_shadows(
    fn_node: Node<'_>,
    src: &str,
) -> (HashSet<String>, HashSet<String>) {
    let mut params = HashSet::new();
    let mut shadows = HashSet::new();
    if let Some(p_node) = fn_node
        .child_by_field_name("parameters")
        .or_else(|| fn_node.child_by_field_name("parameter"))
    {
        let mut stack = vec![p_node];
        while let Some(n) = stack.pop() {
            if matches!(n.kind(), "identifier" | "shorthand_property_identifier_pattern") {
                let name = node_text(n, src).trim();
                if !name.is_empty() {
                    params.insert(name.to_string());
                }
            } else {
                let mut cur = n.walk();
                for ch in n.children(&mut cur) {
                    stack.push(ch);
                }
            }
        }
    }
    if let Some(body) = fn_node.child_by_field_name("body") {
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            let k = n.kind();
            if is_nested_fn_kind(k) {
                if let Some(nm) = n.child_by_field_name("name") {
                    shadows.insert(node_text(nm, src).trim().to_string());
                }
                continue;
            }
            if matches!(k, "variable_declarator" | "assignment" | "short_var_declaration")
                && let Some(lhs) = n
                    .child_by_field_name("name")
                    .or_else(|| n.child_by_field_name("left"))
            {
                let lhs_txt = node_text(lhs, src).trim();
                if !lhs_txt.is_empty()
                    && lhs_txt
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    shadows.insert(lhs_txt.to_string());
                }
            }
            let mut cur = n.walk();
            for ch in n.children(&mut cur) {
                stack.push(ch);
            }
        }
    }
    (params, shadows)
}

fn is_exempt_logging_callee(callee_compact: &str) -> bool {
    let c = callee_compact.trim_end_matches('!');
    c == "print"
        || c == "println"
        || c == "eprintln"
        || c == "dbg"
        || c.starts_with("logging.")
        || c.starts_with("logger.")
        || c.starts_with("log.")
        || c.starts_with("log::")
        || c.starts_with("tracing::")
        || matches!(
            c,
            "console.log"
                | "console.info"
                | "console.warn"
                | "console.error"
                | "console.debug"
                | "console.trace"
                | "fmt.Print"
                | "fmt.Printf"
                | "fmt.Println"
                | "fmt.Sprint"
                | "fmt.Sprintf"
                | "fmt.Sprintln"
        )
}

fn python_open_has_write_mode_literal(call_node: Node<'_>, src: &str) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut pos_idx = 0usize;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        let mode_node = if child.kind() == "keyword_argument" {
            let key = child
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim())
                .unwrap_or("");
            if key == "mode" {
                child.child_by_field_name("value")
            } else {
                None
            }
        } else {
            let cur_idx = pos_idx;
            pos_idx += 1;
            if cur_idx == 1 { Some(child) } else { None }
        };
        if let Some(val) = mode_node
            && val.kind() == "string"
        {
            let txt = node_text(val, src).trim();
            let stripped = txt
                .trim_start_matches(['r', 'R', 'b', 'B', 'u', 'U'])
                .trim_matches(|c| c == '"' || c == '\'');
            if stripped.chars().any(|ch| matches!(ch, 'w' | 'a' | 'x' | '+')) {
                return true;
            }
        }
    }
    false
}

fn classify_call_side_effect(
    call_node: Node<'_>,
    callee_compact: &str,
    src: &str,
    tag: &str,
    imports: &FileImports,
    fn_params: &HashSet<String>,
    local_shadows: &HashSet<String>,
) -> Option<(&'static str, String)> {
    if is_exempt_logging_callee(callee_compact) {
        return None;
    }

    // Resolve alias prefixes for `alias.method` or bare imported `sym`
    let resolved_pair: Option<(String, String)> =
        if let Some((lhs, rhs)) = callee_compact.split_once('.') {
            imports
                .module_aliases
                .get(lhs)
                .map(|m| (m.clone(), rhs.to_string()))
                .or_else(|| Some((lhs.to_string(), rhs.to_string())))
        } else {
            imports.symbol_aliases.get(callee_compact).cloned()
        };

    // 1. Database / ORM (import-gated modules + parameter-verified DB receivers + Rust ORM macros)
    let recv_root = callee_compact.split('.').next().unwrap_or("");
    let recv_is_param_or_self =
        fn_params.contains(recv_root) || matches!(recv_root, "self" | "this");
    let has_db_import = |m: &str| {
        imports.modules.contains(m)
            || imports
                .module_aliases
                .values()
                .any(|v| v == m || v.starts_with(&format!("{}.", m)))
    };
    let is_db_macro = tag == "rust"
        && (callee_compact.starts_with("sqlx::query")
            || callee_compact.starts_with("diesel::"));
    let is_param_db_call = recv_is_param_or_self
        && ((callee_compact.ends_with(".execute")
            && (callee_compact.contains("cursor")
                || callee_compact.contains("session")
                || callee_compact.contains("conn")
                || callee_compact.contains("db")))
            || callee_compact.starts_with("cursor.execute")
            || callee_compact.starts_with("session.query")
            || callee_compact.starts_with("session.commit")
            || callee_compact.starts_with("session.execute")
            || callee_compact.starts_with("db.query")
            || callee_compact.starts_with("db.exec")
            || callee_compact.contains(".prisma."));
    let is_imported_db_mod = resolved_pair.as_ref().is_some_and(|(m, sym)| {
        (m == "sqlite3" && has_db_import("sqlite3") && sym == "connect")
            || (m == "sqlalchemy" && has_db_import("sqlalchemy"))
            || (m == "psycopg" && has_db_import("psycopg"))
            || (m == "psycopg2" && has_db_import("psycopg2"))
            || (m == "redis" && has_db_import("redis"))
            || (m == "prisma" && has_db_import("prisma"))
            || (m == "knex" && has_db_import("knex"))
            || (m == "mongoose" && has_db_import("mongoose"))
            || (m == "typeorm" && has_db_import("typeorm"))
    }) || (callee_compact == "knex" && has_db_import("knex"));
    if is_db_macro || is_param_db_call || is_imported_db_mod {
        return Some(("db_orm", callee_compact.to_string()));
    }

    // 2. Network / HTTP / Sockets
    let is_net_call = match tag {
        "python" => {
            if let Some((ref m, ref sym)) = resolved_pair {
                (m == "requests"
                    && matches!(
                        sym.as_str(),
                        "get" | "post" | "put" | "delete" | "patch" | "head" | "request"
                    )
                    && imports.modules.contains("requests"))
                    || (m == "httpx" && imports.modules.contains("httpx"))
                    || ((m == "urllib.request" || (m == "urllib" && sym.starts_with("request.")))
                        && imports.modules.contains("urllib"))
                    || (m == "aiohttp" && imports.modules.contains("aiohttp"))
                    || (m == "socket"
                        && matches!(sym.as_str(), "create_connection" | "socket")
                        && imports.modules.contains("socket"))
            } else {
                false
            }
        }
        "javascript" | "typescript" | "tsx" => {
            // Bare global `fetch(...)` / `globalThis.fetch(...)` / `window.fetch(...)` ONLY
            // (never `.fetch()` and never locally shadowed `const fetch = ...`!).
            let unshadowed_fetch = (callee_compact == "fetch"
                && !local_shadows.contains("fetch")
                && !fn_params.contains("fetch"))
                || matches!(callee_compact, "globalThis.fetch" | "window.fetch");
            unshadowed_fetch
                || resolved_pair.as_ref().is_some_and(|(m, _)| {
                    m == "axios" && imports.modules.contains("axios")
                })
        }
        "rust" => {
            callee_compact.starts_with("reqwest::")
                || callee_compact.starts_with("hyper::")
                || callee_compact.starts_with("std::net::TcpStream::connect")
                || callee_compact.starts_with("tokio::net::TcpStream::connect")
                || callee_compact.starts_with("std::net::UdpSocket::bind")
                || (callee_compact == "TcpStream::connect"
                    && (imports.modules.contains("std::net")
                        || imports.modules.contains("tokio::net")
                        || imports.symbol_aliases.contains_key("TcpStream")))
                || (callee_compact == "UdpSocket::bind"
                    && (imports.modules.contains("std::net")
                        || imports.modules.contains("tokio::net")
                        || imports.symbol_aliases.contains_key("UdpSocket")))
        }
        "go" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            ((m == "http" || m == "net/http")
                && imports.modules.contains("net/http")
                && matches!(sym.as_str(), "Get" | "Post" | "PostForm" | "Head" | "Do"))
                || ((m == "net")
                    && imports.modules.contains("net")
                    && matches!(sym.as_str(), "Dial" | "DialTimeout"))
        }),
        _ => false,
    };
    if is_net_call {
        return Some(("network_http", callee_compact.to_string()));
    }

    // 3. Filesystem Writes / Deletes
    let is_fs_write = match tag {
        "python" => {
            if matches!(callee_compact, "open" | "io.open") {
                python_open_has_write_mode_literal(call_node, src)
            } else if imports.modules.contains("pathlib")
                && (callee_compact.ends_with(".write_text")
                    || callee_compact.ends_with(".write_bytes")
                    || callee_compact.ends_with(".unlink"))
            {
                true
            } else if let Some((ref m, ref sym)) = resolved_pair {
                (m == "os"
                    && imports.modules.contains("os")
                    && matches!(sym.as_str(), "remove" | "unlink"))
                    || (m == "shutil"
                        && imports.modules.contains("shutil")
                        && sym == "rmtree")
            } else {
                false
            }
        }
        "javascript" | "typescript" | "tsx" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            (m == "fs" || m == "fs/promises")
                && imports.modules.contains("fs")
                && matches!(
                    sym.as_str(),
                    "writeFile"
                        | "writeFileSync"
                        | "appendFile"
                        | "appendFileSync"
                        | "unlink"
                        | "unlinkSync"
                        | "rm"
                        | "rmSync"
                        | "promises.writeFile"
                        | "promises.appendFile"
                        | "promises.unlink"
                        | "promises.rm"
                )
        }),
        "rust" => {
            callee_compact.starts_with("std::fs::write")
                || callee_compact.starts_with("std::fs::remove_file")
                || callee_compact.starts_with("std::fs::remove_dir_all")
                || callee_compact.starts_with("std::fs::create_dir_all")
                || callee_compact.starts_with("std::fs::File::create")
                || callee_compact.starts_with("std::fs::OpenOptions::new")
                || callee_compact.starts_with("tokio::fs::write")
                || callee_compact.starts_with("tokio::fs::remove_file")
                || callee_compact.starts_with("tokio::fs::OpenOptions::new")
                || ((imports.modules.contains("std::fs") || imports.modules.contains("tokio::fs"))
                    && matches!(
                        callee_compact,
                        "fs::write"
                            | "fs::remove_file"
                            | "fs::remove_dir_all"
                            | "fs::create_dir_all"
                            | "File::create"
                            | "OpenOptions::new"
                            | "write"
                            | "remove_file"
                            | "remove_dir_all"
                    ))
        }
        "go" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            m == "os"
                && imports.modules.contains("os")
                && matches!(
                    sym.as_str(),
                    "WriteFile" | "Remove" | "RemoveAll" | "Create" | "OpenFile"
                )
        }),
        _ => false,
    };
    if is_fs_write {
        return Some(("fs_write", callee_compact.to_string()));
    }

    // 4. Subprocess / Shell
    let is_subprocess = match tag {
        "python" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            (m == "subprocess"
                && imports.modules.contains("subprocess")
                && matches!(
                    sym.as_str(),
                    "run" | "Popen" | "call" | "check_output" | "check_call"
                ))
                || (m == "os" && imports.modules.contains("os") && sym == "system")
        }),
        "javascript" | "typescript" | "tsx" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            m == "child_process"
                && imports.modules.contains("child_process")
                && matches!(
                    sym.as_str(),
                    "exec" | "execSync" | "spawn" | "spawnSync" | "execFile" | "execFileSync"
                )
        }),
        "rust" => {
            callee_compact.starts_with("std::process::Command::new")
                || callee_compact.starts_with("tokio::process::Command::new")
                || (callee_compact == "Command::new"
                    && (imports.modules.contains("std::process")
                        || imports.modules.contains("tokio::process")
                        || imports.symbol_aliases.contains_key("Command")))
        }
        "go" => resolved_pair.as_ref().is_some_and(|(m, sym)| {
            (m == "exec" || m == "os/exec")
                && imports.modules.contains("os/exec")
                && matches!(sym.as_str(), "Command" | "CommandContext")
        }),
        _ => false,
    };
    if is_subprocess {
        return Some(("subprocess", callee_compact.to_string()));
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn scan_node_for_io_and_local_calls(
    node: Node<'_>,
    root_fn_id: usize,
    src: &str,
    tag: &str,
    imports: &FileImports,
    fn_params: &HashSet<String>,
    local_shadows: &HashSet<String>,
    enclosing_class: Option<&str>,
    local_calls: &mut Vec<String>,
) -> Option<(&'static str, String)> {
    let kind = node.kind();

    // Anti-spoof: do NOT recurse into uninvoked nested functions / lambdas / closures.
    if node.id() != root_fn_id && is_nested_fn_kind(kind) {
        return None;
    }

    // Dead-branch spoofing defense: `while False: ...`
    if matches!(kind, "while_statement" | "while_expression")
        && let Some(cond) = node.child_by_field_name("condition")
        && is_constant_false_cond(node_text(cond, src))
    {
        return None;
    }

    // Dead-branch spoofing defense: `if False: ... elif ...: ... else: ...` & `if True: ... else: ...`
    if matches!(kind, "if_statement" | "if_expression")
        && let Some(cond) = node.child_by_field_name("condition")
    {
        let cond_txt = node_text(cond, src);
        if is_constant_false_cond(cond_txt) {
            let mut cur = node.walk();
            for alt in node.children_by_field_name("alternative", &mut cur) {
                if let Some(hit) = scan_node_for_io_and_local_calls(
                    alt, root_fn_id, src, tag, imports, fn_params, local_shadows, enclosing_class, local_calls,
                ) {
                    return Some(hit);
                }
            }
            return None;
        }
        if is_constant_true_cond(cond_txt) {
            if let Some(cons) = node.child_by_field_name("consequence") {
                return scan_node_for_io_and_local_calls(
                    cons, root_fn_id, src, tag, imports, fn_params, local_shadows, enclosing_class, local_calls,
                );
            }
            return None;
        }
    }

    // Short-circuit dead-RHS defense: `False and open(...)` / `True or open(...)`
    if matches!(kind, "boolean_operator" | "binary_expression")
        && let (Some(lhs), Some(op), Some(rhs)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("operator"),
            node.child_by_field_name("right"),
        )
    {
        let op_txt = node_text(op, src).trim();
        let lhs_txt = node_text(lhs, src);
        let rhs_unreachable = (matches!(op_txt, "and" | "&&") && is_constant_false_cond(lhs_txt))
            || (matches!(op_txt, "or" | "||") && is_constant_true_cond(lhs_txt));
        if rhs_unreachable {
            return scan_node_for_io_and_local_calls(
                lhs, root_fn_id, src, tag, imports, fn_params, local_shadows, enclosing_class, local_calls,
            );
        }
        let _ = rhs;
    }

    if matches!(kind, "call" | "call_expression" | "macro_invocation") {
        let callee_node = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("macro"))
            .or_else(|| node.named_child(0));
        if let Some(cn) = callee_node {
            let callee_compact: String = node_text(cn, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if let Some(hit) = classify_call_side_effect(
                node,
                &callee_compact,
                src,
                tag,
                imports,
                fn_params,
                local_shadows,
            ) {
                return Some(hit);
            }
            // Record same-scope local calls ONLY: bare top-level `foo(...)` OR `self.foo(...)` / `this.foo(...)`.
            if !callee_compact.contains('.') && !callee_compact.contains("::") {
                if !callee_compact.is_empty() && !imports.symbol_aliases.contains_key(&callee_compact)
                {
                    local_calls.push(callee_compact);
                }
            } else if let Some(cls) = enclosing_class {
                let method_opt = callee_compact
                    .strip_prefix("self.")
                    .or_else(|| callee_compact.strip_prefix("this."));
                if let Some(m) = method_opt
                    && !m.contains('.')
                    && !m.is_empty()
                {
                    local_calls.push(format!("{}.{}", cls, m));
                }
            }
        }
    }

    // Halt statement traversal after unconditional terminators (`return`/`raise`/`throw`/`break`/`continue`).
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(hit) = scan_node_for_io_and_local_calls(
            child,
            root_fn_id,
            src,
            tag,
            imports,
            fn_params,
            local_shadows,
            enclosing_class,
            local_calls,
        ) {
            return Some(hit);
        }
        if is_unconditional_terminator(child.kind()) {
            break;
        }
    }
    None
}

/// Classifies whether `fn_span` (or a same-scope 1-hop same-file callee) performs I/O side effects.
pub fn triage_function_io_bound(
    source_code: &str,
    rel_path: &str,
    lang: &str,
    fn_span: &FunctionSpan,
    file_functions: &[FunctionSpan],
) -> IoTriageResult {
    let Some((tree, tag)) = parse_core4_tree(source_code, rel_path, lang) else {
        return IoTriageResult::default();
    };
    let root = tree.root_node();
    let imports = collect_imports_from_root(root, source_code, tag);

    let mut best = None;
    find_fn_ast_node(root, fn_span.start, fn_span.end, &mut best);
    let Some((_, _, fn_node)) = best else {
        return IoTriageResult::default();
    };

    let (fn_params, local_shadows) = collect_fn_params_and_shadows(fn_node, source_code);
    let enclosing_class = fn_span.name.rsplit_once('.').map(|(cls, _)| cls);
    let mut local_calls = Vec::new();
    if let Some((cat, sig)) = scan_node_for_io_and_local_calls(
        fn_node,
        fn_node.id(),
        source_code,
        tag,
        &imports,
        &fn_params,
        &local_shadows,
        enclosing_class,
        &mut local_calls,
    ) {
        return IoTriageResult {
            is_io_bound: true,
            category: Some(cat),
            matched_signal: Some(sig),
            via_callee: None,
        };
    }

    // Same-scope 1-hop callee inspection (skips self-recursion and cross-class collisions).
    let mut seen_callees = HashSet::new();
    for target_name in local_calls {
        if target_name == fn_span.name || !seen_callees.insert(target_name.clone()) {
            continue;
        }
        let Some(callee_span) = file_functions.iter().find(|f| f.name == target_name) else {
            continue;
        };
        if callee_span.start == fn_span.start && callee_span.end == fn_span.end {
            continue;
        }
        let mut callee_best = None;
        find_fn_ast_node(root, callee_span.start, callee_span.end, &mut callee_best);
        if let Some((_, _, c_node)) = callee_best {
            let (c_params, c_shadows) = collect_fn_params_and_shadows(c_node, source_code);
            let mut ignored = Vec::new();
            let c_cls = callee_span.name.rsplit_once('.').map(|(cls, _)| cls);
            if let Some((cat, sig)) = scan_node_for_io_and_local_calls(
                c_node,
                c_node.id(),
                source_code,
                tag,
                &imports,
                &c_params,
                &c_shadows,
                c_cls,
                &mut ignored,
            ) {
                return IoTriageResult {
                    is_io_bound: true,
                    category: Some(cat),
                    matched_signal: Some(sig),
                    via_callee: Some(callee_span.name.clone()),
                };
            }
        }
    }

    IoTriageResult::default()
}

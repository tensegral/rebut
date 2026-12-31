mod file_guard;
mod install;
mod policy;
mod post_guard;
mod shell_guard;
mod shell_redirects;
mod shell_role;
mod shell_tokens;
mod stop_guard;

use crate::foundation::audit::record_audit_event;
use crate::foundation::config::RebutConfig;
use crate::foundation::diag;
use serde_json::json;
use std::path::Path;

pub use install::{install_ci_workflow, install_hooks};
pub use policy::{
    HookOutcome, check_non_blind_role, check_proof_certification_role, check_verify_role,
};

pub fn run_hook_event(repo_path: &Path, event: &str, stdin_payload: &str) -> HookOutcome {
    let ev_lower = event.trim().to_lowercase();
    let cfg = match RebutConfig::load_strict(repo_path) {
        Ok(c) => c,
        Err(err) => {
            let reason = format!(
                "INVALID_REBUT_TOML: {} Fix TOML syntax or `[gate].mode` (`gradual` | `strict`) in `rebut.toml`.",
                err
            );
            diag::warn("config", &reason);
            record_audit_event(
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
            let fields = policy::extract_hook_fields(stdin_payload);
            let tool_l = fields.tool_name.to_lowercase();
            let is_shell_tool = tool_l.contains("bash")
                || tool_l.contains("shell")
                || tool_l.contains("command")
                || tool_l.contains("terminal")
                || ev_lower.contains("shell");
            if is_shell_tool {
                if let Some(ref cmd_str) = fields.shell_command {
                    if let Some(blocked) = shell_guard::enforce_always_on_shell_guard(
                        repo_path,
                        &cfg,
                        fields.agent_role.as_deref(),
                        cmd_str,
                    ) {
                        return blocked;
                    }
                    if let Some(ref role) = fields.agent_role
                        && let Some(blocked) =
                            shell_role::enforce_bash_role_firewall(repo_path, &cfg, role, cmd_str)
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
            file_guard::handle_pre_tool_file(repo_path, &cfg, &ev_lower, &fields, stdin_payload)
        }
        "post-tool" | "posttooluse" | "after-file-edit" | "afterfileedit"
        | "after-shell-execution" | "aftershellexecution" => {
            post_guard::handle_post_tool(repo_path, &cfg, &ev_lower, stdin_payload)
        }
        "stop" | "pre-commit" | "precommit" => {
            stop_guard::handle_stop(repo_path, &cfg, &ev_lower, stdin_payload)
        }
        _ => HookOutcome {
            exit_code: 0,
            stdout_json: None,
            stderr_msg: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::config::SessionState;
    use crate::foundation::text::{normalized_ast_sha256, now_utc_iso8601};
    use crate::foundation::types::TestProofBinding;
    use serde_json::json;
    use std::fs;
    use stop_guard::collect_unverified_modified_function_cmds;
    use tempfile::tempdir;

    #[test]
    fn test_install_hooks_bash_matcher_and_architect_allowlist_and_bash_firewall() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();

        let res = install_hooks(repo, "claude");
        assert_eq!(res["status"], "success");
        let settings_raw =
            fs::read_to_string(repo.join(".claude/settings.json")).expect("read settings");
        assert!(settings_raw.contains("Read|Write|Edit|MultiEdit|Bash|Grep|Glob"));

        for allowed in [
            "docs/design.md",
            ".env.example",
            "services/api/.env.example",
            ".agents/skills/my-skill/SKILL.md",
            "FACTORY.md",
            "README.md",
        ] {
            let p = json!({
                "agent_role": "architect",
                "tool_name": "Write",
                "tool_input": { "file_path": allowed, "content": "# ok\n" }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                0,
                "architect must be allowed to write {}",
                allowed
            );
        }

        for blocked in ["src/app.py", "tests/test_app.py", ".env"] {
            let p = json!({
                "agent_role": "architect",
                "tool_name": "Write",
                "tool_input": { "file_path": blocked, "content": "x=1\n" }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &p);
            assert_eq!(out.exit_code, 2, "architect must be blocked on {}", blocked);
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("ROLE_FIREWALL_VIOLATION")
            );
        }

        // `rebut.toml`, `rebut.waivers.json`, and `.github/workflows/*` are strictly human-only
        for gov in [
            "rebut.toml",
            "rebut.waivers.json",
            ".github/workflows/ci.yml",
        ] {
            let payload = json!({
                "agent_role": "architect",
                "tool_name": "Write",
                "tool_input": { "file_path": gov, "content": "x = 1\n" }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &payload);
            assert_eq!(out.exit_code, 2, "architect must be blocked on {}", gov);
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("PROTECTED_GOVERNANCE_PATH")
            );
        }

        // Bash firewall for verifier_blind
        for bad_cmd in [
            "cat src/app.py",
            "Get-Content src/app.py",
            "rg def_calc src/",
            "git show HEAD:src/app.py",
            "python -c \"print(open('src/app.py').read())\"",
            "Select-String -Path src/app.py -Pattern SECRET",
            "rebut verify --fast",
            "rebut audit report",
        ] {
            let p = json!({
                "agent_role": "verifier_blind",
                "tool_name": "Bash",
                "tool_input": { "command": bad_cmd }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &p);
            assert_eq!(out.exit_code, 2, "verifier_blind must block `{}`", bad_cmd);
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("ROLE_FIREWALL_VIOLATION")
            );
        }

        // D2: coder allowed `rebut verify --fast`, blocked on full `rebut verify` & `--receipt-out` & spoofed `--path --fast`
        for ok_coder in ["rebut verify --fast --json", "rebut pr-gate --base HEAD"] {
            let p = json!({
                "agent_role": "coder",
                "tool_name": "Bash",
                "tool_input": { "command": ok_coder }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                0,
                "coder must be allowed `{}`",
                ok_coder
            );
        }
        for bad_coder in [
            "rebut verify",
            "rebut verify --path --fast",
            "rebut verify --fast --receipt-out r.json",
            "rebut test unbind --target FUNC:f --test tests/test_a.py",
            "echo assert True > tests/test_a.py",
        ] {
            let p = json!({
                "agent_role": "coder",
                "tool_name": "Bash",
                "tool_input": { "command": bad_coder }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                2,
                "coder must block `{}`",
                bad_coder
            );
        }
    }

    #[test]
    fn test_stop_gate_missing_assertions_and_silver_threshold() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
        fs::write(
            repo.join("src/calc.py"),
            "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2\n",
        )
        .expect("write src");

        // verifier_blind Stop gate blocks test file without assertions
        fs::write(repo.join("tests/test_calc.py"), "def test_empty():\n    x = 1\n")
            .expect("write weak test");
        let mut st = SessionState::load(repo);
        SessionState::push_unique(&mut st.modified_files, "tests/test_calc.py");
        SessionState::push_unique(&mut st.modified_files, "src/calc.py");
        st.save(repo).expect("save state");

        let blind_stop = json!({ "agent_role": "verifier_blind" }).to_string();
        let out_blind_stop = run_hook_event(repo, "stop", &blind_stop);
        assert_eq!(out_blind_stop.exit_code, 2);
        assert_eq!(
            out_blind_stop.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("TEST_MISSING_ASSERTIONS")
        );

        // Sub-threshold SILVER must block Stop; only >= 80% SILVER passes
        let fn_src = "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2";
        let ast_hash = normalized_ast_sha256(fn_src, "python");
        let mut store = crate::analyzers::test_graph::TestGraphStore::default();
        store.bindings.push(TestProofBinding {
            target_id: "src/calc.py::FUNC:calc".to_string(),
            source_file: "src/calc.py".to_string(),
            symbol_id: "FUNC:calc".to_string(),
            test_file: "tests/test_calc.py".to_string(),
            verified_test_functions: Vec::new(),
            proof_grade: "SILVER".to_string(),
            mutants_killed: 1,
            mutants_total: 3,
            mutation_score: Some(0.33),
            ast_sha256: ast_hash,
            test_file_sha256: "abc".to_string(),
            verified_at_utc: now_utc_iso8601(),
            lineage_note: None,
            run_count: 1,
            mutation_gate_status: None,
        });
        crate::analyzers::test_graph::save_test_graph_store(repo, &store).expect("save store");
        let missing_sub = collect_unverified_modified_function_cmds(
            repo,
            &st,
            &store,
            &["src/calc.py".to_string()],
        );
        assert_eq!(missing_sub.len(), 1, "sub-threshold SILVER must fail stop");

        store.bindings[0].mutants_killed = 2;
        store.bindings[0].mutation_score = Some(0.67);
        store.bindings[0].run_count = 2;
        let missing_run2 = collect_unverified_modified_function_cmds(
            repo,
            &st,
            &store,
            &["src/calc.py".to_string()],
        );
        assert_eq!(
            missing_run2.len(),
            1,
            "run_count >= 2 bypass is deleted: SILVER < 0.80 must still block stop"
        );

        // Give test_calc.py a real assertion and >= 80% SILVER -> must pass
        fs::write(
            repo.join("tests/test_calc.py"),
            "from src.calc import calc\n\ndef test_calc():\n    assert calc(5) == 10\n",
        )
        .expect("write asserting test");
        store.bindings[0].mutants_killed = 4;
        store.bindings[0].mutants_total = 5;
        store.bindings[0].mutation_score = Some(0.80);
        let missing_qual = collect_unverified_modified_function_cmds(
            repo,
            &st,
            &store,
            &["src/calc.py".to_string()],
        );
        assert!(
            missing_qual.is_empty(),
            "SILVER with mutation_score >= 0.80 must pass stop"
        );
    }
}

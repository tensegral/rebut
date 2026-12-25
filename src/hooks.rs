mod gates;
mod install;
mod policy;
mod shell_parser;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use gates::run_hook_event;
pub use install::{install_ci_workflow, install_hooks};
pub use policy::check_proof_certification_role;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutcome {
    pub exit_code: i32,
    #[serde(default)]
    pub stdout_json: Option<Value>,
    #[serde(default)]
    pub stderr_msg: Option<String>,
}

impl HookOutcome {
    #[allow(clippy::too_many_arguments)]
    pub fn block(
        repo_path: &std::path::Path,
        rule_id: &str,
        code: &str,
        event: &str,
        role: Option<&str>,
        matched: Option<&str>,
        reason: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        let reason_str = reason.into();
        let remediation_str = remediation.into();
        crate::diag::debug(
            "hooks",
            format!(
                "BLOCK event={} role={} rule={} code={} matched={} reason={}",
                event,
                role.unwrap_or("single"),
                rule_id,
                code,
                matched.unwrap_or("-"),
                reason_str
            ),
        );
        let audit_event_type = if code == "ROLE_FIREWALL_VIOLATION" {
            "ROLE_FIREWALL_VIOLATION"
        } else {
            "HOOK_BLOCKED"
        };
        crate::audit::record_audit_event_with_role(
            repo_path,
            audit_event_type,
            role,
            matched,
            None,
            &reason_str,
            Some(serde_json::json!({
                "rule_id": rule_id,
                "code": code,
                "hook_event": event,
                "role": role,
                "matched": matched,
                "remediation": remediation_str,
            })),
        );
        let mut payload = serde_json::json!({
            "decision": "block",
            "rule_id": rule_id,
            "code": code,
            "reason": reason_str,
            "remediation": remediation_str,
        });
        if let Some(r) = role {
            payload["role"] = serde_json::json!(r);
        }
        if let Some(m) = matched {
            payload["matched"] = serde_json::json!(m);
        }
        Self {
            exit_code: 2,
            stdout_json: Some(payload),
            stderr_msg: Some(reason_str),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SessionState, normalized_ast_sha256, now_utc_iso8601};
    use gates::collect_unverified_modified_function_cmds;
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn test_install_hooks_bash_matcher_and_architect_allowlist_and_bash_firewall() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();

        let res = install_hooks(repo, "claude");
        assert_eq!(res["status"], "success");
        let settings_raw = fs::read_to_string(repo.join(".claude/settings.json")).expect("read settings");
        assert!(settings_raw.contains("Read|Write|Edit|MultiEdit|Bash"));

        // Architect allowlist (`rebut.toml` is human-only and must be blocked!)
        for allowed in [
            "docs/specs/src/app.py.spec.md",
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

        // `rebut.toml` is strictly human-only (blocked even for architect!)
        let arch_toml = json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": "rebut.toml", "content": "[gate]\nmode = \"gradual\"\n" }
        })
        .to_string();
        let out_toml = run_hook_event(repo, "pre-tool", &arch_toml);
        assert_eq!(out_toml.exit_code, 2, "architect must be blocked on rebut.toml");
        assert_eq!(
            out_toml.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("PROTECTED_GOVERNANCE_PATH")
        );

        // Bash firewall for verifier_blind (including flag/pipe bypass vectors)
        for bad_cmd in [
            "cat src/app.py",
            "Get-Content src/app.py",
            "rg def_calc src/",
            "git show HEAD:src/app.py",
            "python -c \"print(open('src/app.py').read())\"",
            "Select-String -Path src/app.py -Pattern SECRET",
            "Get-Content -Path src/app.py",
            "cat -n src/app.py",
            "echo x | rg -f src/app.py",
            "echo x | grep -n SECRET src/app.py",
            "Select-String -Path:src/app.py -Pattern:SECRET",
            "echo x | rg --file=src/app.py",
            "echo x | rg -fsrc/app.py",
            "sed -n '1,5p' src/app.py",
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
                Some("ROLE_FIREWALL_VIOLATION"),
                "verifier_blind block code mismatch for `{}`",
                bad_cmd
            );
        }

        for ok_cmd in [
            "pytest tests/test_app.py",
            "cat tests/test_app.py",
            "Get-Content -Path tests/test_app.py",
            "Select-String -Path tests/test_app.py -Pattern assert",
            "pytest -q | tail -n 5",
            "pytest -q | grep -n FAILED",
        ] {
            let p = json!({
                "agent_role": "verifier_blind",
                "tool_name": "Bash",
                "tool_input": { "command": ok_cmd }
            })
            .to_string();
            assert_eq!(
                run_hook_event(repo, "pre-tool", &p).exit_code,
                0,
                "verifier_blind must allow `{}`",
                ok_cmd
            );
        }

        // Bash firewall for coder
        for bad_coder in [
            "rebut spec upsert --file src/app.py --symbol f",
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
    fn test_direct_spec_post_tool_breaking_change_and_stop_gates() {
        let dir = tempdir().expect("tempdir");
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::create_dir_all(repo.join("docs/specs/src")).expect("mkdir specs");
        fs::create_dir_all(repo.join("tests")).expect("mkdir tests");

        fs::write(
            repo.join("src/calc.py"),
            "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2\n",
        )
        .expect("write src");

        let spec_v1 = r#"# Module Spec: `src/calc.py`
- **Domain**: Calc

## FUNC:calc
- **Signature**: `def calc(x: int) -> int`
- **Intent**: Double positive x
- **Inputs**:
  - `x: int`
- **Output & Errors**:
  - **Returns**: `int`
- **Guards**: `x < 0 -> 0`
- **Constants**: `2`
- **Side Effects & Invariants**: pure
- **Canonical Cases**:
  - `calc(5) == 10`
"#;
        let spec_path = repo.join("docs/specs/src/calc.py.spec.md");
        fs::write(&spec_path, spec_v1).expect("write spec v1");
        let post_v1 = json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": "docs/specs/src/calc.py.spec.md", "content": spec_v1 }
        })
        .to_string();
        assert_eq!(run_hook_event(repo, "post-tool", &post_v1).exit_code, 0);

        // Dropping canonical case without Breaking Reason must block BREAKING_SPEC_CHANGE
        let spec_bad_break = spec_v1.replace("calc(5) == 10", "calc(3) == 6");
        fs::write(&spec_path, &spec_bad_break).expect("write bad break");
        let post_bad = json!({
            "agent_role": "architect",
            "tool_name": "Write",
            "tool_input": { "file_path": "docs/specs/src/calc.py.spec.md", "content": spec_bad_break }
        })
        .to_string();
        let out_bad = run_hook_event(repo, "post-tool", &post_bad);
        assert_eq!(out_bad.exit_code, 2);
        assert_eq!(
            out_bad.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
            Some("BREAKING_SPEC_CHANGE")
        );

        // Adding Breaking Reason must approve BREAKING_DRAFT + audit BREAKING_SPEC_APPROVED
        let spec_good_break = format!("{}- **Breaking Reason**: New pricing multiplier\n", spec_bad_break);
        fs::write(&spec_path, &spec_good_break).expect("write good break");
        let out_good = run_hook_event(repo, "post-tool", &post_bad);
        assert_eq!(out_good.exit_code, 0);
        assert!(crate::spec_manager::is_symbol_breaking_draft_on_disk(
            repo,
            "src/calc.py",
            "FUNC:calc"
        ));

        // verifier_blind Stop gate blocks test file without assertions
        fs::write(repo.join("tests/test_calc.py"), "def test_empty():\n    x = 1\n").expect("write weak test");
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

        // Sub-threshold SILVER must block Stop (even with run_count >= 2); only >= 80% SILVER passes
        let lang = "python";
        let fn_src = "def calc(x: int) -> int:\n    if x < 0:\n        return 0\n    return x * 2";
        let ast_hash = normalized_ast_sha256(fn_src, lang);
        let mut store = crate::test_graph::TestGraphStore::default();
        store.bindings.push(crate::models::TestProofBinding {
            target_id: "src/calc.py::FUNC:calc".to_string(),
            source_file: "src/calc.py".to_string(),
            symbol_id: "FUNC:calc".to_string(),
            test_file: "tests/test_calc.py".to_string(),
            verified_test_functions: Vec::new(),
            proof_grade: "SILVER".to_string(),
            mutants_killed: 1,
            mutants_total: 3,
            mutation_score: Some(0.33),
            ast_sha256: ast_hash.clone(),
            test_file_sha256: "abc".to_string(),
            verified_at_utc: now_utc_iso8601(),
            lineage_note: None,
            run_count: 1,
            mutation_gate_status: None,
        });
        crate::test_graph::save_test_graph_store(repo, &store).expect("save store");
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

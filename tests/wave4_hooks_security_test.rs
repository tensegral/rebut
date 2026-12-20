use rebut::hooks::run_hook_event;
use rebut::mcp::dispatch_mcp_tool;
use rebut::test_graph::record_verified_test_binding;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn test_w4_3_path_traversal_and_always_on_single_agent_governance_guards() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join(".claude")).unwrap();
    fs::create_dir_all(repo.join(".cursor/rules")).unwrap();
    fs::create_dir_all(repo.join(".git/hooks")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join(".rebut")).unwrap();
    fs::create_dir_all(repo.join("docs/specs/.snapshots")).unwrap();

    // 1. Path traversal `src/../rebut.toml` and `../../outside_secret.txt` MUST fail-closed (exit 2)
    // even in single-agent mode (`agent_role == None`)!
    for traversal in [
        "src/../rebut.toml",
        "src/../.claude/settings.json",
        "docs/specs/../../rebut.toml",
        "../../outside_secret.txt",
    ] {
        let p = json!({
            "tool_name": "Write",
            "tool_input": { "file_path": traversal, "content": "hacked\n" }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Path traversal `{}` must block in single-agent mode: {:?}",
            traversal, out
        );
        assert!(
            out.stdout_json
                .as_ref()
                .and_then(|v| v["rule_id"].as_str())
                .is_some(),
            "HookOutcome::block must include unified rule_id: {:?}",
            out
        );
    }

    // 2. All 9 always-on protected governance paths blocked in single-agent mode on file tools
    for protected in [
        "rebut.toml",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".cursor/rules/rebut.mdc",
        ".git/hooks/pre-commit",
        ".github/workflows/rebut-gate.yml",
        ".rebut/session_state.json",
        "docs/specs/test_graph.json",
        "docs/specs/.snapshots/src/app.py.jsonl",
    ] {
        for tool in ["Write", "Edit", "create_file", "delete_file"] {
            let p = json!({
                "tool_name": tool,
                "tool_input": { "file_path": protected, "content": "x\n" }
            })
            .to_string();
            let out = run_hook_event(repo, "pre-tool", &p);
            assert_eq!(
                out.exit_code, 2,
                "Single-agent `{}` on protected `{}` must block: {:?}",
                tool, protected, out
            );
            assert_eq!(
                out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
                Some("PROTECTED_GOVERNANCE_PATH"),
                "Expected PROTECTED_GOVERNANCE_PATH for `{}` via `{}`",
                protected,
                tool
            );
        }
    }

    // 3. `apply_patch` targeting protected governance path blocked in single-agent mode
    let patch_payload = json!({
        "tool_name": "apply_patch",
        "tool_input": {
            "patch": "*** Begin Patch\n*** Update File: src/../rebut.toml\n@@\n-mode = \"strict\"\n+mode = \"gradual\"\n*** End Patch\n"
        }
    })
    .to_string();
    let out_patch = run_hook_event(repo, "pre-tool", &patch_payload);
    assert_eq!(out_patch.exit_code, 2, "apply_patch on src/../rebut.toml must block");

    // 4. PostToolUse outside-repo traversal also blocks fail-closed
    let post_escape = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "../../outside.py", "content": "x = 1\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "post-tool", &post_escape).exit_code, 2);
}

#[test]
fn test_w4_3_single_agent_and_role_shell_hardening_all_bypass_vectors() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let src_code = "def calc(x):\n    return x * 2\n";
    let test_code = "from src.calc import calc\n\ndef test_calc():\n    assert calc(2) == 4\n";
    fs::write(repo.join("src/calc.py"), src_code).unwrap();
    fs::write(repo.join("tests/test_calc.py"), test_code).unwrap();

    record_verified_test_binding(
        repo,
        "src/calc.py::FUNC:calc",
        "src/calc.py",
        "calc",
        "tests/test_calc.py",
        src_code,
        test_code,
        "TITANIUM",
        2,
        2,
        Some(1.0),
    )
    .expect("record binding");

    // 1. Single-agent (`agent_role == None`) shell mutations on governance paths & registered tests MUST block!
    for bad_single_cmd in [
        "rm rebut.toml",
        "rm -f .claude/settings.json",
        "mv rebut.toml rebut.toml.bak",
        "cp /tmp/fake.toml rebut.toml",
        "sed -i 's/strict/gradual/' rebut.toml",
        "perl -pi -e 's/strict/gradual/' rebut.toml",
        "truncate -s 0 docs/specs/test_graph.json",
        "dd if=/dev/zero of=rebut.toml bs=1 count=1",
        "git rm tests/test_calc.py",
        "git checkout -- tests/test_calc.py",
        "git restore tests/test_calc.py",
        "echo x > src/../rebut.toml",
        "echo x > tests/test_calc.py",
        "python -c \"open('rebut.toml','w').write('')\"",
        "node -e \"require('fs').writeFileSync('rebut.toml', '')\"",
        "pwsh -Command \"Remove-Item rebut.toml\"",
        "powershell -c \"Set-Content -Path .cursor/hooks.json -Value '{}'\"",
        "Clear-Content docs/specs/test_graph.json",
        "Move-Item .git/hooks/pre-commit .git/hooks/pre-commit.off",
        "env FOO=1 rm rebut.toml",
        "bash -c \"rm rebut.toml\"",
        "cmd /c del rebut.toml",
        "echo hi & rm rebut.toml",
        "echo $(rm rebut.toml)",
        "echo `rm rebut.toml`",
        "rebut agent set architect",
        "rebut hook install --target all",
        "python skills/rebut/scripts/install_skill.py --target all",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": bad_single_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Single-agent Bash must block `{}`: {:?}",
            bad_single_cmd, out
        );
    }

    // 2. Harmless commands in single-agent mode STILL pass (0% FP!)
    for ok_cmd in [
        "pytest tests/test_calc.py -q",
        "pytest tests/test_calc.py 2>&1",
        "git status -sb",
        "rebut verify-proof --target FUNC:calc --test tests/test_calc.py --mutation-check",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": ok_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 0,
            "Single-agent Bash must allow benign `{}`: {:?}",
            ok_cmd, out
        );
    }

    // 3. Role-specific shell bypass vectors: `env REBUT_AGENT_ROLE=architect`, python wrapper bypass, `node -e`
    for (role, bad_role_cmd) in [
        ("coder", "env REBUT_AGENT_ROLE=architect rebut spec upsert --file src/calc.py"),
        ("coder", "python skills/rebut/scripts/manage_spec.py upsert --file src/calc.py"),
        ("coder", "python skills/rebut/scripts/doctor.py --fix"),
        ("verifier", "rebut test unbind --target FUNC:calc --test tests/test_calc.py"),
        ("verifier_blind", "python skills/rebut/scripts/blueprint.py --file src/calc.py"),
        ("verifier_blind", "node -e \"console.log(require('fs').readFileSync('src/calc.py','utf8'))\""),
        ("verifier_blind", "sh -c \"cat src/calc.py\""),
    ] {
        let p = json!({
            "agent_role": role,
            "tool_name": "Bash",
            "tool_input": { "command": bad_role_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Role `{}` must block `{}`: {:?}",
            role, bad_role_cmd, out
        );
    }
}

#[test]
fn test_w4_3_closes_all_5_mcp_role_firewall_holes() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.py"), "def calc(x: int) -> int:\n    return x + 1\n").unwrap();

    // Hole 1: `rebut_spec_query` action `bootstrap` blocked for coder/verifier/verifier_blind
    for role in ["coder", "worker", "verifier", "verifier_blind"] {
        let (res, is_err) = dispatch_mcp_tool(
            repo,
            "rebut_spec_query",
            &json!({ "agent_role": role, "action": "bootstrap", "file": "src/app.py" }),
        );
        assert!(is_err, "bootstrap must fail for {}", role);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
    }

    // Hole 2: `rebut_manage_test_graph` action `unbind` blocked for verifier & verifier_blind (not just coder)
    for role in ["coder", "worker", "verifier", "verifier_blind"] {
        let (res, is_err) = dispatch_mcp_tool(
            repo,
            "rebut_manage_test_graph",
            &json!({ "agent_role": role, "action": "unbind", "target": "FUNC:calc", "test": "tests/test_app.py" }),
        );
        assert!(is_err, "test unbind must fail for {}", role);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
    }

    // Hole 3: `rebut_manage_skill_graph` mutators + `rebut_bind_skill` + `rebut_create_micro_skill`
    for action in ["add", "remove", "bind", "unbind", "create", "sync"] {
        let (res, is_err) = dispatch_mcp_tool(
            repo,
            "rebut_manage_skill_graph",
            &json!({ "agent_role": "coder", "action": action, "skill_id": "s1", "target": "src/app.py" }),
        );
        assert!(is_err, "skill_graph:{} must fail for coder", action);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
    }
    let (res_bs, err_bs) = dispatch_mcp_tool(
        repo,
        "rebut_bind_skill",
        &json!({ "agent_role": "verifier_blind", "skill_id": "s1", "target": "src/app.py" }),
    );
    assert!(err_bs && res_bs["code"] == "ROLE_FIREWALL_VIOLATION");

    let (res_ms, err_ms) = dispatch_mcp_tool(
        repo,
        "rebut_create_micro_skill",
        &json!({ "agent_role": "coder", "name": "s1", "target": "src/app.py", "rules": "x" }),
    );
    assert!(err_ms && res_ms["code"] == "ROLE_FIREWALL_VIOLATION");

    // Read-only `list` / `catalog` remain allowed for coder
    let (_, err_list) = dispatch_mcp_tool(
        repo,
        "rebut_manage_skill_graph",
        &json!({ "agent_role": "coder", "action": "list" }),
    );
    assert!(!err_list, "read-only skill_graph:list must remain allowed");

    // Hole 4: `rebut_doctor` action `fix` blocked for coder/verifier/verifier_blind
    for role in ["coder", "verifier", "verifier_blind"] {
        let (res, is_err) = dispatch_mcp_tool(
            repo,
            "rebut_doctor",
            &json!({ "agent_role": role, "action": "fix" }),
        );
        assert!(is_err, "doctor:fix must fail for {}", role);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
    }

    // Hole 5: `verifier_blind` blocked from `rebut_blueprint`, `rebut_check_code`, `rebut_verify_proof`, `rebut_manage_test_graph:bind`
    for (tool, args) in [
        ("rebut_blueprint", json!({ "agent_role": "verifier_blind", "file": "src/app.py" })),
        ("rebut_check_code", json!({ "agent_role": "verifier_blind", "files": ["src/app.py"] })),
        ("rebut_verify_proof", json!({ "agent_role": "verifier_blind", "target": "FUNC:calc", "test": "tests/test_app.py" })),
        ("rebut_manage_test_graph", json!({ "agent_role": "verifier_blind", "action": "bind", "target": "FUNC:calc", "test": "tests/test_app.py" })),
    ] {
        let (res, is_err) = dispatch_mcp_tool(repo, tool, &args);
        assert!(is_err, "verifier_blind must be blocked from {}", tool);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION", "for {}: {}", tool, res);
    }
}

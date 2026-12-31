use rebut::engines::hooks::run_hook_event;
use rebut::interface::mcp::dispatch_mcp_tool;
use rebut::analyzers::test_integrity::record_verified_test_binding;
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

    // 2. All always-on protected governance paths blocked in single-agent mode on file tools
    for protected in [
        "rebut.toml",
        "rebut.waivers.json",
        "nested/rebut.waivers.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".cursor/rules/rebut.mdc",
        ".git/hooks/pre-commit",
        ".github/workflows/rebut-gate.yml",
        ".github/workflows/ci.yml",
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
        "python -c \"open('rebut.waivers.json','w').write('[]')\"",
        "python -c \"open('.github/workflows/ci.yml','w').write('on: push')\"",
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

    // 3. Role-specific shell bypass vectors: `env REBUT_AGENT_ROLE=architect`, python wrapper bypass, `node -e`, D2 verify firewall
    for (role, bad_role_cmd) in [
        ("coder", "env REBUT_AGENT_ROLE=architect rebut test unbind --target FUNC:calc --test tests/test_calc.py"),
        ("coder", "rebut verify"),
        ("coder", "rebut verify --fast --receipt-out out.dsse.json"),
        ("coder", "rebut pr-gate --mutate-paths src/**"),
        ("verifier", "rebut test unbind --target FUNC:calc --test tests/test_calc.py"),
        ("verifier_blind", "rebut verify --fast"),
        ("verifier_blind", "rebut pr-gate --base HEAD"),
        ("verifier_blind", "rebut check-code --files src/calc.py"),
        ("verifier_blind", "rebut audit"),
        ("verifier_blind", "python skills/rebut/scripts/pr_gate.py --base HEAD"),
        ("verifier_blind", "python skills/rebut/scripts/audit.py"),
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

    // D2: coder/worker ALLOWED `rebut verify --fast` and Layer-1 `rebut pr-gate` (without --mutate-paths/--receipt-out)
    for ok_coder_cmd in ["rebut verify --fast", "rebut pr-gate --base HEAD"] {
        let p = json!({
            "agent_role": "coder",
            "tool_name": "Bash",
            "tool_input": { "command": ok_coder_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 0,
            "Coder must be allowed `{}` under D2: {:?}",
            ok_coder_cmd, out
        );
    }
}

#[test]
fn test_w4_3_closes_all_mcp_role_firewall_holes_and_d2_matrix() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/app.py"),
        "def calc(x: int) -> int:\n    \"\"\"SECRET_DOC\"\"\"\n    return x + 1\n",
    )
    .unwrap();

    // 1. D2 verify matrix: coder/worker allowed fast=true ONLY; blocked fast=false
    for role in ["coder", "worker"] {
        let (res_full, err_full) = dispatch_mcp_tool(
            repo,
            "rebut_verify",
            &json!({ "agent_role": role, "fast": false }),
        );
        assert!(err_full, "rebut_verify full must fail for {}", role);
        assert_eq!(res_full["code"], "ROLE_FIREWALL_VIOLATION");

        let (res_fast, _) = dispatch_mcp_tool(
            repo,
            "rebut_verify",
            &json!({ "agent_role": role, "fast": true }),
        );
        assert_ne!(
            res_fast["code"], "ROLE_FIREWALL_VIOLATION",
            "rebut_verify fast=true must pass role firewall for {}: {}",
            role, res_fast
        );
    }

    // 2. D2 verify matrix: verifier_blind/architect/planner blocked on BOTH fast=true and fast=false
    for role in ["verifier_blind", "architect", "planner"] {
        for fast in [true, false] {
            let (res, is_err) = dispatch_mcp_tool(
                repo,
                "rebut_verify",
                &json!({ "agent_role": role, "fast": fast }),
            );
            assert!(is_err, "rebut_verify(fast={}) must fail for {}", fast, role);
            assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
        }
    }

    // 3. Proof certification & audit role blocks
    for role in ["coder", "worker", "architect", "planner", "verifier_blind"] {
        let (res, is_err) = dispatch_mcp_tool(
            repo,
            "rebut_verify_proof",
            &json!({ "agent_role": role, "target": "FUNC:calc", "test": "tests/test_app.py" }),
        );
        assert!(is_err, "rebut_verify_proof must fail for {}", role);
        assert_eq!(res["code"], "ROLE_FIREWALL_VIOLATION");
    }

    let (aud_res, aud_err) = dispatch_mcp_tool(
        repo,
        "rebut_audit_report",
        &json!({ "agent_role": "verifier_blind" }),
    );
    assert!(aud_err && aud_res["code"] == "ROLE_FIREWALL_VIOLATION");

    // 4. `rebut_blind` succeeds for verifier_blind with zero source/docstring leakage
    let (blind_res, blind_err) = dispatch_mcp_tool(
        repo,
        "rebut_blind",
        &json!({ "agent_role": "verifier_blind", "target": "FUNC:src/app.py::calc", "file": "src/app.py" }),
    );
    assert!(!blind_err, "rebut_blind must succeed: {}", blind_res);
    assert_eq!(blind_res["blind_mode"], true);
    assert_eq!(blind_res["source_code"], "");
    assert_eq!(blind_res["docstring"], "");
    assert!(!blind_res.to_string().contains("SECRET_DOC"));
}

#[test]
fn test_w4_3_audit_round1_c1_c2_c4_m9_hardening() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    let src_code = "def calc(x):\n    return x * 2\n";
    let test_code = "from src.calc import calc\n\ndef test_calc():\n    assert calc(2) == 4\n";
    let rs_code = "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn test_add() {\n        assert_eq!(add(1, 2), 3);\n    }\n}\n";
    fs::write(repo.join("src/calc.py"), src_code).unwrap();
    fs::write(repo.join("tests/test_calc.py"), test_code).unwrap();
    fs::write(repo.join("src/math.rs"), rs_code).unwrap();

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

    // C1 + Minor 1: NTFS trailing dot/space on protected path & relative repo root `Path::new(".")` escaping upward
    let p_dot = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "rebut.toml.", "content": "mode = \"gradual\"\n" }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "pre-tool", &p_dot).exit_code, 2);

    let p_rel_root = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "../../outside_escape.txt", "content": "x\n" }
    })
    .to_string();
    assert_eq!(
        run_hook_event(std::path::Path::new("."), "pre-tool", &p_rel_root).exit_code,
        2,
        "Relative repo root `Path::new(\".\")` must reject `../../outside_escape.txt`"
    );

    // C2: quote tracking, nesting depth fail-closed, global flags, git subcommands, perl -i, cp dest/basename, python3.12, open r+
    for bypass_cmd in [
        "echo \"it's $(rm rebut.toml)\"",
        "bash -c \"bash -c \\\"bash -c 'bash -c \\\\\\\"echo hi\\\\\\\"'\\\"\"",
        "rebut -v hook install --target all",
        "git -C . checkout -- tests/test_calc.py",
        "git checkout HEAD tests/test_calc.py",
        "git config core.hooksPath /tmp/evil",
        "git reset --hard HEAD",
        "git clean -fd",
        "perl -p -e 's/strict/gradual/' -i.save rebut.toml",
        "cp /tmp/rebut.toml .",
        "python -c \"open('rebut.toml','r+').write('x')\"",
        "python3.12 skills/rebut/scripts/install_skill.py --target all",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": bypass_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Audit C2 bypass command must block: `{}` -> {:?}",
            bypass_cmd, out
        );
    }

    // M9: verifier_blind shell leak vectors (`git cat-file`, attached `-e<pat>`)
    for blind_cmd in [
        "git cat-file -p HEAD:src/calc.py",
        "grep -e\"def\" src/calc.py",
    ] {
        let p = json!({
            "agent_role": "verifier_blind",
            "tool_name": "Bash",
            "tool_input": { "command": blind_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Audit M9 verifier_blind leak must block: `{}` -> {:?}",
            blind_cmd, out
        );
    }

    // C4.1: TargetFile / CodeContent schema tampering test file
    let p_target_file = json!({
        "tool_name": "write_to_file",
        "tool_input": {
            "TargetFile": "tests/test_calc.py",
            "CodeContent": "def test_calc():\n    assert True\n"
        }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_target_file).exit_code,
        2,
        "TargetFile/CodeContent tampering test file must block"
    );

    // C4.2: MultiEdit with protected path in edits[1]
    let p_multi = json!({
        "tool_name": "MultiEdit",
        "tool_input": {
            "edits": [
                { "file_path": "src/calc.py", "old_string": "x * 2", "new_string": "x * 3" },
                { "file_path": "rebut.toml", "old_string": "strict", "new_string": "gradual" }
            ]
        }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_multi).exit_code,
        2,
        "MultiEdit targeting rebut.toml in edits[1] must block"
    );

    // C4.3/C4.4: apply_patch targeting inline Rust test file `src/math.rs` fails closed
    let p_patch_rs = json!({
        "tool_name": "apply_patch",
        "tool_input": {
            "patch": "*** Begin Patch\n*** Update File: src/math.rs\n@@\n-    #[test]\n     fn test_add()\n*** End Patch\n"
        }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_patch_rs).exit_code,
        2,
        "apply_patch modifying inline Rust test file src/math.rs must fail closed"
    );

    // C4.1: rename tool targeting protected path
    let p_rename = json!({
        "tool_name": "rename_file",
        "tool_input": { "file_path": "rebut.toml", "new_path": "rebut.toml.off" }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_rename).exit_code,
        2,
        "rename_file on rebut.toml must block"
    );

    // Round 2 Audit CRITICAL #1: wrapper unwrapping MUST preserve quoting before `bash -c`/`sh -c`
    for wrapped_cmd in [
        "env FOO=1 bash -c \"rm rebut.toml\"",
        "command bash -c \"rm rebut.toml\"",
        "exec sh -c \"rm rebut.toml\"",
        "nohup sh -c \"rm tests/test_calc.py\"",
        "timeout 5 bash -c \"rm rebut.toml\"",
        "FOO=1 sh -c \"rm rebut.toml\"",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": wrapped_cmd }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Round 2 C1 wrapper+shell bypass must block: `{}`",
            wrapped_cmd
        );
    }

    // Round 2 Audit CRITICAL #2: inline script quoted-path extraction on script token (not raw seg)
    for coder_inline in [
        "python -c \"open('docs/specs/src/calc.py.spec.md','w').write('x')\"",
        "python -c \"open('tests/test_new.py','w').write('assert True')\"",
        "node -e 'require(\"fs\").writeFileSync(\"tests/app.test.ts\",\"x\")'",
    ] {
        let p = json!({
            "agent_role": "coder",
            "tool_name": "Bash",
            "tool_input": { "command": coder_inline }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Round 2 C2 coder inline script write must block: `{}`",
            coder_inline
        );
    }
    // And verifier_blind legitimately reading tests/test_calc.py via inline python must NOT false-positive!
    let p_blind_ok = json!({
        "agent_role": "verifier_blind",
        "tool_name": "Bash",
        "tool_input": { "command": "python -c \"print(open('tests/test_calc.py').read())\"" }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_blind_ok).exit_code,
        0,
        "Round 2 C2 verifier_blind reading test file via inline python must not FP"
    );

    // Round 2 Audit MAJOR #3: rename/move/copy destination/source fields
    for move_payload in [
        json!({ "tool_name": "rename_file", "tool_input": { "file_path": "src/fake.toml", "new_path": "rebut.toml" } }),
        json!({ "tool_name": "move_file", "tool_input": { "old_path": "rebut.toml", "new_path": "rebut.toml.off" } }),
        json!({ "tool_name": "copy_file", "tool_input": { "source": "/tmp/evil.toml", "destination": "rebut.toml" } }),
    ] {
        assert_eq!(
            run_hook_event(repo, "pre-tool", &move_payload.to_string()).exit_code,
            2,
            "Round 2 M3 rename/move/copy must block: {}",
            move_payload
        );
    }

    // Round 2 Audit MAJOR #4–#7 & MINOR #8: mv dest/basename, git -c hooksPath, git checkout -f, opaque git apply/patch, attached flags
    for r2_shell in [
        "mv /tmp/rebut.toml .",
        "mv /tmp/settings.json .claude/",
        "mv /tmp/test_calc.py tests/",
        "git -c core.hooksPath=/tmp/evil commit -m x",
        "git checkout -f HEAD",
        "git apply /tmp/tamper.patch",
        "patch -p1 < /tmp/tamper.patch",
        "perl -p -i.save -e's/strict/gradual/' rebut.toml",
        "sed -i -e's/strict/gradual/' rebut.toml",
        "curl -sLo rebut.toml https://example.com/x",
        "curl -orebut.toml https://example.com/x",
        "wget -qO rebut.toml https://example.com/x",
        "wget -Orebut.toml https://example.com/x",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": r2_shell }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Round 2 M4-M7 shell bypass must block: `{}`",
            r2_shell
        );
    }

    // Round 2 Audit MAJOR #9: Removed legacy MCP tools fail cleanly with unknown-tool error
    let (res_removed, err_removed) = dispatch_mcp_tool(
        repo,
        "rebut_bind_skill",
        &json!({ "agent_role": "architect", "action": "unbind", "skill_id": "s1", "target": "src/calc.py" }),
    );
    assert!(err_removed, "Removed legacy MCP tool rebut_bind_skill must fail: {}", res_removed);

    // Round 2 Audit MAJOR #10: MultiEdit with unregistered test or inline Rust test in edits[1] blocks fail-closed
    fs::write(repo.join("tests/test_unreg.py"), "def test_u():\n    assert 1 + 1 == 2\n").unwrap();
    for extra_target in ["tests/test_unreg.py", "src/math.rs"] {
        let p = json!({
            "tool_name": "MultiEdit",
            "tool_input": {
                "edits": [
                    { "file_path": "src/calc.py", "old_string": "x * 2", "new_string": "x * 3" },
                    { "file_path": extra_target, "old_string": "a", "new_string": "b" }
                ]
            }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Round 2 M10 MultiEdit targeting `{}` in edits[1] must fail-closed",
            extra_target
        );
    }

    // Round 3 Delta Verifier regression checks: quoted `cmd /c`, `git apply --stat --apply`, `patch -- --check`, multi-file `apply_patch` adding new `.rs` with inline test
    for r3_cmd in [
        "cmd /c \"del rebut.toml\"",
        "cmd /c \"rm tests/test_calc.py\"",
        "cmd /c \"bash -c 'rm rebut.toml'\"",
        "cmd /c bash -c \"rm rebut.toml\"",
        "git apply --check --apply /tmp/tamper.patch",
        "git apply --stat --apply /tmp/tamper.patch",
        "git apply -- --check",
        "patch rebut.toml -- --check",
        "git commit --no-verify -m 'bypass'",
        "git commit -nm 'bypass'",
        "git push --no-verify origin main",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": r3_cmd }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p).exit_code,
            2,
            "Round 3 shell regression must block: `{}`",
            r3_cmd
        );
    }

    let p_multifile_new_rs = json!({
        "tool_name": "apply_patch",
        "tool_input": {
            "patch": "*** Begin Patch\n*** Add File: README.md\n+hi\n*** Add File: src/new_inline.rs\n+#[tokio::test(flavor = \"multi_thread\")]\n+async fn t() {}\n*** End Patch\n"
        }
    })
    .to_string();
    assert_eq!(
        run_hook_event(repo, "pre-tool", &p_multifile_new_rs).exit_code,
        2,
        "Round 3: multi-file apply_patch adding new .rs with inline test in 2nd file must block"
    );

    // Wave 2: dangling/escaping symlink (or Windows directory junction fallback) write block
    let mut created_escape_link: Option<String> = None;
    #[cfg(unix)]
    if std::os::unix::fs::symlink(
        repo.parent().unwrap().join("nonexistent_outside_target.txt"),
        repo.join("src/dangling_link.py"),
    )
    .is_ok()
    {
        created_escape_link = Some("src/dangling_link.py".to_string());
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(
            repo.parent().unwrap().join("nonexistent_outside_target.txt"),
            repo.join("src/dangling_link.py"),
        )
        .is_ok()
        {
            created_escape_link = Some("src/dangling_link.py".to_string());
        } else {
            let outside_dir = tempdir().expect("outside dir for junction");
            let junc = repo.join("src/escape_junc");
            let mk = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junc.to_str().unwrap(),
                    outside_dir.path().to_str().unwrap(),
                ])
                .output();
            if mk.is_ok_and(|o| o.status.success()) {
                created_escape_link = Some("src/escape_junc/evil.py".to_string());
            }
            let _keep_alive = outside_dir;
            if let Some(ref link_rel) = created_escape_link {
                let p_sym_file = json!({
                    "tool_name": "Write",
                    "tool_input": { "file_path": link_rel, "content": "x = 1\n" }
                })
                .to_string();
                assert_eq!(
                    run_hook_event(repo, "pre-tool", &p_sym_file).exit_code,
                    2,
                    "Write through escaping junction `{}` must block fail-closed",
                    link_rel
                );
                let p_sym_bash = json!({
                    "tool_name": "Bash",
                    "tool_input": { "command": format!("echo x > {}", link_rel) }
                })
                .to_string();
                assert_eq!(
                    run_hook_event(repo, "pre-tool", &p_sym_bash).exit_code,
                    2,
                    "Shell redirect through escaping junction `{}` must block fail-closed",
                    link_rel
                );
                created_escape_link = None;
            }
        }
    }
    if let Some(link_rel) = created_escape_link {
        let p_sym_file = json!({
            "tool_name": "Write",
            "tool_input": { "file_path": link_rel, "content": "x = 1\n" }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p_sym_file).exit_code,
            2,
            "Write through dangling/escaping symlink must block fail-closed"
        );
        let p_sym_bash = json!({
            "tool_name": "Bash",
            "tool_input": { "command": format!("echo x > {}", link_rel) }
        })
        .to_string();
        assert_eq!(
            run_hook_event(repo, "pre-tool", &p_sym_bash).exit_code,
            2,
            "Shell redirect through dangling/escaping symlink must block fail-closed"
        );
    }
}

#[test]
fn test_wave2_egm_audit_hardening_regressions() {
    let dir = tempdir().expect("tempdir");
    let repo = dir.path();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("docs/specs")).unwrap();
    fs::write(
        repo.join("src/pricing.py"),
        "def calc(x: int) -> int:\n    SECRET_VAL = 999\n    return x * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/billing.ts"),
        "export function charge({ amount = 500, currency }: { amount?: number; currency: string }): number {\n  return amount;\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_unreg.py"),
        "def test_u():\n    assert 1 == 1\n",
    )
    .unwrap();

    // 1. Uppercase Windows `.EXE`, unspaced redirects (`>`, `>|`, `2>>`, `<>`), CLI `--out*`,
    //    `rebut mcp`/`keygen`/`hook`, `--trust*` wrapper escalation, `$Env:` mixed case,
    //    unregistered test deletion, and runner config inline scripts MUST all block!
    for bad_cmd in [
        "REBUT.EXE hook install --target all",
        "PYTHON.EXE -c \"open('rebut.toml','w').write('x')\"",
        "echo x>rebut.toml",
        "echo x>|rebut.toml",
        "echo x 2>>rebut.toml",
        "echo x<>rebut.toml",
        "rebut pr-gate --base HEAD --out-json .claude/settings.json",
        "rebut audit report --out docs/specs/test_graph.json",
        "rebut mcp serve --role verifier",
        "rebut keygen --out-private k.pem",
        "python skills/rebut/scripts/pr_gate.py --base HEAD --trust-repo-config",
        "python skills/rebut/scripts/pr_gate.py --base HEAD --trust",
        "$Env:REBUT_TRUST_REPO_CONFIG=\"1\"",
        "rm tests/test_unreg.py",
        "python -c \"open('conftest.py','w').write('x')\"",
    ] {
        let p = json!({
            "tool_name": "Bash",
            "tool_input": { "command": bad_cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Wave 2 audit regression must block `{}`: {:?}",
            bad_cmd, out
        );
    }

    // 2. Role-specific audit regressions: CAT.EXE, pwsh inline read, `env -`, unknown role fail-closed
    for (role, cmd) in [
        ("verifier_blind", "CAT.EXE src/pricing.py"),
        (
            "verifier_blind",
            "pwsh -Command \"[System.IO.File]::ReadAllText('src/pricing.py')\"",
        ),
        ("coder", "env - rebut verify"),
        ("rogue_unknown_role", "echo harmless"),
    ] {
        let p = json!({
            "agent_role": role,
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        })
        .to_string();
        let out = run_hook_event(repo, "pre-tool", &p);
        assert_eq!(
            out.exit_code, 2,
            "Role `{}` must block `{}`: {:?}",
            role, cmd, out
        );
    }

    // 3. NotebookEdit `notebook_path`, quoted git diff `+++ "b/rebut.toml"`, and unknown role on file tool
    for payload in [
        json!({
            "tool_name": "NotebookEdit",
            "tool_input": { "notebook_path": "rebut.toml", "new_source": "x=1" }
        }),
        json!({
            "tool_name": "apply_patch",
            "tool_input": {
                "patch": "--- \"a/rebut.toml\"\n+++ \"b/rebut.toml\"\n@@ -1 +1 @@\n-strict\n+gradual\n"
            }
        }),
        json!({
            "agent_role": "rogue_unknown_role",
            "tool_name": "Read",
            "tool_input": { "file_path": "src/pricing.py" }
        }),
    ] {
        assert_eq!(
            run_hook_event(repo, "pre-tool", &payload.to_string()).exit_code,
            2,
            "Payload must block: {}",
            payload
        );
    }

    // 4. Non-git `verifier_blind` PostToolUse records test file -> Stop catches missing assertions
    fs::write(
        repo.join("tests/test_weak_blind.py"),
        "def test_empty():\n    x = 1\n",
    )
    .unwrap();
    let post_p = json!({
        "agent_role": "verifier_blind",
        "tool_name": "Write",
        "tool_input": { "file_path": "tests/test_weak_blind.py" }
    })
    .to_string();
    assert_eq!(run_hook_event(repo, "post-tool", &post_p).exit_code, 0);
    let stop_out = run_hook_event(
        repo,
        "stop",
        &json!({ "agent_role": "verifier_blind" }).to_string(),
    );
    assert_eq!(stop_out.exit_code, 2);
    assert_eq!(
        stop_out.stdout_json.as_ref().and_then(|v| v["code"].as_str()),
        Some("TEST_MISSING_ASSERTIONS")
    );

    // 5. `rebut blind` regressions: FILE: target, TS destructured default redaction, poisoned test_graph.json
    let poisoned_tg = json!({
        "schema_version": "1.0",
        "bindings": [{
            "target_id": "src/pricing.py::FUNC:calc",
            "source_file": "src/pricing.py",
            "symbol_id": "FUNC:calc",
            "test_file": "tests/../../src/pricing.py",
            "verified_test_functions": [],
            "proof_grade": "TITANIUM",
            "mutants_killed": 1,
            "mutants_total": 1,
            "mutation_score": 1.0,
            "ast_sha256": "deadbeef",
            "test_file_sha256": "deadbeef",
            "verified_at_utc": "2026-01-01T00:00:00Z"
        }]
    });
    fs::write(
        repo.join("docs/specs/test_graph.json"),
        serde_json::to_string_pretty(&poisoned_tg).unwrap(),
    )
    .unwrap();

    let blind_py = rebut::engines::blind::extract_blind_context(
        repo,
        Some("FILE:src/pricing.py"),
        Some("src/pricing.py"),
        None,
    );
    assert_eq!(blind_py.status, "success");
    assert!(
        !blind_py
            .existing_test_preview
            .as_deref()
            .unwrap_or("")
            .contains("SECRET_VAL"),
        "Poisoned test_graph traversal must NEVER leak production source: {:?}",
        blind_py.existing_test_preview
    );
    let blind_ts = rebut::engines::blind::extract_blind_context(
        repo,
        Some("FUNC:src/billing.ts::charge"),
        Some("src/billing.ts"),
        None,
    );
    assert_eq!(blind_ts.status, "success");
    assert!(
        !blind_ts.signature.contains("500"),
        "TS destructured default `= 500` must be stripped in blind signature: {}",
        blind_ts.signature
    );
}

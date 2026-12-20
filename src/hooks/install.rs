use serde_json::{Value, json};
use std::fs;
use std::path::Path;

fn ensure_hook_array(hooks_obj: &mut serde_json::Map<String, Value>, key: &str, entry: Value) {
    let arr = hooks_obj
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(list) = arr.as_array_mut() {
        let mut updated = false;
        for existing in list.iter_mut() {
            if existing.to_string().contains("rebut hook run") {
                if let (Some(ex_obj), Some(new_matcher)) =
                    (existing.as_object_mut(), entry.get("matcher").and_then(|v| v.as_str()))
                    && matches!(
                        ex_obj.get("matcher").and_then(|v| v.as_str()),
                        Some(
                            "Write|Edit|MultiEdit"
                                | "Read|Write|Edit|MultiEdit"
                                | "Write|Edit|MultiEdit|Bash"
                                | "Read|Write|Edit|MultiEdit|Bash"
                        )
                    )
                {
                    ex_obj.insert("matcher".to_string(), json!(new_matcher));
                }
                updated = true;
                break;
            }
        }
        if !updated {
            list.push(entry);
        }
    }
}

pub fn install_hooks(repo_path: &Path, target: &str) -> serde_json::Value {
    let t = target.trim().to_lowercase();
    let do_claude = t == "all" || t == "claude";
    let do_cursor = t == "all" || t == "cursor";
    let do_git = t == "all" || t == "git";

    let mut installed = Vec::new();
    let mut warnings = Vec::new();

    if do_claude {
        let claude_dir = repo_path.join(".claude");
        let settings_p = claude_dir.join("settings.json");
        let mut root = fs::read_to_string(&settings_p)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .unwrap_or_else(|| json!({}));
        if !root.is_object() {
            root = json!({});
        }
        if let Some(obj) = root.as_object_mut() {
            let hooks_val = obj.entry("hooks").or_insert_with(|| json!({}));
            if let Some(hmap) = hooks_val.as_object_mut() {
                ensure_hook_array(
                    hmap,
                    "PreToolUse",
                    json!({
                        "matcher": "Read|Write|Edit|MultiEdit|Bash|NotebookEdit|apply_patch|create_file|delete_file",
                        "hooks": [{ "type": "command", "command": "rebut hook run --event pre-tool --path ." }]
                    }),
                );
                ensure_hook_array(
                    hmap,
                    "PostToolUse",
                    json!({
                        "matcher": "Write|Edit|MultiEdit|Bash|NotebookEdit|apply_patch|create_file|delete_file",
                        "hooks": [{ "type": "command", "command": "rebut hook run --event post-tool --path ." }]
                    }),
                );
                ensure_hook_array(
                    hmap,
                    "Stop",
                    json!({
                        "hooks": [{ "type": "command", "command": "rebut hook run --event stop --path ." }]
                    }),
                );
            }
        }
        if fs::create_dir_all(&claude_dir).is_ok()
            && let Ok(pretty) = serde_json::to_string_pretty(&root)
            && fs::write(&settings_p, pretty).is_ok()
        {
            installed.push(".claude/settings.json".to_string());
        } else {
            warnings.push("Failed to write .claude/settings.json".to_string());
        }
    }

    if do_cursor {
        let cursor_dir = repo_path.join(".cursor");
        let hooks_p = cursor_dir.join("hooks.json");
        let mut root = fs::read_to_string(&hooks_p)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .unwrap_or_else(|| json!({ "version": 1, "hooks": {} }));
        if !root.is_object() {
            root = json!({ "version": 1, "hooks": {} });
        }
        if let Some(obj) = root.as_object_mut() {
            obj.entry("version").or_insert_with(|| json!(1));
            let hooks_val = obj.entry("hooks").or_insert_with(|| json!({}));
            if let Some(hmap) = hooks_val.as_object_mut() {
                ensure_hook_array(
                    hmap,
                    "beforeReadFile",
                    json!({ "command": "rebut hook run --event pre-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "afterFileEdit",
                    json!({ "command": "rebut hook run --event post-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "afterShellExecution",
                    json!({ "command": "rebut hook run --event post-tool --path ." }),
                );
                ensure_hook_array(
                    hmap,
                    "stop",
                    json!({ "command": "rebut hook run --event stop --path ." }),
                );
            }
        }
        if fs::create_dir_all(&cursor_dir).is_ok()
            && let Ok(pretty) = serde_json::to_string_pretty(&root)
            && fs::write(&hooks_p, pretty).is_ok()
        {
            installed.push(".cursor/hooks.json".to_string());
        } else {
            warnings.push("Failed to write .cursor/hooks.json".to_string());
        }
    }

    if do_git {
        let git_dir = repo_path.join(".git");
        if git_dir.is_dir() {
            let hooks_dir = git_dir.join("hooks");
            let pre_commit = hooks_dir.join("pre-commit");
            let script = "#!/bin/sh\nrebut hook run --event pre-commit --path .\n";
            if fs::create_dir_all(&hooks_dir).is_ok() && fs::write(&pre_commit, script).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = fs::metadata(&pre_commit) {
                        let mut perms = meta.permissions();
                        perms.set_mode(perms.mode() | 0o111);
                        let _ = fs::set_permissions(&pre_commit, perms);
                    }
                }
                installed.push(".git/hooks/pre-commit".to_string());
            } else {
                warnings.push("Failed to write .git/hooks/pre-commit".to_string());
            }
        } else {
            warnings.push("Skipped .git/hooks/pre-commit (not a git repository)".to_string());
        }
    }

    json!({
        "status": "success",
        "installed_hooks": installed,
        "warnings": warnings,
    })
}

pub fn install_ci_workflow(repo_path: &Path) -> serde_json::Value {
    let wf_dir = repo_path.join(".github").join("workflows");
    if let Err(e) = fs::create_dir_all(&wf_dir) {
        return json!({
            "status": "error",
            "message": format!("Failed to create .github/workflows: {}", e),
        });
    }
    let wf_rel = ".github/workflows/rebut-gate.yml";
    let wf_path = repo_path.join(wf_rel);
    let content = r#"name: Rebut Graph Gate

on:
  pull_request:
    branches: [ main, master ]
  push:
    branches: [ main, master ]

permissions:
  contents: read

jobs:
  rebut-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Rust Toolchain
        uses: dtolnay/rust-toolchain@stable

      - name: Build Rebut CLI
        run: cargo build --release

      - name: Validate 8-Field Specs
        run: ./target/release/rebut spec validate --path . --json

      - name: Run Static Code Guard on Changed Files
        shell: bash
        run: |
          CHANGED=$(git diff --name-only HEAD~1 HEAD -- || true)
          if [ -n "$CHANGED" ]; then
            FILES_CSV=$(echo "$CHANGED" | tr '\n' ',' | sed 's/,$//')
            ./target/release/rebut check-code --files "$FILES_CSV" --path . --json
          else
            echo "No changed files in diff; skipping check-code."
          fi

      - name: Run Rebut Graph Doctor
        run: ./target/release/rebut doctor --path . --json
"#;
    if let Err(e) = fs::write(&wf_path, content) {
        return json!({
            "status": "error",
            "workflow_file": wf_rel,
            "message": format!("Failed to write {}: {}", wf_rel, e),
        });
    }
    json!({
        "status": "success",
        "workflow_file": wf_rel,
        "checks": ["rebut spec validate", "rebut check-code", "rebut doctor"],
    })
}


# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, anti-tamper bypasses, or cryptographic receipt issues.

Report vulnerabilities privately via **[GitHub Security Advisories](https://github.com/tensegral/rebut/security/advisories/new)** with:
- A minimal reproducible test case or diff
- Affected `rebut` version (`rebut --version`) and OS
- Impact summary (e.g., command execution, policy bypass, receipt/waiver forgery)

We aim to acknowledge reports within **72 hours** and publish coordinated fixes with regression tests.

## In-Scope Security Boundaries

- **Untrusted Repo Execution:** Command execution via untrusted `rebut.toml`, adapter scripts, or privileged GitHub Action triggers (`pull_request_target`, `workflow_run`, `issue_comment`).
- **Role & Hook Firewalls:** Bypasses of `rebut blind` zero-leak stripping, shell/file hooks, or MCP role isolation (`coder`, `verifier_blind`).
- **Cryptographic Receipts & Waivers:** Forgery, replay, or self-approval bypasses in Ed25519 DSSE (`in-toto` v1) receipts or Maker–Checker waivers (`rebut verify-receipt`).
- **Anti-Tamper & RLVR Evasion:** Reproducible bypasses of default `rebut verify` / `rebut audit-rlvr` checks.

## Out of Scope

- **OS-Level Sandbox Isolation:** Rebut verifies code and tests *inside* your existing CI runner or AI sandbox (Docker, Firecracker, gVisor, Modal, Daytona, E2B) and does not replace OS-level containerization.

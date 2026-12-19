# Security Policy

Security is a foundational design goal of **CompMaster** (`local-computer-use`). Because CompMaster automates local desktop and browser actions, we treat policy bypasses, privilege escalation, secret exposure, and IPC/auth flaws with the highest priority.

---

## Supported Versions

Security updates are provided for the latest minor release line:

| Version | Supported |
| ------- | --------- |
| `2.5.x` | :white_check_mark: Supported |
| `< 2.5` | :x: Unsupported — please upgrade to the latest release |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them privately using one of the following channels:

1. **Preferred — GitHub Security Advisories:**
   Submit a private report at:
   [https://github.com/unhuconlon-afk/CompMaster/security/advisories/new](https://github.com/unhuconlon-afk/CompMaster/security/advisories/new)
2. **Fallback — Direct Email:**
   Send an encrypted or plain report to **unhuconlon@gmail.com** with `[SECURITY] CompMaster` in the subject line.

### What to Include

To help us reproduce and triage the issue quickly, please include:

* Affected component(s) and version / commit hash
* Clear step-by-step reproduction instructions or a minimal proof of concept
* Expected vs. actual security behavior and potential impact
* Active safety mode (`strict`, `turbo`, or `unrestricted`) and Windows version

### Response Timeline

* **Initial acknowledgment:** within **72 hours**
* **Triage & severity assessment:** within **7 days**
* **Fix & coordinated disclosure:** we will work with you on remediation, release a patched version with updated `SHA256SUMS.txt`, and credit you in the advisory (unless you prefer to remain anonymous).

---

## Security Scope

Examples of issues that are **in scope**:

* **L0–L3 Policy Bypass:** Bypassing L2 confirmation gates (in `strict` mode) or L3 credential/secret hard-deny rules (in `strict` or `turbo` mode), or Python/C# policy parity mismatches against `cli/policy_rules.json`.
* **Watchdog & Latch Bypass:** Defeating `CuWatchdog.exe` (`Win+Alt+K` / `TerminateJobObject`) or self-resuming a locked `WATCHDOG_LATCH_LOCKED` state without explicit human action.
* **IPC & Authentication Flaws:** Bypassing 5-field HMAC Named Pipe verification, `±30s` anti-replay protection, Streamable HTTP MCP Bearer/`Origin` checks (`127.0.0.1:38451`), or Control Center bootstrap token / `HttpOnly; SameSite=Strict` session auth (`127.0.0.1:38452`).
* **Hook & Sandbox Escape:** Bypassing `hooks/pre_tool_guard.py` access controls protecting `.cu_state/`, `session.key`, `control_center.json`, `mcp_http.token`, `.env`, or `.ssh`.
* **Skill Import & Grounding Safety:** Bypassing `.cuskill.json` L3 static scanning, `previewHash` anti-TOCTOU verification, or SSRF/loopback restrictions on `CU_GROUNDING_URL`.
* **Prompt Injection Boundary Escape:** Exploiting `<untrusted_ui>` wrapping or WORM SQLite audit integrity.

Examples of behavior that is **out of scope / by design**:

* Actions explicitly permitted when the user manually activates **`unrestricted`** mode (auto-reverts after 30 minutes or reboot).
* Attacks requiring existing local administrator privileges or arbitrary code execution as the same Windows user outside CompMaster's boundaries.
* Windows SmartScreen warnings on unsigned prebuilt open-source binaries (see Verification below).

---

## Verifying Release Integrity

Prebuilt release zips (`local-computer-use-v*.zip`, `local-computer-use-mcp-v*.zip`) are built transparently via GitHub Actions ([`.github/workflows/windows-ci-release.yml`](.github/workflows/windows-ci-release.yml)) and published alongside `SHA256SUMS.txt`. Always verify checksums before extracting:

```powershell
Get-FileHash .\local-computer-use-mcp-v2.6.0.zip -Algorithm SHA256
Select-String -Path .\SHA256SUMS.txt -Pattern 'local-computer-use.*\.zip$'
```

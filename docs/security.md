# Security Model, Guardrails & Per-App Consent

CompMaster enforces a local L0–L3 policy classifier on every action, backed by a single-source [`cm_mcp/_cli/policy_rules.json`](../cm_mcp/_cli/policy_rules.json) (verified via SHA-256 parity between Python and `CmEngine.exe`, embedded into the engine at compile time via `<EmbeddedResource>`).

**Security scope:** CompMaster provides local execution with policy enforcement, WORM audit, and workspace containment (`cm_pip`); it is **not an OS or VM sandbox**.

## Safety Modes

| Mode | Label | L2 Actions (`Send`, `Delete`, `Pay`, external launch...) | L3 Secrets (`1Password`, `.ssh`, `.env`, runtime tokens) | `CmGuard` (`Win+Alt+K`) | Auto-Revert |
| --- | --- | --- | --- | --- | --- |
| `strict` | **Standard (Safe)** | Prompts / Blocks | Blocked | Always Active | Default |
| `turbo` | **Fast** | Bypassed (fast flow) | **Still Blocked** | Always Active | Persistent until off |
| `unrestricted` | **Extended** | Bypassed | Allowed (except Guard) | Always Active | **30m timer + Windows Reboot** |

If you modify `cm_mcp/_cli/policy_rules.json`, rebuild `CmEngine.csproj` so the embedded resource stays in sync; verify with `CmEngine.exe selftest-policy` (and the full golden-vector parity suite `tests/test_policy_golden_vectors.py`).

## Opt-in Human-Input Quiet Period (`inputGap`)

Disabled by default (`enabled: false`). When enabled in `policy_profile.json` (or via test env overrides), foreground activation and physical `SendInput` wait for a short human-input quiet window (configurable/clamped quiet + max-wait, Kill Switch preempts immediately) and return `USER_ACTIVE` instead of stealing focus. UIA background patterns (`invoke`, `set_value`, `toggle`, `select`, `expand`, `scroll`, `scroll_item`, invoke-click) are never gated.

## Out-of-Process `CmGuard.exe`

Independent emergency kill switches (`Win+Alt+K`, `Ctrl+Alt+Pause`, screen-corner panic, triple-`Esc`, heartbeat timeout) use `TerminateJobObject` + a one-way latch (`GUARD_LATCH_LOCKED`). Only keys/mouse buttons that are physically held are released (`GetAsyncKeyState`). When `CmGuard.exe` triggers a kill switch, an agent cannot self-resume over HTTP (`409 GUARD_LATCH_LOCKED`); unlock manually from the System Tray menu or by clicking Resume in the authenticated Control Center UI.

## Control Center Authentication & CSRF

The Control Center (`http://127.0.0.1:38452/`) uses a one-time rotating `/auth?token=...` bootstrap link opened by `CmTray.exe` to issue an `HttpOnly; SameSite=Strict` session cookie. Both `GET /api/state` and mutating `POST /api/*` routes require authentication; `/api/health` remains minimal and public. The v3 API guards return `401` for unauthenticated requests and `403` for authenticated requests missing a valid CSRF token (or tray auth) on `POST` routes for `/api/settings/ui`, `/api/clients/*`, and `/api/updates/*`.

## IPC & Hook Hardening

* **Mandatory 5-field HMAC envelopes** with `±30s` `tsMs` anti-replay validation.
* **`stateDir`-scoped Named Pipes** (`cm_daemon_{UserName}_{sha256[:8]}`), so standalone MCP servers, plugins, and test suites with different state directories do not collide.
* **WORM SQLite audit log** (`audit_worm.sqlite`) recording every action and administrative change.
* **Picture-in-Picture containment (`cm_pip`):** Isolates long-running GUI automation inside a PiP window/job fence (`job_window_fence` or `secondary_desktop`), with PiP isolation enforced in the policy pipeline.
* **Fail-closed `hooks/pre_tool_guard.py`** covering both shell commands and IDE file tools (`read_file`, `view_file`, `write_to_file`, etc.). It intentionally blocks access to runtime secret/state files (`control_center.json`, `mcp_http.token`, `session.key`, `.env`, `.ssh`), `.cm_state/`, and local MCP/Control Center loopback ports.
* **Capture exclusion:** The Status Edge Indicator sets `WDA_EXCLUDEFROMCAPTURE` and is hidden from UIA trees, so it will not appear in screenshots, screen recordings, or OCR crops.

## Per-App Consent, Offline Identity & Enterprise App Rules (`v2.8.0`)

Per-app consent is **opt-in** without changing the default: `defaultAppAccess: "allow"` with no rules and no consent store stays fully allowed.

* **Offline 2-step Authenticode & UWP Identity:** App identity computes SHA-256 plus offline `WinVerifyTrust` verification (embedded signature first, then system catalog fallback) with zero network calls. Signed apps are matched by verified publisher (and product name when present); UWP apps use AUMID (including `ApplicationFrameHost` child resolution).
* **Unsigned session-only binding (`exePath + SHA256`):** Unsigned apps without AUMID can be approved for the current session only and are pinned to normalized `exePath + SHA-256`. `persistent` ("Remember") approval is denied by default (`allowUnsignedPersistent: false`); signed/AUMID apps may be remembered.
* **HMAC-signed consent store (`app_consent.json`):** Grants and pending requests are signed with `session.key` with 1:1 canonical parity between C# and Python. Tampering or a missing key fails closed (`APP_CONSENT_TAMPERED`), and MCP `approved=true` never bypasses app consent (`CONSENT_REQUIRED` is still returned until a grant exists).
* **Enterprise `appRules`:** Rules match `aumid`, `exe`, `publisher`, `product`, or `sha256`; `deny` always beats `allow`; higher specificity wins with `prompt` beating `allow` on ties; `launch: false` blocks launching. Precedence is `ProgramData\CompMaster\policy_profile.json` → env override (`CM_DEFAULT_APP_ACCESS`) → local `<stateDir>\policy_profile.json`, with a read-only legacy fallback to `ProgramData\LocalComputerUse\policy_profile.json`, and `requireInteractiveConsent: true` blocks MCP approval while allowing Control Center / System Tray approval.
* **Control Center `/#apps` + System Tray UX:** The authenticated Control Center adds an **App Permissions** tab (`/#apps`) for pending requests (allow session / Remember / deny), active grants, and revocation (WORM-audited), plus a `CmTray.exe` menu entry and balloon notification for new pending consent requests.
* **MCP `cm_control`:** Adds `list_apps`, `app_consent` (requires `approved=true`; still subject to `requireInteractiveConsent`), and `revoke_app`; `cm_status` exposes `appRules`, `pendingConsentCount`, `activeAppGrantsCount`, and `consentTampered`.

## Opt-in Safe Self-Updater Security

The updater is **never exposed as an MCP tool** — the MCP surface remains exactly 12 `cm_*` tools.

* **Safe defaults:** Update checks are opt-in and auto-apply is off by default (`autoCheckUpdates=false`, `autoApplyUpdates=false`).
* **Verified downloads:** SemVer comparison supports `v` prefixes and pre-releases; download URLs require HTTPS + GitHub host allowlist and re-validate every redirect hop. The updater fetches the matching `compmaster-vX.Y.Z.zip` / `compmaster-mcp-vX.Y.Z.zip` and `SHA256SUMS.txt`, rejects tampered archives with `CHECKSUM_MISMATCH` (deleting temporary files), and validates zip members fail-closed against Zip-Slip, absolute/drive paths, symlinks, and forbidden paths (`.cm_state/`, `.git/`, `session.key`, `policy_profile.json`, `guard.pid`, `.env`, etc.).
* **Protected apply:** Staged payloads are applied with a backup + rollback helper; Git checkouts are rejected with `409 GIT_CHECKOUT_PROTECTED`, a ProgramData system-profile lock returns `409 SYSTEM_PROFILE_LOCKED`, and every check/config/apply action records a WORM audit row.
* **Manual controls:** `cm-mcp update status` (read-only cached status, zero network), `cm-mcp update check` (GitHub Releases API), `cm-mcp update config --auto-check on|off --auto-apply on|off`, and `cm-mcp update apply --version vX.Y.Z [--dry-run]`. The Control Center exposes `GET /api/updates/status`, `POST /api/updates/check`, `POST /api/updates/config`, and `POST /api/updates/apply` (requires `confirmed=true`, otherwise `400 CONFIRMATION_REQUIRED`).

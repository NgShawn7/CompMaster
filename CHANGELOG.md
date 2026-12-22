# Changelog

Release history for CompMaster. Full artifacts and notes are published on [GitHub Releases](https://github.com/NgShawn7/CompMaster/releases).

## [v3.0.1](https://github.com/NgShawn7/CompMaster/releases/tag/v3.0.1) — 2026-12-21

### Highlights

* **Automatic `SKILL.md` sync across harnesses:** `cm-mcp sync-skills` (plus automatic sync on Install/Uninstall and `POST /api/clients/sync-skills`) writes harness-tailored computer-use bundles tracked by `.compmaster-managed.json`, backs up user-modified files with `.bak.<timestamp>`, and reference-counts shared `~/.agents/skills/`.
* **Binary integrity diagnostics:** `cm-mcp doctor` and daemon bootstrap detect NTFS `Low Mandatory Level` labels on engine binaries and print `icacls ... /setintegritylevel Medium` remediation.
* **Harness fixes:** detect Antigravity via `~/.gemini/config/plugins` and `~/.gemini/antigravity`; DSH home-level Cordis + `pythonw`→`python` fix; guard `None` stdout/stderr under Windows `pythonw.exe` autostart.
* **Engine shutdown:** unblock `OcrWorkerService.Shutdown` during `WarmUpAsync` on graceful exit.

## [v3.0.0](https://github.com/NgShawn7/CompMaster/releases/tag/v3.0.0) — 2026-12-21

### Highlights

* **Canonical naming & legacy compatibility:** Active names are `CmEngine`, `CmGuard`, `CmTray`, `cm_mcp`, 12 `cm_*` tools, `cm`/`cm-mcp`, and `.cm_state/`. Legacy v2 state directories, guard names, and environment variables remain recognized only as read-only fallback compatibility protections.
* **Multi-language Control Center & System Tray (`English` default / `Tiếng Việt` / `中文`):** Complete `en`, `vi`, and `zh` string tables with key parity, non-empty values, zero emojis, and zero inline JS event handlers. UI language is persisted via `GET/POST /api/settings/ui` (`<stateDir>/ui_settings.json`, atomic `os.replace`), reflected in `GET /api/state` (`uiSettings.language`), and picked up by `CmTray.exe`; invalid codes return `400 INVALID_LANGUAGE`.
* **16 MCP harnesses with 3-state detection & 1-click install/remove:** Adds `opencode`, `dsh`, `hermes`, `gemini-cli`, `cline`, `roo-code`, `goose`, `zed`, and `kiro` to the existing 7 clients. Truthful `Configured` / `Detected` / `Not Found` states, safe `.bak.<timestamp>` backups, JSONC and YAML comment preservation; Control Center `POST /api/clients/install` / `uninstall` and CLI `cm-mcp install|uninstall --clients auto` parity.
* **Opt-in GitHub Release update checker & SHA-256 verified safe self-updater:** Off by default (`autoCheckUpdates=false`, `autoApplyUpdates=false`); never exposed as an MCP tool. Requires HTTPS + GitHub host allowlist, rejects `CHECKSUM_MISMATCH`, validates zip members fail-closed against Zip-Slip and forbidden paths, and protects Git checkouts (`409 GIT_CHECKOUT_PROTECTED`) and ProgramData system-profile locks (`409 SYSTEM_PROFILE_LOCKED`).
* **v3 API guards:** Control Center `POST` routes for `/api/settings/ui`, `/api/clients/*`, and `/api/updates/*` return `401` for unauthenticated requests and `403` for authenticated requests missing a valid CSRF token (or tray auth).

## [v2.8.1](https://github.com/NgShawn7/CompMaster/releases/tag/v2.8.1) — 2026-12-20

### Highlights

* **Minimalist 5-view Control Center redesign:** Dual dark/light theme (`data-theme`, persisted via `cm_cc_theme`) with `Overview`, `Activity & Audit`, `App Permissions`, `Automations`, and `System Settings`, plus a `Ctrl+K` command palette, responsive mobile layout, and persisted language (`cm_cc_lang`).
* **Polite naming:** User-facing labels use `CompMaster`, safety modes `Standard` (`strict`) / `Fast` (`turbo`) / `Extended` (`unrestricted`), `Emergency Pause`, and `Status Edge Indicator`. Zero emojis and zero inline JS event attributes in Control Center HTML.
* **Live settings & policy editors:** Authenticated `/#settings` edits `appRules` (`POST /api/policy/app-rules`) and opt-in `inputGap` (`POST /api/policy/input-gap`) with clamping, preservation of untouched fields, and `409 SYSTEM_PROFILE_LOCKED` for read-only ProgramData policy; adds `GET /api/system`, `GET /api/audit/export`, harness Install/Remove, and opt-in update settings.
* **Per-user Windows logon autostart:** Opt-in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry (no Admin/UAC, launches `pythonw.exe` without a console flash) via `python -m cm_mcp autostart enable|status|disable`.

## [v2.8.0](https://github.com/NgShawn7/CompMaster/releases/tag/v2.8.0) — 2026-12-20

### Highlights

* **Opt-in per-app consent:** `defaultAppAccess: "allow"` with no rules and no consent store stays fully allowed.
* **Offline 2-step Authenticode & UWP identity:** SHA-256 plus offline `WinVerifyTrust` (embedded signature first, system catalog fallback) with zero network calls; AUMID support including `ApplicationFrameHost` child resolution.
* **Unsigned session-only binding (`exePath + SHA256`):** Persistent approval denied by default (`allowUnsignedPersistent: false`); signed/AUMID apps may be remembered.
* **HMAC-signed consent store (`app_consent.json`):** 1:1 canonical parity between C# and Python; tampering fails closed (`APP_CONSENT_TAMPERED`); MCP `approved=true` never bypasses app consent (`CONSENT_REQUIRED`).
* **Enterprise `appRules`:** Match `aumid`, `exe`, `publisher`, `product`, or `sha256`; `deny` beats `allow`; higher specificity wins with `prompt` beating `allow` on ties; `launch: false` blocks launching; `requireInteractiveConsent: true` blocks MCP approval while allowing Control Center / System Tray approval.
* **Consent UX & MCP controls:** Control Center `/#apps` App Permissions tab, `CmTray.exe` menu entry and balloon notifications, plus `cm_control` `list_apps` / `app_consent` / `revoke_app` and new `cm_status` fields.

## [v2.7.0](https://github.com/NgShawn7/CompMaster/releases/tag/v2.7.0) — 2026-12-20

### Highlights

* **Verified action effects:** Every action result includes `effect`, `verifiedBy`, and `escalation` metadata with fast UIA read-back confirmation for `set_value`, `toggle`, `select`, `expand`, and `scroll`.
* **Opt-in Human-Input Quiet Period (`inputGap`):** Disabled by default; when enabled, foreground activation and physical `SendInput` wait for a short human-input quiet window and return `USER_ACTIVE`, while UIA background patterns are never gated.
* **In-daemon warm IPC benchmark & claims reset:** Re-baselined warm snapshot latency (`--app-iters 5`) and retired legacy WAA-Local A/B and projected-only scaling tables; see [docs/benchmarks.md](docs/benchmarks.md).

## [v2.6.0](https://github.com/NgShawn7/CompMaster/releases/tag/v2.6.0) — 2026-12-19

### Highlights

* **Background & privacy hardening:** Password field masking, `ScrollPattern` scroll support, `background_only` and `dry_run` action options.
* **Performance & observability:** Post-state reuse, opt-in persistent Named Pipe IPC (`CM_IPC_PERSISTENT=1`), per-stage profiling (`--profile` / `profile: true`), and `wait_for_idle` support.
* **Benchmarks & CI:** Added v2.6 background/privacy benchmark suite and CI wiring alongside the existing test suites.

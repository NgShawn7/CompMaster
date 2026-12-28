# Changelog

Release history for CompMaster. Full artifacts and notes are published on [GitHub Releases](https://github.com/NgShawn7/CompMaster/releases).

## [v3.2.1](https://github.com/NgShawn7/CompMaster/releases/tag/v3.2.1) — 2026-12-28

### Wave 1–4 Fixes & Hardening

* **Vision fusion & auto-ROI fixes:** Aligned `fusion.py` interactive pattern checks with `UiaService.cs` (`invoke`/`value`/`toggle`/`select`/`expand`), stopped UIA containers (`Document`/`Pane`/`Table`/`List`/`Custom` etc.) from swallowing inner OCR in both containment and overlap checks, raised default `som=true` `uia_overlap_threshold` from `0.10` to `0.35`, and applied `_TEXT_TERMINAL_EXCLUSIONS` in `router.should_trigger_tier2()`.
* **Action safety & input validation:** Blocked implicit mouse steps (`{"action":"click","x":...,"y":...}`) in `cm_batch(background_only=true)`; required valid integer `x`/`y` (rejecting booleans including `end_x`/`end_y`) in `cm_mouse` unless phrase-drag; fixed SendKeys `{^}`/`{%}`/`{+}` parsing order in `policy.py`.
* **OCR words & engine reliability:** Added opt-in `IncludeOcrWords` / `--include-ocr-words` (zero JSON overhead when disabled, L3-redacted) for pixel-accurate `cm_mouse(drag, start_phrase, end_phrase)`; stopped `DaemonServer.cs` from forcing `DetectBoxes=true` on `vision_scan` and added `--no-boxes` to CLI fallback; replaced permanent Named Pipe circuit-breaker exit with a 15 s fail-closed cooldown/retry; synced `grid`/`table`/`text` probing into `UiaService` fallback walk.
* **ODS formula & guard hardening:** Fixed `calc_helper.py` ODS formula conversion to preserve string literals, function names (e.g. `LOG10`), sheet refs, and `$` absolute refs, omit `office:value-type="string"`/`<text:p>` on formula cells, and decode `of:=` on read-back. Tightened `hooks/pre_tool_guard.py` to block `cm_mcp._cli`/`_daemon` private imports and protect `<cwd>/.cm_state/control_center.json` ports when `CM_STATE_DIR` differs.
* **Tests & namespace cleanup:** Fixed `CM_STATE_DIR` leak in `tests/test_phase3_vision.py`, updated legacy imports across `benchmarks/` (including leftover `cu` refs in `bench_safety.py`), and fixed PiP redteam test `TestRT09` to assert `CmEngine.exe` launch is `DENIED_L3` while testing Job Object teardown with a safe child process.

### Security, Architecture & CI Hardening (Phases 1–5)

* **IPC, HTTP & supply-chain hardening:** Removed default-ACL Named Pipe fallback in `DaemonServer.cs` (fail-closed with exponential backoff, rate-limited logging, and circuit-breaker); enforced fail-closed loopback `Host` header validation (`403 FORBIDDEN_HOST`) across `http_local.py` (including `/health`) and Control Center; added pure-stdlib RFC 8032 Ed25519 detached signature verification (`cm_mcp/ed25519.py`, `scripts/sign_release.py`, embedded `UPDATER_SIGNING_PUBKEY_HEX`, `SHA256SUMS.txt.sig`) for the self-updater with no runtime bypass.
* **.NET solution & Release hygiene:** Added unified `engine/CompMaster.sln` + `engine/Directory.Build.props` (`TreatWarningsAsErrors`, `AnalysisLevel=latest-recommended`), consolidated `engine/Shared/CmEnv.cs` across all 3 C# projects, and excluded `WpfTestBench.cs` (1,529 LOC) from clean Release binaries (`-p:IncludeTestBench=false`, verified in CI).
* **CI, static analysis & structured error handling:** Switched CI to `python -m unittest discover -s tests -p "test_*.py" -v` (**285 tests**, integrating 6 previously skipped suites), added `lint-and-typecheck` job (`ruff` + `mypy`, zero runtime deps), added `cm_mcp/logging_utils.py`, and replaced silent `except ...: pass` blocks in core security/state modules.
* **Control Center package & single `cm_mcp` namespace:** Split the 6,374-LOC `cm_mcp/control_center.py` into `cm_mcp/control_center/` (routes, static `index.html`/`styles.css`/`app.js`, JSON `en`/`vi`/`zh` i18n, auth); consolidated `cli/`, `daemon/`, and `mcp/` into `cm_mcp` (`pyproject.toml` exports only `cm_mcp*`, keeping root compatibility shims out of wheels/zips).
* **Policy parity & release governance:** Added 68 shared Python ↔ `CmEngine.exe` golden policy vectors (`tests/fixtures/policy_golden_vectors.json`, `tests/test_policy_golden_vectors.py`), created `docs/release.md`, and updated `AGENTS.md`.

## [v3.2.0](https://github.com/NgShawn7/CompMaster/releases/tag/v3.2.0) — 2026-12-22

### Highlights

* **Wave 2A — Smarter auto-ROI, hybrid dedup, OCR word-span drag & background-only parity:** Auto-ROI blindspot detection excludes Notepad/text terminals from false `EMPTY_CANVAS_CONTAINER` triggers while escalating for Calc/canvas apps; `overlap_ratio` hybrid dedup suppresses vision candidates overlapping an interactive UIA element by more than 10% only when enabled; `cm_mouse(action="drag")` accepts `start_phrase`/`end_phrase` grounded by WinRT OCR word spans and refuses missing phrases with `PHRASE_NOT_FOUND`; `cm_key` and `cm_batch` honor `background_only=true` with an atomic `NEEDS_FOREGROUND` refusal.
* **Wave 2B — Pure-stdlib Calc helpers & UIA pattern probing:** Dependency-free ODS/XLSX structural read/write helpers (`cm tier0 calc-read` / `calc-write`) with fail-closed LibreOffice/Excel lock detection (`FILE_LOCKED_BY_APP`) and L3 path enforcement; UIA probes informational `grid`/`table`/`text` patterns while excluding them from interactive/empty-container classification.
* **Branch B — Azure 4-VM official WAA orchestrator (`scripts/azure_waa/`):** Deterministic round-robin sharding balanced across heavy domains (exact 154-task partition, zero duplicates/drops), SSH-only caller-IP NSGs with closed WAA ports, 4-hour auto-shutdown/deallocate backstop, redacted 0600 runtime secret transfer, and `remote_worker.sh` for Golden-image execution.
* **Verification & release:** New Suite #25 (`tests/test_v3_2_wave2_core.py`) brings CI to **25 suites / 212 tests**; version `3.2.0` is synced across manifests, docs, and release packaging.

## [v3.1.0](https://github.com/NgShawn7/CompMaster/releases/tag/v3.1.0) — 2026-12-22

### Highlights

* **Wait for dismissed modals/windows in one turn:** `wait_for` now accepts `gone: true` (and `disappeared: true`) for closed HWNDs/vanished elements, returning `WAIT_SATISFIED` with `verifiedBy: "window_closed"`, while plain predicates on an invalid HWND still fail closed with `TOCTOU_WINDOW_SWAPPED`. `cm_batch` schema and the computer-use skill document the new shape.
* **Action self-correction hints & loop breaker:** Recoverable statuses (`REF_NOT_FOUND`, `NO_SNAPSHOT`, `TOCTOU_*`, `NEEDS_FOREGROUND`, `NO_EFFECT`, `INVALID_BATCH`, `UIPI_DENIED`, `LAYOUT_STALE`, `INVALID_SCROLL_DIRECTION`) now include an additive `hint`; repeated identical no-effect actions emit `loopWarning: true` + `loopRepeatCount` starting at repeat #2 and reset on any confirmed state change.
* **Cross-channel GUI layout guard:** After an intervening UIA/launch action dirties the layout, `cm_mouse` refuses with `LAYOUT_STALE` and sends zero input if the target window closed or moved/resized by more than 12px; small jitter and explicit different-HWND targets proceed, and `cm_state`/`cm_crop` refresh clears the guard.
* **Browser & engine reliability:** Bounded clipboard read retries (`TryReadClipboardTextBounded`), one-shot UIA rescan for empty Chromium/Edge content trees, `--force-renderer-accessibility` auto-applied on Chrome/Edge launch (without duplicating an existing renderer-accessibility flag), and daemon heartbeat refreshes during queue draining.
* **Guard & WAA hotfixes:** `pre_tool_guard` allows `cm key "Delete" --state-dir "...\.cm_state"` as `force_ask` while still hard-denying state/WORM mutations and chained destructive commands; CmTray overlay lifecycle exceptions are contained; official WAA adapter/benchmark fixes and 4-track verified results are included.
* **Verification & release:** New Suite #24 (`tests/test_v3_1_wave1_reliability.py`) brings CI to **24 suites / 205 tests**; version `3.1.0` is synced across manifests, docs, and release packaging.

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

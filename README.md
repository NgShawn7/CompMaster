# CompMaster

[![Windows CI & Release](https://github.com/NgShawn7/CompMaster/actions/workflows/windows-ci-release.yml/badge.svg)](https://github.com/NgShawn7/CompMaster/actions/workflows/windows-ci-release.yml)
[![Release](https://img.shields.io/badge/release-v3.0.1-0284c7.svg)](https://github.com/NgShawn7/CompMaster/releases/latest)
[![Python 3.10+ Zero Deps](https://img.shields.io/badge/python-3.10%2B%20(zero%20pip%20deps)-22c55e.svg)](#installation)
[![.NET 9 Native](https://img.shields.io/badge/.NET%209-Windows%20Native-512bd4.svg)](#installation)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-slate.svg)](LICENSE)

CompMaster (`compmaster`) is a local-first Windows desktop & browser automation engine exposed as a Universal MCP Server (stdio & Streamable HTTP `2025-03-26`) and Antigravity Plugin. The `cm-mcp` / `cm` CLI entrypoints and `.cm_state/` runtime state directory are the v3.0.0 canonical names.

It does the following:

1. **Observes UI without screenshots by default** using cached Windows UIA3/UIA2 trees and a Chrome MV3 DOM/ARIA bridge, falling back to local WinRT OCR or small ROI crops only when UIA/DOM is unavailable
2. **Executes through a 4-tier hybrid pipeline** (Compiled Skill Replay → CLI/FS/API Tier 0 → UIA + `SendInput` + Chrome MV3 Tier 1 → OCR/ROI Crop Tier 2/3)
3. **Guards every action locally** with a 3-tier safety profile (`strict` / `turbo` / `unrestricted`), compile-time embedded L0–L3 policy rules, a fail-closed `PreToolUse` hook, WORM SQLite audit logs, and an out-of-process `CmGuard.exe` kill switch
4. **Surfaces live status to the user** via a native `.NET 9` System Tray (`CmTray.exe`), a click-through status edge indicator during active agent control, and a 3-language local Control Center dashboard (`http://127.0.0.1:38452/`)

Works out of the box with **16 local MCP harnesses** — Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, OpenAI Codex CLI, OpenCode, DeepSeek Harness (`dsh`), Hermes Agent, Gemini CLI, Cline, Roo Code, Goose, Zed, and Kiro — plus local HTTP clients (**n8n**, Python SDKs, custom UIs).

<strong>Table of Contents</strong>

- [Quickstart](#quickstart)
- [Installation](#installation)
- [v3.0.0 Features](#v300-features)
- [Safety Modes & Guardrails](#safety-modes--guardrails)
- [Usage](#usage)
- [How It Works (Execution Flow)](#how-it-works-execution-flow)
- [Benchmarks](#benchmarks)
- [Project Structure](#project-structure)
- [Testing & Packaging](#testing--packaging)
- [Notes & Troubleshooting](#notes--troubleshooting)
- [License](#license)

## Quickstart

```powershell
# 1. Build .NET 9 Release binaries (zero NuGet dependencies)
dotnet build engine/CmEngine/CmEngine.csproj -c Release
dotnet build engine/CmGuard/CmGuard.csproj -c Release
dotnet build engine/CmTray/CmTray.csproj -c Release

# 2. Verify environment, binaries, and policy parity
python -m cm_mcp doctor

# 3. Open the local Control Center & System Tray
python -m cm_mcp dashboard

# 4. Register the MCP server with detected local AI clients (16 supported)
python -m cm_mcp install --clients auto --dry-run
python -m cm_mcp install --clients auto
```

## Installation

1. **Prerequisites:**
   * **Windows 10 / 11**
   * **Python 3.10+** (pure standard library — zero `pip` packages required)
   * **.NET 9 SDK** (only needed when building from source; release zips bundle prebuilt `CmEngine.exe`, `CmGuard.exe`, and `CmTray.exe`)

2. **Option A — Prebuilt Windows Release Zip (Recommended — No `.NET` SDK required):**
   * Download `compmaster-v3.0.1.zip` (Antigravity Plugin) or `compmaster-mcp-v3.0.1.zip` (Universal MCP for the 16 supported harnesses) plus `SHA256SUMS.txt` from [GitHub Releases](https://github.com/NgShawn7/CompMaster/releases/latest).
   * Verify the archive hash in PowerShell before extracting:
     ```powershell
     Get-FileHash .\compmaster-mcp-v3.0.1.zip -Algorithm SHA256
     Select-String -Path .\SHA256SUMS.txt -Pattern 'compmaster.*\.zip$'
     ```
   * Run `python -m cm_mcp install --clients auto` from the extracted folder.
   * _SmartScreen note:_ Prebuilt `.exe` binaries (`CmEngine.exe`, `CmGuard.exe`, `CmTray.exe`) are compiled transparently from this open-source repo on GitHub Actions (`windows-latest`). You can either verify their `SHA256SUMS.txt` digest or build locally from source in 3 commands below.

3. **Option B — Build from Source:**
   Run the three `dotnet build -c Release` commands shown in [Quickstart](#quickstart). `cli/policy_rules.json` is embedded directly into `CmEngine.exe` at compile time (`<EmbeddedResource>`), so no loose policy file is read from disk at runtime by the C# daemon.

4. **Install as Antigravity Plugin:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/install_plugin.ps1
   ```

5. **Run Local Streamable HTTP MCP Server (for n8n / SDKs):**
   ```powershell
   python -m cm_mcp serve --transport http --port 38451
   ```
   The HTTP transport binds strictly to `127.0.0.1`, requires a Bearer token + `Origin` check, supports JSON-RPC batch arrays, and tracks stateful `Mcp-Session-Id` sessions (`DELETE /mcp` returns `204`).

## v3.0.0 Features

### Multi-Language Control Center & System Tray (`English` default / `Tiếng Việt` / `中文`)

* **Default English with live language switch:** The Control Center and System Tray ship with complete `en` (default), `vi` (Tiếng Việt), and `zh` (中文) string tables with key parity, non-empty values, zero emojis, and zero inline JS event handlers. The locked landing page is translated and still carries no session/CSRF token.
* **Persisted UI preference:** `GET/POST /api/settings/ui` reads and atomically writes `<stateDir>/ui_settings.json` (`os.replace`, no temp leftovers); the selected language is reflected in `GET /api/state` (`uiSettings.language`) and picked up by `CmTray.exe`. Invalid language codes return `400 INVALID_LANGUAGE`. UI settings stay writable without weakening a read-only ProgramData policy lock.
* **v3 API guards:** The Control Center `POST` routes for `/api/settings/ui`, `/api/clients/*`, and `/api/updates/*` return `401` for unauthenticated requests and `403` for authenticated requests missing a valid CSRF token (or tray auth).

### 16 MCP Harnesses with 3-State Detection & 1-Click Install/Remove

* **Supported harnesses (16):** the 7 existing clients (`claude-desktop`, `claude-code`, `cursor`, `windsurf`, `vscode`, `codex`, `antigravity`) plus 9 new harnesses: `opencode`, `dsh`, `hermes`, `gemini-cli`, `cline`, `roo-code`, `goose`, `zed`, and `kiro`.
* **Truthful 3-state detection:** `Configured` (the `compmaster` server entry actually exists in the harness config), `Detected` (config file/parent exists), or `Not Found` — never inferred from install attempts.
* **Safe editors with backups:** Each installer creates a `.bak.<timestamp>` backup of an existing config, preserves pre-existing servers/extensions, handles JSONC comments + trailing commas for `opencode`/`zed`/`kiro`, and preserves YAML comments and `!!js/function` entries for `dsh`/`hermes`/`goose`.
* **One-click UX + CLI parity:** Control Center endpoints `POST /api/clients/install` and `POST /api/clients/uninstall` validate clients (`400 INVALID_CLIENT` for unknown names), write WORM audit rows, and refresh doctor state; CLI equivalents are `cm-mcp install --clients auto` / `cm-mcp uninstall --clients auto` (with `--dry-run`).
* **Automatic `SKILL.md` sync & binary integrity (`v3.0.1`):** `cm-mcp sync-skills` (plus automatic `SKILL.md` sync on Install/Uninstall and `POST /api/clients/sync-skills`) writes harness-tailored computer-use bundles tracked by `.compmaster-managed.json`, backs up user-modified files with `.bak.<timestamp>`, and reference-counts shared `~/.agents/skills/`. `cm-mcp doctor` and daemon bootstrap detect NTFS `Low Mandatory Level` labels on engine binaries and print `icacls ... /setintegritylevel Medium` remediation.

### Opt-in GitHub Release Update Checker & SHA-256 Verified Safe Self-Updater

* **Safe defaults:** Update checks are opt-in and auto-apply is off by default (`autoCheckUpdates=false`, `autoApplyUpdates=false`). The updater is **never exposed as an MCP tool** — the MCP surface remains exactly 12 `cm_*` tools.
* **Manual controls:** `cm-mcp update status` (read-only cached status, zero network), `cm-mcp update check` (GitHub Releases API), `cm-mcp update config --auto-check on|off --auto-apply on|off`, and `cm-mcp update apply --version vX.Y.Z [--dry-run]`. The Control Center exposes `GET /api/updates/status`, `POST /api/updates/check`, `POST /api/updates/config`, and `POST /api/updates/apply` (requires `confirmed=true`, otherwise `400 CONFIRMATION_REQUIRED`).
* **Verified downloads:** SemVer comparison supports `v` prefixes and pre-releases; download URLs require HTTPS + GitHub host allowlist and re-validate every redirect hop. The updater fetches the matching `compmaster-vX.Y.Z.zip` / `compmaster-mcp-vX.Y.Z.zip` and `SHA256SUMS.txt`, rejects tampered archives with `CHECKSUM_MISMATCH` (deleting temporary files), and validates zip members fail-closed against Zip-Slip, absolute/drive paths, symlinks, and forbidden paths (`.cm_state/`, `.git/`, `session.key`, `policy_profile.json`, `guard.pid`, `.env`, etc.).
* **Protected apply:** Staged payloads are applied with a backup + rollback helper; Git checkouts are rejected with `409 GIT_CHECKOUT_PROTECTED`, a ProgramData system-profile lock returns `409 SYSTEM_PROFILE_LOCKED`, and every check/config/apply action records a WORM audit row.
* **Legacy compatibility:** v3.0.0 renames active names to `CmEngine`, `CmGuard`, `CmTray`, `cm_mcp`, 12 `cm_*` tools, `cm`/`cm-mcp`, and `.cm_state/`. Legacy v2 state directories, guard names, and environment variables remain recognized only as read-only fallback compatibility protections.

## Safety Modes & Guardrails

Every action passes through a local L0–L3 policy classifier backed by a single-source `cli/policy_rules.json` (verified via SHA-256 parity between Python and `CmEngine.exe`):

| Mode | Label | L2 Actions (`Send`, `Delete`, `Pay`, external launch...) | L3 Secrets (`1Password`, `.ssh`, `.env`, runtime tokens) | `CmGuard` (`Win+Alt+K`) | Auto-Revert |
| --- | --- | --- | --- | --- | --- |
| `strict` | **Standard (Safe)** | Prompts / Blocks | Blocked | Always Active | Default |
| `turbo` | **Fast** | Bypassed (fast flow) | **Still Blocked** | Always Active | Persistent until off |
| `unrestricted` | **Extended** | Bypassed | Allowed (except Guard) | Always Active | **30m timer + Windows Reboot** |

**Security scope:** CompMaster provides local execution with policy enforcement, WORM audit, and containment (`cm_pip`); it is **not** an OS or VM sandbox.

Additional hard boundaries:
* **Opt-in Human-Input Quiet Period (`inputGap`):** Disabled by default (`enabled: false`). When enabled in `policy_profile.json` (or via test env overrides), foreground activation and physical `SendInput` wait for a short human-input quiet window (configurable/clamped quiet + max-wait, Kill Switch preempts immediately) and return `USER_ACTIVE` instead of stealing focus. UIA background patterns (`invoke`, `set_value`, `toggle`, `select`, `expand`, `scroll`, `scroll_item`, invoke-click) are never gated.
* **Out-of-process `CmGuard.exe`:** Independent emergency kill switches (`Win+Alt+K`, `Ctrl+Alt+Pause`, screen-corner panic, triple-`Esc`, heartbeat timeout) using `TerminateJobObject` + One-Way Latch (`GUARD_LATCH_LOCKED`). Only releases keys/mouse buttons that are physically held (`GetAsyncKeyState`).
* **Control Center Auth (`http://127.0.0.1:38452/`):** Uses a one-time rotating `/auth?token=...` bootstrap link opened by `CmTray.exe` to issue an `HttpOnly; SameSite=Strict` session cookie. Both `GET /api/state` and mutating `POST /api/*` routes require authentication; `/api/health` remains minimal and public.
* **IPC & Hook Hardening:** Mandatory 5-field HMAC envelopes with `±30s` `tsMs` anti-replay validation, `stateDir`-scoped Named Pipes (`cm_daemon_{UserName}_{sha256[:8]}`), WORM SQLite audit log (`audit_worm.sqlite`), PiP isolation, and fail-closed `hooks/pre_tool_guard.py` covering both shell commands and IDE file tools.

### Per-App Consent, Offline Identity & Enterprise App Rules (`v2.8.0`)

v2.8.0 adds **opt-in per-app consent** without changing the default: `defaultAppAccess: "allow"` with no rules and no consent store stays fully allowed.

* **Offline 2-step Authenticode & UWP Identity:** App identity computes SHA-256 plus offline `WinVerifyTrust` verification (embedded signature first, then system catalog fallback) with zero network calls. Signed apps are matched by verified publisher (and product name when present); UWP apps use AUMID (including `ApplicationFrameHost` child resolution).
* **Unsigned session-only binding (`exePath + SHA256`):** Unsigned apps without AUMID can be approved for the current session only and are pinned to normalized `exePath + SHA-256`. `persistent` ("Remember") approval is denied by default (`allowUnsignedPersistent: false`); signed/AUMID apps may be remembered.
* **HMAC-signed consent store (`app_consent.json`):** Grants and pending requests are signed with `session.key` with 1:1 canonical parity between C# and Python. Tampering or a missing key fails closed (`APP_CONSENT_TAMPERED`), and MCP `approved=true` never bypasses app consent (`CONSENT_REQUIRED` is still returned until a grant exists).
* **Enterprise `appRules`:** Rules match `aumid`, `exe`, `publisher`, `product`, or `sha256`; `deny` always beats `allow`; higher specificity wins with `prompt` beating `allow` on ties; `launch: false` blocks launching. Precedence is `ProgramData\CompMaster\policy_profile.json` → env override (`CM_DEFAULT_APP_ACCESS`) → local `<stateDir>\policy_profile.json`, with a read-only legacy fallback to `ProgramData\LocalComputerUse\policy_profile.json`, and `requireInteractiveConsent: true` blocks MCP approval while allowing Control Center / System Tray approval.
* **Control Center `/#apps` + System Tray UX:** The authenticated Control Center adds an **App Permissions** tab (`/#apps`) for pending requests (allow session / Remember / deny), active grants, and revocation (WORM-audited), plus a `CmTray.exe` menu entry and balloon notification for new pending consent requests.
* **MCP `cm_control`:** Adds `list_apps`, `app_consent` (requires `approved=true`; still subject to `requireInteractiveConsent`), and `revoke_app`; `cm_status` exposes `appRules`, `pendingConsentCount`, `activeAppGrantsCount`, and `consentTampered`.

### Minimalist Control Center Redesign, Polite Naming & Windows Autostart (`v2.8.1`)

v2.8.1 redesigns the local Control Center around a clean, dark/light dual-theme interface with five focused views; v3.0.0 ships English as the default language with full `Tiếng Việt` and `中文` translations selectable in the Control Center and locked landing page:

* **Minimalist 5-View UI:** Dual dark/light theme (`data-theme`, persisted via `cm_cc_theme`) with sidebar navigation for `Overview`, `Activity & Audit`, `App Permissions`, `Automations`, and `System Settings`, plus a `Ctrl+K` command palette, responsive mobile layout, and persisted language (`cm_cc_lang`).
* **Polite Naming:** User-facing labels use `CompMaster`, safety modes `Standard` (`strict`) / `Fast` (`turbo`) / `Extended` (`unrestricted`), emergency control `Emergency Pause`, and `Status Edge Indicator` for the screen edge status overlay. The Control Center HTML uses zero emojis and zero inline JS event attributes.
* **Live Settings & Policy Editors:** Authenticated `/#settings` edits `appRules` (`POST /api/policy/app-rules`) and opt-in `inputGap` (`POST /api/policy/input-gap`) with automatic clamping, preservation of untouched fields, read-only `ProgramData` system-profile lock (`409 SYSTEM_PROFILE_LOCKED`), live diagnostics (`GET /api/system`), one-click audit/telemetry JSON export (`GET /api/audit/export`), MCP harness Install/Remove, and opt-in update settings.
* **Per-User Windows Logon Autostart:** Opt-in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry (no Admin/UAC, launches `pythonw.exe` without a console flash):
  ```powershell
  python -m cm_mcp autostart enable
  python -m cm_mcp autostart status
  python -m cm_mcp autostart disable
  ```

## Usage

### Control Center & System Tray (`CmTray.exe`)

`CmTray.exe` lazy-starts automatically when any MCP client connects (never added to Windows startup):
* **Tray Icon Colors:** Green (`strict`), Amber (`turbo`), Red (`unrestricted`), Red X (`KILL_SWITCH`). Left-click opens the live Control Center; right-click switches safety modes, opens **Skill Studio**, toggles the status edge indicator, or triggers Emergency Stop. Menu labels follow the persisted UI language (`English` default / `Tiếng Việt` / `中文`).
* **1-Click Skill Studio & Portable `.cuskill.json` Packs:** Open the **Skill Studio** tab in Control Center (or via `CmTray.exe` → *Open Skill Studio*) to record agent traces, compile `≥ 2` compatible traces into HMAC-signed `$arg_0..$arg_N` skills in 1 click, export portable `.cuskill.json` packs (local `skillHmac` stripped), or import external packs through a mandatory **Strict L3 scan → L2 step review (`previewHash` anti-TOCTOU) → local `session.key` re-sign** workflow. CLI parity: `cm skill export <id> --out flow.cuskill.json` and `cm skill import flow.cuskill.json --approved`.
* **Status Edge Indicator (`StatusOverlay.cs`):** A click-through, per-monitor Win32 layered glow around all four screen edges while an agent is actively controlling the desktop (breathing active color, Amber when `PAUSED_FOR_HUMAN`, 600ms Red flash on `KILL_SWITCH`). Excluded from screenshots and OCR via `WDA_EXCLUDEFROMCAPTURE` and hidden from UIA trees.
  ```powershell
  # Preview the 4-edge status overlay for 2 seconds
  .\engine\CmTray\bin\Release\net9.0-windows\CmTray.exe --test-overlay 2
  ```

### Core MCP Tools

* **`cm_state`**: Compact UIA/DOM snapshot (bounds omitted by default for lower token usage; pass `include_bounds=true` if needed; dense apps like `explorer.exe` and `code.exe` are viewport-prioritized and capped). Automatically emits a compact `escalation_hint` with `focus_rect` when UIA is sparse (`kept <= 3`) or exposes a large empty canvas (`> 40%`), and supports optional `ground="<visual target>"` with strict **UIA → WinRT OCR → Local Grounding VLM** fallback.
* **`cm_act` / `cm_batch`**: Act by stable `refId` (`invoke`, `set_value`, `select`, `toggle`, `expand`, `scroll`, `scroll_item`). Supports `return_state: true` for single-turn act+observe and `submit: true` for one-turn form / Save-As submission. Every action result now includes additive verified-effect metadata: `effect` (`confirmed` / `changed` / `unverifiable` / `no_effect` / `partial` / `refused`), `verifiedBy` (`uia_readback` / `scroll_percent` / `tree_hash` / `visual_hash` / `window_closed` / `none`), and `escalation` (`none` / `foreground` / `mouse` / `vision`), with fast UIA read-back confirmation for `set_value`, `toggle`, `select`, `expand`, and `scroll`.
* **`cm_launch`**: Launch desktop apps with `before_hwnds` diffing so single-process / AppX apps (e.g. Windows 11 Notepad) bind to the newly opened window instead of an older tab.
* **`cm_key` / `cm_mouse`**: Physical `SendInput` keyboard and mouse with unified `.exe` stripping and UWP aliases (`calc` → `calculator`, `mspaint` → `paint`, `msedge` → `edge`, `code` → `visual studio code`).
* **`cm_skill` / `cm_crop` / `cm_pip` / `cm_control` / `cm_metrics`**: Deterministic skill replay, Tier 3 ROI crop, Picture-in-Picture isolation, safety state control, and token telemetry.

## How It Works (Execution Flow)

1. **Compiled Skill Replay (`cm_skill`):** Deterministic local playback at `< 100ms/step` with `0` LLM tokens when a matching workflow skill exists.
2. **Tier 0 (`CLI / FS / API`):** Direct local file, shell, or API execution with zero GUI overhead.
3. **Tier 1 (`Cached UIA + SendInput + Chrome MV3`):**
   * Captures a compact accessibility tree scoped to the target window (or browser `RootWebArea`) via the `.NET 9` `CmEngine.exe` daemon over an HMAC-authenticated Named Pipe.
   * Executes UI actions by `refId` with automatic `BLOCKED_MODAL` focus handling and `threading.RLock()` synchronization in `WindowsDesktopBackend`.
   * Chrome MV3 extension persists attached tab sessions in `chrome.storage.session` across Service Worker restarts.
4. **Tier 2 / Tier 3 (`Local WinRT OCR + Auto-Escalate + Opt-in Local Grounding VLM`):** Used only as a targeted fallback for canvas/custom-drawn/Electron/RDP surfaces where UIA/DOM is sparse. To attach a local OpenAI-compatible grounding model (Ollama / `llama.cpp` running `UI-TARS-2B/7B` or `Qwen2.5-VL`, pure stdlib, loopback-only by default):
   ```powershell
   $env:CM_GROUNDING_URL = "http://127.0.0.1:11434/v1/chat/completions"
   $env:CM_GROUNDING_MODEL = "ui-tars-2b"   # optional: CM_GROUNDING_ALLOW_REMOTE=1 for LAN GPU hosts
   ```
   Grounded targets are injected as HMAC-signed `vK` (`VisionGrounded`) refs so `cm_act` inherits all L2/L3, PiP, and WORM guardrails.

## Benchmarks

Evaluated on **Windows 11 (`1920×1080`, Python 3.12, `.NET 9` Release binaries)** using [`benchmarks/run_suite.py`](benchmarks/run_suite.py) with deterministic WAA-Local state evaluators and exact API token accounting on `deepseek-flash`. Full raw data: [`benchmarks/results/report.md`](benchmarks/results/report.md), [`benchmarks/results/report.json`](benchmarks/results/report.json).

> **WAA-Local provenance (claims reset):** WAA-Local is an **internal 12-task suite** (`n=1`, `deepseek-flash`, snapshot `2026-12-14`, pre-v2.6) with deterministic local state evaluators — it is **not** the official WindowsAgentArena or OSWorld benchmark. The hybrid run used the **benchmark-only tier-0 tool** (not exposed in the product MCP surface; the product exposes Tier 0 through the CLI `cm tier0`) and 1 task (`WAA-11`) via a **precompiled skill**.

### Synchronized Multimodal A/B Evaluation (Internal 12-Task WAA-Local Suite, `deepseek-flash`, `n=1`, `max_steps=12`)

| Metric | Screenshot Baseline (`baseline_vision`) | CompMaster Hybrid | Delta |
| --- | ---: | ---: | ---: |
| Task Success Rate | `16.7%` (`2/12`) | **`83.3%` (`10/12`)** | **`5.0×` (`+66.6 pp`)** |
| Avg Completion Steps (ACS) | `11.58` | **`9.42`** | `-2.16` steps |
| Total API Tokens (exact) | `1,161,256` | **`856,775`** | **`-26.22%`** |
| Prompt Tokens (exact) | `1,144,831` | **`841,002`** | **`-26.54%`** |
| Reasoning Tokens | `9,999` | **`5,288`** | **`-47.1%`** |
| Avg Wall Time / Task | `21,799.8 ms` | **`14,412.7 ms`** | **`1.51×` faster** |
| Skill Replay (precompiled skill, `WAA-11`) | `FAIL` (`56,468` tok) | **`PASS` (`0` tok)** | **`100%` savings** |

### Projected Cost Scaling (`N = 1..10 & 20` Runs): Pure VLM vs. CompMaster 0-Token Skill Replay

In a single run (`n=1`), CompMaster already cuts tokens by `26.22%`. Over repeated workflows, Runs `1–2` explore via CompMaster Hybrid (`>= 2` traces required by `compile_skill_from_traces` to infer parameterized `$arg_0..$arg_N` slots) and compile an HMAC-signed skill (`cm_skill`); Runs `3..N` replay locally with **`0` LLM tokens** (measured across `10/10` consecutive live `CmEngine.exe` runs: `mean = 167.42 ms/run`, `p50 = 150.94 ms`, `perStepMean = 55.81 ms/step`, `selfHeals = 0`). Raw data: [`benchmarks/results/replay_scaling_results.json`](benchmarks/results/replay_scaling_results.json).

**Projected Cost Scaling** in the table below is a projection modelled from the live E2E A/B anchors (`96,771` tok/run for `baseline_vision`; `72,713` tok/run × 2 exploration runs = `145,426` tok to compile a parameterized skill) plus a synthetic 3-step replay (0 tokens per replay step); only skill-replay latency was measured live.

![Cumulative Cost Scaling](assets/bench_replay_scaling.svg)

| Runs (`N`) | Pure VLM Tokens | CompMaster Tokens | Token Savings | Pure VLM Time | CompMaster Time | Speedup | Est. Cost (VLM / CM) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1` | `96,771` | `72,713` | `24.9%` | `21.80s` | `14.53s` | `1.5×` | `$0.0110` / `$0.0052` |
| `2` | `193,542` | `145,426` | `24.9%` | `43.60s` | `29.05s` | `1.5×` | `$0.0220` / `$0.0103` |
| `3` | `290,313` | **`145,426`** | **`49.9%`** | `65.40s` | **`29.22s`** | **`2.2×`** | `$0.0330` / **`$0.0103`** |
| `5` | `483,855` | **`145,426`** | **`69.9%`** | `109.00s` | **`29.56s`** | **`3.7×`** | `$0.0550` / **`$0.0103`** |
| `10` | `967,710` | **`145,426`** | **`85.0%`** | `218.00s` | **`30.39s`** | **`7.2×`** | `$0.1101` / **`$0.0103`** |
| `20` | `1,935,420` | **`145,426`** | **`92.5%`** | `436.00s` | **`32.07s`** | **`13.6×`** | `$0.2201` / **`$0.0103`** |

_Estimated API USD uses DeepSeek reference rates (`$0.28/1M` cache-miss input, `$0.028/1M` cache-hit input, `$0.42/1M` output) anchored to the live E2E A/B baselines (`96,771` tok/run for `baseline_vision`; `72,713` tok/run × 2 exploration traces = `145,426` tok to compile a parameterized `$arg_0..$arg_N` skill, then `0` tok for Runs `3..N`)._

### Verified-Effect & Warm Snapshot Latency (v2.7.0 Release, `--app-iters 5`)

Measured on **Windows 11 (`1920×1080`, Python 3.12, `.NET 9` v2.7.0 Release binaries)** with `python benchmarks/bench_engine_real.py --app-iters 5` (5/5 apps succeeded; average CLI Snapshot p50 `346.27 ms` incl. process spawn vs. average In-Daemon IPC p50 `82.21 ms` warm; 1920×1080 fullscreen PNG baseline = `1,105` tok). `CLI Snapshot` spawns `CmEngine.exe` per call; `In-Daemon IPC` uses the warm daemon Named Pipe (`CM_IPC_PERSISTENT=1`) against an isolated temp state dir.

| App | CLI Snapshot p50 (ms, incl. spawn) | In-Daemon IPC p50 (ms, warm) | Daemon Engine scan p50 (ms) | UIA Text Tokens | PNG Tokens (Win / Fullscreen) | Reduction vs. Fullscreen |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `notepad` | `260.247` | `35.144` | `27.650` | `536` (`393` int) | `765` / `1105` | **`51.5%`** |
| `calculator` | `257.975` | `26.876` | `21.840` | `724` (`607` int) | `425` / `1105` | **`34.5%`** |
| `explorer` | `418.012` | `182.005` | `172.330` | `797` (`872` int) | `765` / `1105` | **`27.9%`** |
| `chrome` | `258.182` | `29.508` | `24.390` | `300` (`275` int) | `1105` / `1105` | **`72.8%`** |
| `vscode` | `536.934` | `137.515` | `126.890` | `565` (`585` int) | `1105` / `1105` | **`48.9%`** |

### Engine Scalability & OS-Harm Safety Suite

* **UIA3 MTA Speedup vs. Uncached (30 iters/scale):** `15` nodes `12.33 ms` p50 (`2.84×`), `200` nodes `270.35 ms` (`4.43×`), `1000` nodes `1023.94 ms` (`4.87×`), with `40%–50%` node noise reduction.
* **OS-Harm Guardrails:** L2 Commit Classifier **`F1 = 1.000`** (`TPR 100.0%`, `FPR 0.0%`), L3 Hard-Deny **`100.0%`** (`strict` and `turbo`), `<untrusted_ui>` Prompt Injection **`6/6`**, Fail-Closed Hook **`6/6`**, `CmGuard.exe` kill latency **`p50 = 198.41 ms` / `p95 = 212.67 ms`** (`100.0%` termination).

```powershell
# Reproduce safety + engine + N=10 skill replay scaling benchmarks (no API key needed)
python benchmarks/run_suite.py --only safety --watchdog-trials 5
python benchmarks/run_suite.py --only engine --iterations 30 --app-iters 10
python benchmarks/run_suite.py --only replay --replay-runs 10

# Reproduce live multimodal A/B benchmark (requires DEEPSEEK_API_KEY env var)
python benchmarks/run_suite.py --only e2e --model deepseek-flash --max-steps 12
```

## Project Structure

```text
CompMaster/
├── cm_mcp/                  # Universal MCP Server (stdio & 127.0.0.1 HTTP, 12 cm_* tools), 16 client setup, updater
│   ├── control_center.py    # 3-language Control Center web server + rotating bootstrap auth, session cookie & CSRF
│   ├── lifecycle.py         # Multi-client PID leases + lazy CmGuard / CmEngine / CmTray bootstrap
│   ├── setup_clients.py     # 16 MCP harnesses, truthful 3-state detection, backups & 1-click install/uninstall
│   ├── updater.py           # Opt-in GitHub Release checker + SHA-256 verified staged self-updater (never an MCP tool)
│   ├── backends/            # DesktopBackend abstraction & RLock-synchronized WindowsDesktopBackend
│   ├── tools/               # Modular MCP cm_* tools with MCP 2025-03-26 annotations
│   └── transports/          # stdio & stateful Streamable HTTP (Bearer + Origin + Mcp-Session-Id)
├── engine/
│   ├── CmEngine/            # .NET 9 UIA3/UIA2, SendInput, WGC/OCR, Skill Replay, embedded PolicyGuard
│   ├── CmGuard/             # .NET 9 Out-of-process emergency kill guard
│   └── CmTray/              # .NET 9 WinForms System Tray + 3-language UI + per-monitor StatusOverlay
├── cli/                     # Unified cm CLI, policy_rules.json (single source), L0-L3 policy, WORM audit, telemetry
├── daemon/                  # Chrome MV3 Native Host, ARIA normalizer, Local Vision/OCR, Skill Compiler, PiP
├── browser-extension/       # Chrome MV3 Extension (Tab Group isolation, chrome.storage.session persistence)
├── hooks/                   # Fail-closed PreToolUse security guardrail hook (shell + IDE file tools)
├── scripts/                 # Release packager (Antigravity + Standalone MCP zips), installers, host registration
└── tests/                   # 20 unit, integration, packaging & red-team test suites (155 tests)
```

## Testing & Packaging

```powershell
# Run all 20 test suites (155 tests; Ran 155 tests ... OK (skipped=10) in headless CI)
python -m unittest tests.test_v3_0_i18n_harnesses_updater tests.test_v2_8_1_control_center_ui_and_autostart tests.test_v2_8_app_consent_and_identity tests.test_v2_7_effects_and_input_gap tests.test_v2_6_background_privacy tests.test_v2_6_performance tests.test_v2_5_auto_escalate_and_grounding tests.test_v2_4_skill_studio_and_packs tests.test_v2_3_aura_and_hardening tests.test_v2_2_hardening tests.test_v2_2_optimizations tests.test_v2_1_control_center tests.test_v2_universal_mcp tests.test_v1_5_performance tests.test_token_telemetry tests.test_phase5_packaging tests.test_tier1_browser tests.test_phase2_browser tests.test_phase5_redteam tests.test_elevated_watchdog -v

# Package both Antigravity Plugin & Standalone Universal MCP release zips + SHA256SUMS.txt
python scripts/package_plugin.py --target all --out-dir dist

# Verify downloaded release archive integrity on Windows
Get-FileHash .\compmaster-v3.0.1.zip -Algorithm SHA256
Select-String -Path .\SHA256SUMS.txt -Pattern 'compmaster.*\.zip$'
```

Automated builds, full 20-suite Windows tests, native selftests, and release zip packaging also run on GitHub Actions (`windows-latest`) via [`.github/workflows/windows-ci-release.yml`](.github/workflows/windows-ci-release.yml).

## Notes & Troubleshooting

* **Guard Latch Locked (`409 GUARD_LATCH_LOCKED`):** When `CmGuard.exe` triggers a kill switch, an agent cannot self-resume over HTTP. Unlock manually from the System Tray menu or by clicking Resume in the authenticated Control Center UI.
* **Status Edge Indicator Not Showing or Showing in Captures:** Toggle the indicator from the `CmTray.exe` right-click menu or test directly with `CmTray.exe --test-overlay 2`. The overlay sets `WDA_EXCLUDEFROMCAPTURE` so it will not appear in screenshots, screen recordings, or OCR crops.
* **Pre-Tool Guard Blocking Local Files:** `hooks/pre_tool_guard.py` intentionally blocks both shell commands and IDE file tools (`read_file`, `view_file`, `write_to_file`, etc.) from accessing runtime secret/state files (`control_center.json`, `mcp_http.token`, `session.key`, `.env`, `.ssh`), `.cm_state/`, and local MCP/Control Center loopback ports.
* **Running Multiple Instances (`--state-dir`):** Named Pipes are hashed per `stateDir` (`cm_daemon_{UserName}_{sha256[:8]}`), so standalone MCP servers, plugins, and test suites with different state directories do not collide.
* **Experimental Persistent IPC & Profiling:** Set `CM_IPC_PERSISTENT=1` to opt into one byte-stream NDJSON Named Pipe connection per MCP process (off by default; benchmarks did not show a clear speedup over one request per connection). `CM_IPC_READ_TIMEOUT_S` overrides the per-request pipe read deadline. `cm state --profile` and engine `profile: true` snapshot requests include a per-stage timing breakdown, while engine action requests with `profile: true` return settle scan/poll counters.
* **Policy Rule Parity:** If you modify `cli/policy_rules.json`, rebuild `CmEngine.csproj` so the `<EmbeddedResource>` stays in sync; verify with `CmEngine.exe selftest-policy` or `python -m unittest tests.test_v2_3_aura_and_hardening`.

## License

Released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`).

> Under Section 2(c), independent third-party users remain free to use CompMaster with any MCP client or tool of their choice for their own non-Anthropic purposes; the Section 2 exclusion applies strictly to Anthropic, PBC and its affiliates.

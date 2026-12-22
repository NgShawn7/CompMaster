# Architecture, MCP Tools & Control Center

CompMaster (`compmaster`) is a local-first Windows desktop & browser automation engine exposed as a Universal MCP Server (stdio & Streamable HTTP `2025-03-26`) and Antigravity Plugin. The `cm-mcp` / `cm` CLI entrypoints and `.cm_state/` runtime state directory are the v3.0.0 canonical names; legacy v2 state directories, guard names, and environment variables remain recognized only as read-only fallback compatibility protections.

## 4-Tier Execution Flow

```mermaid
flowchart TD
    A["MCP client / Antigravity Plugin"] --> B{"Compiled Skill Replay (cm_skill)"}
    B -- "match: 0 tokens, under 100 ms/step" --> C["Deterministic local playback"]
    B -- "no match / fallback" --> D["Tier 0: CLI / FS / API"]
    D -- "direct local execution" --> Z["L0-L3 PolicyGuard + WORM audit"]
    D -- "GUI required" --> E["Tier 1: Cached UIA + SendInput + Chrome MV3"]
    E --> F["CmEngine.exe UIA3/UIA2 tree, refId actions, Chrome MV3 DOM/ARIA"]
    F -- "sparse UIA / visual target" --> G["Tier 2 / 3: WinRT OCR + ROI Crop + Local Grounding VLM"]
    G --> H["HMAC-signed vK refs inherit L2/L3, PiP and WORM guardrails"]
    C --> Z
    F --> Z
    H --> Z
```

1. **Compiled Skill Replay (`cm_skill`):** Deterministic local playback at `< 100ms/step` with `0` LLM tokens when a matching workflow skill exists.
2. **Tier 0 (`CLI / FS / API`):** Direct local file, shell, or API execution with zero GUI overhead.
3. **Tier 1 (`Cached UIA + SendInput + Chrome MV3`):**
   * Captures a compact accessibility tree scoped to the target window (or browser `RootWebArea`) via the `.NET 9` `CmEngine.exe` daemon over an HMAC-authenticated Named Pipe.
   * Executes UI actions by `refId` with automatic `BLOCKED_MODAL` focus handling and `threading.RLock()` synchronization in `WindowsDesktopBackend`.
   * Chrome MV3 extension persists attached tab sessions in `chrome.storage.session` across Service Worker restarts.
4. **Tier 2 / Tier 3 (`Local WinRT OCR + Auto-Escalate + Opt-in Local Grounding VLM`):** Used only as a targeted fallback for canvas/custom-drawn/Electron/RDP surfaces where UIA/DOM is sparse.

### Local Grounding VLM Setup

Attach a local OpenAI-compatible grounding model (Ollama / `llama.cpp` running `UI-TARS-2B/7B` or `Qwen2.5-VL`, pure stdlib, loopback-only by default):

```powershell
$env:CM_GROUNDING_URL = "http://127.0.0.1:11434/v1/chat/completions"
$env:CM_GROUNDING_MODEL = "ui-tars-2b"   # optional: CM_GROUNDING_ALLOW_REMOTE=1 for LAN GPU hosts
```

Grounded targets are injected as HMAC-signed `vK` (`VisionGrounded`) refs so `cm_act` inherits all L2/L3, PiP, and WORM guardrails.

## 12 `cm_*` MCP Tools

The MCP surface is exactly 12 `cm_*` tools, each with MCP `2025-03-26` annotations:

* **`cm_status`**: Check daemon/guard/policy status, effective `appRules` & pending app consents, active client leases, `KILL_SWITCH` latch, and token telemetry summary (`auto_start=true` bootstraps when needed). Exposes `appRules`, `pendingConsentCount`, `activeAppGrantsCount`, and `consentTampered`.
* **`cm_state`**: Compact UIA/DOM snapshot (bounds omitted by default for lower token usage; pass `include_bounds=true` if needed; dense apps like `explorer.exe` and `code.exe` are viewport-prioritized and capped). Automatically emits a compact `escalation_hint` with `focus_rect` when UIA is sparse (`kept <= 3`) or exposes a large empty canvas (`> 40%`), and supports optional `ground="<visual target>"` with strict **UIA → WinRT OCR → Local Grounding VLM** fallback.
* **`cm_act`**: Act by stable `refId` (`invoke`, `set_value`, `select`, `toggle`, `expand`, `scroll`, `scroll_item`, click/mouse actions, keys/text). Supports `return_state: true` for single-turn act+observe, `submit: true` for one-turn form / Save-As submission, plus `background_only` and `dry_run`. Every action result includes additive verified-effect metadata: `effect` (`confirmed` / `changed` / `unverifiable` / `no_effect` / `partial` / `refused`), `verifiedBy` (`uia_readback` / `scroll_percent` / `tree_hash` / `visual_hash` / `window_closed` / `none`), and `escalation` (`none` / `foreground` / `mouse` / `vision`), with fast UIA read-back confirmation for `set_value`, `toggle`, `select`, `expand`, and `scroll`.
* **`cm_batch`**: Execute 1–5 speculative UI/key/mouse/wait steps in one round-trip.
* **`cm_launch`**: Launch desktop apps with `before_hwnds` diffing so single-process / AppX apps (e.g. Windows 11 Notepad) bind to the newly opened window instead of an older tab.
* **`cm_key`**: Hardware ScanCode hotkeys (window-targeted or global system hotkeys like `Ctrl+Shift+Esc`) and UTF-16 Unicode text, with unified `.exe` stripping and UWP aliases (`calc` → `calculator`, `mspaint` → `paint`, `msedge` → `edge`, `code` → `visual studio code`).
* **`cm_mouse`**: Physical `SendInput` mouse control (move, hover, click, right-click, double-click, middle-click, drag, scroll) using DPI-aware screen coordinates with L3/UIPI/PiP safety.
* **`cm_skill`**: List, show, export, mine, compile, run, delete, or trace HMAC-signed deterministic zero-token UI skills (`trace_start` / `trace_end`, `min_runs >= 2`).
* **`cm_crop`**: Capture an L3-redacted Tier 3 ROI image crop by element ref or `x,y,w,h`.
* **`cm_pip`**: Isolate long-running GUI automation inside Picture-in-Picture (PiP) window/job fence (`start`, `status`, `attach`, `detach`, `launch`, `stop`).
* **`cm_control`**: Control safety latch, privileges, and per-app consent: `kill`, `resume`, `resume_kill` (requires `approved=true`), `set_profile`, 1-click UAC `elevate`, `list_apps`, `app_consent` (allow/deny requires `approved=true`), and `revoke_app`.
* **`cm_metrics`**: Inspect token consumption & estimated savings telemetry across `cm_*` calls (`summary`, `dashboard`, or `reset` requiring approval).

The **opt-in Ed25519-signed & SHA-256 verified safe self-updater** is never exposed as an MCP tool (`cm-mcp update ...` CLI and authenticated Control Center `/api/updates/*` only); see [security.md](security.md) for its verification and protected-apply rules.

## Control Center (5 Views, 3 Languages)

The authenticated local Control Center (`http://127.0.0.1:38452/`) ships with complete `en` (default English), `vi` (`Tiếng Việt`), and `zh` (`中文`) string tables with key parity, non-empty values, zero emojis, and zero inline JS event handlers. The locked landing page is translated and still carries no session/CSRF token.

* **Minimalist 5-view UI:** Dual dark/light theme (`data-theme`, persisted via `cm_cc_theme`) with sidebar navigation for `Overview`, `Activity & Audit`, `App Permissions`, `Automations`, and `System Settings`, plus a `Ctrl+K` command palette, responsive mobile layout, and persisted language (`cm_cc_lang`).
* **Live settings & editors:** Authenticated `/#settings` edits `appRules` (`POST /api/policy/app-rules`) and opt-in `inputGap` (`POST /api/policy/input-gap`) with automatic clamping, preservation of untouched fields, read-only `ProgramData` system-profile lock (`409 SYSTEM_PROFILE_LOCKED`), live diagnostics (`GET /api/system`), one-click audit/telemetry JSON export (`GET /api/audit/export`), MCP harness Install/Remove/Sync-Skills, and opt-in update settings.
* **16 MCP harnesses with 3-state detection:** `Configured` (the `compmaster` server entry exists in the harness config), `Detected` (config file/parent exists), or `Not Found` — never inferred from install attempts. Supported: `claude-desktop`, `claude-code`, `cursor`, `windsurf`, `vscode`, `codex`, `antigravity`, `opencode`, `dsh`, `hermes`, `gemini-cli`, `cline`, `roo-code`, `goose`, `zed`, and `kiro`. Editors create `.bak.<timestamp>` backups, preserve pre-existing servers/extensions, handle JSONC comments + trailing commas (`opencode`/`zed`/`kiro`) and YAML comments + `!!js/function` entries (`dsh`/`hermes`/`goose`).
* **Automatic `SKILL.md` sync (`v3.0.1`):** `cm-mcp sync-skills` (plus automatic sync on Install/Uninstall and `POST /api/clients/sync-skills`) writes harness-tailored computer-use bundles tracked by `.compmaster-managed.json`, backs up user-modified files with `.bak.<timestamp>`, and reference-counts shared `~/.agents/skills/`.
* **Per-user Windows logon autostart:** Opt-in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` entry (no Admin/UAC, launches `pythonw.exe` without a console flash): `python -m cm_mcp autostart enable|status|disable`.

## System Tray & Status Edge Indicator

`CmTray.exe` lazy-starts automatically when any MCP client connects (never added to Windows startup):

* **Tray Icon Colors:** Green (`strict`), Amber (`turbo`), Red (`unrestricted`), Red X (`KILL_SWITCH`). Left-click opens the live Control Center; right-click switches safety modes, opens **Skill Studio**, toggles the status edge indicator, or triggers Emergency Stop. Menu labels follow the persisted UI language (`English` default / `Tiếng Việt` / `中文`).
* **Status Edge Indicator (`StatusOverlay.cs`):** A click-through, per-monitor Win32 layered glow around all four screen edges while an agent is actively controlling the desktop (breathing active color, Amber when `PAUSED_FOR_HUMAN`, 600ms Red flash on `KILL_SWITCH`). Excluded from screenshots and OCR via `WDA_EXCLUDEFROMCAPTURE` and hidden from UIA trees.

```powershell
# Preview the 4-edge status overlay for 2 seconds
.\engine\CmTray\bin\Release\net9.0-windows\CmTray.exe --test-overlay 2
```

## 1-Click Skill Studio & Portable `.cuskill.json` Packs

Open the **Skill Studio** tab in Control Center (or `CmTray.exe` → *Open Skill Studio*) to record agent traces, compile `≥ 2` compatible traces into HMAC-signed `$arg_0..$arg_N` skills in 1 click, export portable `.cuskill.json` packs (local `skillHmac` stripped), or import external packs through a mandatory **Strict L3 scan → L2 step review (`previewHash` anti-TOCTOU) → local `session.key` re-sign** workflow. CLI parity:

```powershell
cm skill export <id> --out flow.cuskill.json
cm skill import flow.cuskill.json --approved
```

## Runtime Lifecycle & Transports

The `cm_mcp` package manages multi-client PID leases plus lazy `CmGuard` / `CmEngine` / `CmTray` bootstrap. The Streamable HTTP transport binds strictly to `127.0.0.1`, enforces fail-closed `Host` + `Origin` checks and a Bearer token, supports JSON-RPC batch arrays, and tracks stateful `Mcp-Session-Id` sessions (`DELETE /mcp` returns `204`). See [development.md](development.md) for project layout and [ADR-001](ADR-001-core-engine-and-ipc.md) for the core engine and IPC rationale.

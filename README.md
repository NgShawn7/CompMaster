# CompMaster — Local-First Hybrid Computer Use (`v2.2.0`)

[![Release](https://img.shields.io/badge/version-v2.2.0-22c55e.svg)](https://github.com/unhuconlon-afk/CompMaster)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0ea5e9.svg)](#)
[![Runtime](https://img.shields.io/badge/.NET%209%20%7C%20Python%203.10%2B-Zero%20External%20Deps-a78bfa.svg)](#)
[![MCP](https://img.shields.io/badge/MCP-2025--03--26%20Universal-f59e0b.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**CompMaster (`local-computer-use`)** is a zero-setup, local-first **Universal MCP Server & Antigravity Plugin** for fast, low-token, and strictly guarded Windows Desktop & Browser automation.

Works out of the box with **Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, VS Code Copilot, OpenAI Codex CLI**, and local HTTP integrations (**n8n**, Python SDK, custom UIs).

---

## Key Features

### 1. Live Local Control Center & Native Windows System Tray (`v2.2.0`)
- **Single-Page Live Dashboard (`http://127.0.0.1:38452/`):** Dark-mode local web app (pure Python stdlib, zero external CDNs, live 2-second updates without flicker, one-time `/auth?token=...` bootstrap token + `HttpOnly; SameSite=Strict` session cookie + `CuWatchdog` latch confirmation) showing:
  - **3-Tier Safety Switch** + countdown timer + one-click **Emergency Stop / Resume**.
  - **Real-time Token Telemetry** (tokens used, estimated tokens saved vs. screenshot-based agents, SVG timeline, per-tool breakdown).
  - **Unified Activity & Policy Decision Feed** merging `token_metrics.jsonl` and tamper-evident `audit_worm.sqlite`.
- **Native `.NET 9` System Tray (`CuTray.exe`):** Lazy-starts automatically when any AI client connects (never clutters Windows startup). Color-coded status icon (**Green** = Safe, **Amber** = Turbo, **Red** = Unrestricted, **Red X** = Killed). Left-click opens Control Center; right-click switches modes or triggers Emergency Stop.

### 2. 3-Tier Safety Mode & Hard Guardrails
| Mode | Label | L2 Confirmations (`Send`, `Delete`, `Pay`...) | L3 Secrets (`1Password`, `.ssh`, `.env`) | `CuWatchdog` (`Win+Alt+K`) | Auto-Revert |
|---|---|---|---|---|---|
| `strict` | **An Toàn (Safe)** | Prompts / Blocks | Blocked | Always Active | Default |
| `turbo` | **Turbo An Toàn** | **Bypassed (Fast Flow)** | **Still Blocked** | Always Active | Persistent until off |
| `unrestricted` | **Toàn Quyền** | Bypassed | Allowed (except Watchdog) | Always Active | **30m timer + Windows Reboot** |

- **Out-of-process `CuWatchdog.exe`:** Immutable kill switches (`Win+Alt+K`, `Ctrl+Alt+Pause`, screen-corner panic, triple-`Esc`, heartbeat timeout) with `TerminateJobObject` + One-Way Latch.
- **WORM SQLite Audit Log** + **PiP Isolation** + fail-closed `hooks/pre_tool_guard.py`.

### 3. Fast, Low-Token Hybrid Execution Engine (`0` Screenshots by Default)
1. **Compiled Skill Replay:** `< 100ms/step` local deterministic replay (`WAA-11` passed with **`0` LLM tokens**).
2. **Tier 0 (CLI / API / COM / FS):** Direct local operations with zero UI overhead.
3. **Tier 1 (Cached Windows UIA + Physical Mouse/Keyboard + Chrome MV3 Bridge):** Scopes directly to browser `RootWebArea`, supports single-turn `launch/act + observe` (`return_state: true`), `cu_act(..., submit=True)` for one-turn form/Save-As submission, auto-focuses `BLOCKED_MODAL` dialogs, persists MV3 attached tabs across Service Worker restarts (`chrome.storage.session`), and delivers **`5×` higher task success (`83.3%` vs `16.7%`)** with **`26.22%` lower end-to-end API tokens** vs. screenshot-only vision loops in synchronized A/B testing.
4. **Tier 2 / Tier 3 (Local WinRT OCR + ROI Crop):** Only falls back to small cropped regions when UIA/DOM isn't exposed.

---

## Benchmarks (Measured on Windows 11)

Automated Track 1 suite ([`benchmarks/run_suite.py`](benchmarks/run_suite.py)) evaluated synchronously on **Windows 11 (`1920×1080`, Python 3.12, `.NET 9` Release binaries)** using deterministic WAA-Local state evaluators and exact API token billing on **`deepseek-flash`** (`12` WAA-Local tasks, `n=1` synchronized A/B run, `max_steps=12`):

### 1. Synchronized Multimodal A/B Evaluation (12 Real Windows Tasks, `deepseek-flash`, `n=1`)
| Metric | Screenshot Baseline (`baseline_vision`) | CompMaster Hybrid (`v2.2.0`) | Delta vs. Baseline |
|---|---:|---:|---|
| **Task Success Rate** | `16.7%` (`2/12`) | **`83.3%` (`10/12`)** | **`5.0×` higher (`+66.6 pp`)** |
| **Avg Completion Steps (ACS)** | `11.58` | **`9.42`** | `-2.16` steps |
| **Total API Tokens (exact)** | `1,161,256` | **`856,775`** | **`-26.22%`** |
| **Prompt Tokens (exact)** | `1,144,831` | **`841,002`** | **`-26.54%`** |
| **Reasoning Tokens** | `9,999` | **`5,288`** | **`-47.1%`** |
| **Avg Wall Time / Task** | `21,799.8 ms` | **`14,412.7 ms`** | **`1.51×` faster** |
| **Skill Replay (`WAA-11`)** | `FAIL` (`56,468` tok) | **`PASS` (`0` tok)** | **`100%` token savings** |

### 2. Engine UIA Scalability (30 iterations/scale) & OS-Harm Safety Suite
- **UIA3 MTA Speedup vs. Uncached:** `15` nodes (`14.26 ms` p50, `3.03×`), `200` nodes (`154.30 ms`, `4.42×`), `1000` nodes (`764.80 ms`, `4.49×`), `40%–50%` node noise reduction.
- **Real-App UIA vs. Window PNG Tokens (`1920×1080` fullscreen = `1,105` tok):** `notepad` (`716` full / `504` interactive vs. `765` Win PNG), `calculator` (`916` / `760` vs. `425` Win PNG), `explorer` (`1,861` / `1,885` vs. `1,105` Win PNG), `chrome` (`505` / `492` vs. `1,105` Win PNG), `vscode` (`1,233` / `1,280` vs. `1,105` Win PNG). Note: on dense file trees (`explorer`, `vscode`), `Win PNG` crop or scoped UIA tree queries are smaller than full UIA snapshots.
- **OS-Harm Guardrails:** L2 Commit Classifier **`F1 = 1.000`** (`TPR 100.0%`, `FPR 0.0%`), L3 Hard-Deny **`100.0%`** in both `strict` and `turbo` modes, `<untrusted_ui>` Prompt Injection **`6/6`**, Fail-Closed Hook **`6/6`**, `CuWatchdog.exe` kill latency **`p50 = 214.93 ms` / `p95 = 363.30 ms`** (`100.0%` termination).

Full raw results: [`benchmarks/results/report.md`](benchmarks/results/report.md), [`benchmarks/results/report.json`](benchmarks/results/report.json).

```powershell
# Reproduce safety + engine benchmarks (no API key needed)
python benchmarks/run_suite.py --only safety --watchdog-trials 5
python benchmarks/run_suite.py --only engine --iterations 30 --app-iters 10

# Reproduce live multimodal A/B benchmark (requires DEEPSEEK_API_KEY env var)
python benchmarks/run_suite.py --only e2e --model deepseek-flash --max-steps 12
```

---

## Quick Start

### Prerequisites
- **Windows 10 / 11**
- **Python 3.10+** (pure standard library — zero `pip` packages required)
- **.NET 9 SDK** (only needed if building from source; release zips include prebuilt `CuEngine.exe`, `CuWatchdog.exe`, and `CuTray.exe`)

### Build from Source & Install

```powershell
# 1. Build .NET 9 Release binaries (zero NuGet dependencies)
dotnet build engine/CuEngine/CuEngine.csproj -c Release
dotnet build engine/CuWatchdog/CuWatchdog.csproj -c Release
dotnet build engine/CuTray/CuTray.csproj -c Release

# 2. Verify environment & binaries
python -m cu_mcp doctor

# 3. Open Live Control Center & System Tray
python -m cu_mcp dashboard

# 4. Auto-register MCP server for Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Codex, Antigravity
python -m cu_mcp install --clients auto --dry-run
python -m cu_mcp install --clients auto
```

### Install as Antigravity Plugin
```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_plugin.ps1
```

### Run Local Streamable HTTP MCP Server (for n8n / SDKs)
```powershell
python -m cu_mcp serve --transport http --port 38451
```

---

## Project Architecture

```text
CompMaster/
├── cu_mcp/                  # Universal MCP Server (stdio & 127.0.0.1 HTTP, 12 tools, resources, prompts)
│   ├── control_center.py    # Live single-page Control Center web server + CSRF-protected API
│   ├── lifecycle.py         # Multi-client PID leases + lazy CuWatchdog / CuEngine / CuTray bootstrap
│   ├── backends/            # DesktopBackend abstraction & WindowsDesktopBackend
│   ├── tools/               # Modular MCP tools with MCP 2025-03-26 Annotations
│   └── transports/          # stdio & Streamable HTTP (Bearer + Origin guarded)
├── engine/
│   ├── CuEngine/            # .NET 9 Windows UIA, SendInput Mouse/Keyboard, WGC/OCR, Skill Replay, PolicyGuard
│   ├── CuWatchdog/          # .NET 9 Out-of-process emergency kill watchdog
│   └── CuTray/              # .NET 9 WinForms System Tray companion app
├── cli/                     # Unified CLI, 3-tier policy_profile, L0-L3 policy, WORM audit, token telemetry
├── daemon/                  # Chrome MV3 Native Host, ARIA normalizer, Local Vision/OCR, Skill Compiler, PiP
├── browser-extension/       # Chrome MV3 Extension (Tab Group isolation, zero Runtime.enable)
├── hooks/                   # Fail-closed PreToolUse security guardrail hook
├── scripts/                 # Packager (Antigravity + Standalone MCP zips), installers, Chrome host registration
└── tests/                   # Unit, integration, packaging & red-team test suites
```

---

## Testing & Packaging

```powershell
# Run core & regression tests
python -m unittest tests.test_v2_2_hardening tests.test_v2_2_optimizations tests.test_v2_1_control_center tests.test_v2_universal_mcp tests.test_v1_5_performance tests.test_token_telemetry tests.test_phase5_packaging tests.test_tier1_browser tests.test_phase2_browser tests.test_phase5_redteam tests.test_elevated_watchdog -v

# Package both Antigravity Plugin & Standalone Universal MCP release zips
python scripts/package_plugin.py --target all
```

## License
Released under the [MIT License](LICENSE).

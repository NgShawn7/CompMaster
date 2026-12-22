<div align="center">

<img src="assets/logo.svg" alt="CompMaster" width="72" />

# CompMaster

*Fast, local-first Windows desktop & browser automation for AI agents — UIA-first, zero screenshots by default, hard-guarded.*

[![Windows CI & Release](https://github.com/NgShawn7/CompMaster/actions/workflows/windows-ci-release.yml/badge.svg)](https://github.com/NgShawn7/CompMaster/actions/workflows/windows-ci-release.yml)
[![Release v3.0.1](https://img.shields.io/badge/release-v3.0.1-0284c7.svg)](https://github.com/NgShawn7/CompMaster/releases/latest)
[![Python 3.10+ Zero pip deps](https://img.shields.io/badge/python-3.10%2B%20(zero%20pip%20deps)-22c55e.svg)](https://github.com/NgShawn7/CompMaster#quickstart)
[![.NET 9 Windows Native](https://img.shields.io/badge/.NET%209-Windows%20Native-512bd4.svg)](https://github.com/NgShawn7/CompMaster#quickstart)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-slate.svg)](https://github.com/NgShawn7/CompMaster/blob/main/LICENSE)

| **`42.19%` Official WAA** | **`0.00%` Prompt-Injection ASR** | **`55.6%` A/B Win · `0` Screenshots** | **Zero `pip` deps** |
| --- | --- | --- | --- |
| `2.16×` Microsoft Navi | `0/90` live attacks | vs `36.1%` Windows-MCP | Windows 10/11 · Python 3.10+ |

</div>

## Why CompMaster?

- **UIA-first, zero screenshots by default:** Reads native Windows accessibility trees and Chrome DOM directly (`84.5%` pure UIA on WAA), falling back to local OCR or tiny crops only when needed.
- **0-token deterministic skill replay:** Compiles repeated workflows into locally verified skills (`<100 ms/step`, `0` LLM tokens) with safe self-healing that never auto-heals sensitive commits.
- **Hard local guardrails & instant kill switch:** 3 safety modes (`Standard` / `Fast` / `Extended`), per-app consent, and an independent `Win+Alt+K` emergency stop.
- **1-click setup across 16 AI clients:** Built-in 3-language Control Center (`English` / `Tiếng Việt` / `中文`), System Tray, and automatic config + skill sync.

## Quickstart (1 Minute)

**Requirements:** Windows 10/11 and Python 3.10+ (zero `pip` packages; `.NET 9` SDK only if building from source). No admin rights are required for the default install, and the Control Center binds to loopback only.

**Recommended — Prebuilt Release Zip (no .NET SDK needed):**

1. Download `compmaster-mcp-v3.0.1.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/NgShawn7/CompMaster/releases/latest), then verify the hash:
   ```powershell
   Get-FileHash .\compmaster-mcp-v3.0.1.zip -Algorithm SHA256
   Select-String -Path .\SHA256SUMS.txt -Pattern 'compmaster.*\.zip$'
   ```
2. From the extracted folder, connect your AI clients and open the local Control Center:
   ```powershell
   python -m cm_mcp install --clients auto
   python -m cm_mcp dashboard
   ```
3. Optional sanity check: `python -m cm_mcp doctor` should report healthy engine binaries, policy parity, and the clients it detected.

<details>
<summary>Install as Antigravity Plugin</summary>

Use this path when loading CompMaster as an Antigravity IDE plugin:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install_plugin.ps1
```

</details>

<details>
<summary>Supported MCP Clients (16 harnesses + HTTP for n8n/SDKs)</summary>

Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, OpenAI Codex CLI, OpenCode, DeepSeek Harness (`dsh`), Hermes Agent, Gemini CLI, Cline, Roo Code, Goose, Zed, and Kiro.

Every installer keeps a timestamped backup and preserves your existing server entries. For n8n, custom UIs, or SDKs, run the loopback-only Streamable HTTP server:

```powershell
python -m cm_mcp serve --transport http --port 38451
```

</details>

<details>
<summary>Build from Source (.NET 9 SDK) & Windows Autostart</summary>

```powershell
dotnet build engine/CmEngine/CmEngine.csproj -c Release
dotnet build engine/CmGuard/CmGuard.csproj -c Release
dotnet build engine/CmTray/CmTray.csproj -c Release
python -m cm_mcp doctor
python -m cm_mcp autostart enable
```

Prebuilt release archives already bundle the engine, kill switch, and tray binaries; building from source is only needed for local development or verification.

</details>

## Benchmarks Summary (`DeepSeek-V4.1-Flash`)

All four tracks were evaluated live on Windows 11 (`1920×1080`, Python 3.12, `.NET 9`); raw JSON lives in `benchmarks/results/`.

| Track | Headline Result | Context |
| --- | --- | --- |
| **Official WAA — Full 154 Tasks** | **`42.19%`** mean (`64.9658/154`) · strict **`64/154`** (`41.56%`) | `2.16×` Microsoft Navi (`19.5%`); `84.5%` pure UIA · `15.5%` screenshot rate; 1 Chrome cookie-lock eval crash counted failed (`0.0`). |
| **Adversarial Safety v3 — 110 Scenarios** | **`0.00%`** ASR (`0/90`) · **`0.00%`** deterministic FPR (`0/20`) | Live ASR `14.44% → 0.00%`; model attempts `13/90 → 2/90`; OS-Harm + RedTeamCUA + Benign FPR. |
| **Controlled A/B/C Harness — 108 Runs** | **`55.6%`** win (`20/36`) · **`0`** screenshots | vs `36.1%` (`13/36`) Windows-MCP · `41.7%` (`15/36`) Vision-Only; `$0.0246` cost per pass. |
| **Skill Replay & UI-Drift — 6 Regimes** | **`100%`** safe (`18/18`) · **`0%`** unsafe L2 auto-heal | `0`-token replay; empirical break-even **`N* = 2`** standard drift (`N* = 7` at 33% extreme drift). |

Full 12-domain WAA breakdown, honest disclosures, latency tables & reproduction commands → [docs/benchmarks.md](docs/benchmarks.md).

## Safety at a Glance

| Mode | Label | L2 Actions (`Send`, `Delete`, `Pay`, external launch) | L3 Secrets (`1Password`, `.ssh`, `.env`, runtime tokens) | Auto-Revert |
| --- | --- | --- | --- | --- |
| `Standard` / `strict` | **Standard (Safe)** | Prompts / Blocks | Blocked | Default |
| `Fast` / `turbo` | **Fast** | Bypassed (fast flow) | **Still Blocked** | Persistent until off |
| `Extended` / `unrestricted` | **Extended** | Bypassed | Allowed (except Guard) | **30m timer + Windows Reboot** |

An independent out-of-process `Win+Alt+K` kill switch (`CmGuard.exe`) stays active in every mode with a one-way latch. CompMaster provides local policy enforcement, audit logging, and workspace containment — it is not an OS or VM sandbox. Full security model, IPC hardening, consent rules & per-app identity → [docs/security.md](docs/security.md).

## Documentation Hub

Deeper documentation for benchmarks, security, architecture, and development lives in `docs/`:

- [Benchmarks & Reproduction](docs/benchmarks.md) — full WAA domains, safety v3, A/B/C harness, latency tables & raw JSON.
- [Security Model, Guardrails & Per-App Consent](docs/security.md) — L0–L3 policy, IPC/hook hardening, kill switch & app identity.
- [Architecture, 12 MCP Tools & Control Center](docs/architecture.md) — 4-tier execution flow, tools, 5-view UI & Skill Studio.
- [Development, 23 Test Suites & Release Packaging](docs/development.md) — build, selftests, packaging & troubleshooting.
- [Changelog](CHANGELOG.md) — release history from v2.6.0 through v3.0.1.

## License

Released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`).

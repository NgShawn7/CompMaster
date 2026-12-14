# Contributing to CompMaster

Thank you for your interest in contributing to **CompMaster** (`local-computer-use`)! We welcome bug reports, documentation improvements, benchmark contributions, security hardening, and feature pull requests.

Please review our [Code of Conduct](CODE_OF_CONDUCT.md) before participating.

---

## Core Design Principles

Before making changes, keep CompMaster's architectural constraints in mind:

1. **Zero external runtime dependencies:**
   * Python code (`cu_mcp/`, `cli/`, `daemon/`, `hooks/`, `scripts/`) must use the **Python 3.10+ standard library only** (no `pip` dependencies).
   * .NET code (`engine/CuEngine`, `engine/CuWatchdog`, `engine/CuTray`) targets **.NET 9 (`net9.0-windows`) with zero NuGet packages**.
2. **Local-first & fail-closed security:**
   * Never weaken L0–L3 policy guardrails, `CuWatchdog.exe` emergency stop guarantees, `hooks/pre_tool_guard.py`, loopback-only binding (`127.0.0.1`), or HMAC Named Pipe authentication.
   * Keep `cli/policy_rules.json` as the single source of truth for policy classification.
3. **Surgical, well-tested changes:**
   * Keep PRs focused on one clear issue or feature and include unit/regression tests covering the change.

---

## Development Setup

### Prerequisites

* **Windows 10 or Windows 11**
* **Python 3.10+** (pure stdlib)
* **.NET 9 SDK** (`dotnet --version`)
* **Git**

### Clone & Build

```powershell
git clone https://github.com/unhuconlon-afk/CompMaster.git
cd CompMaster

# Build all three .NET 9 Release binaries
dotnet build engine/CuEngine/CuEngine.csproj -c Release
dotnet build engine/CuWatchdog/CuWatchdog.csproj -c Release
dotnet build engine/CuTray/CuTray.csproj -c Release

# Verify environment, binaries, and Python/C# policy parity
python -m cu_mcp doctor
```

---

## Running Tests & Self-Checks

Before opening a pull request, run the same verification suite used in [`.github/workflows/windows-ci-release.yml`](.github/workflows/windows-ci-release.yml):

```powershell
# 1. Native binary self-checks
.\engine\CuEngine\bin\Release\net9.0-windows\CuEngine.exe selftest-policy
.\engine\CuTray\bin\Release\net9.0-windows\CuTray.exe --self-check

# 2. Full 14-suite Python test suite
python -m unittest `
  tests.test_v2_5_auto_escalate_and_grounding `
  tests.test_v2_4_skill_studio_and_packs `
  tests.test_v2_3_aura_and_hardening `
  tests.test_v2_2_hardening `
  tests.test_v2_2_optimizations `
  tests.test_v2_1_control_center `
  tests.test_v2_universal_mcp `
  tests.test_v1_5_performance `
  tests.test_token_telemetry `
  tests.test_phase5_packaging `
  tests.test_tier1_browser `
  tests.test_phase2_browser `
  tests.test_phase5_redteam `
  tests.test_elevated_watchdog -v

# 3. Verify release packaging (optional, required when changing packaging/manifests)
python scripts/package_plugin.py --target all --out-dir dist
```

### Policy Rule Parity Reminder

`cli/policy_rules.json` is embedded directly into `CuEngine.exe` at compile time (`<EmbeddedResource>`). Whenever you modify `cli/policy_rules.json`, you **must rebuild `CuEngine.csproj`** and confirm parity passes via:

```powershell
dotnet build engine/CuEngine/CuEngine.csproj -c Release
.\engine\CuEngine\bin\Release\net9.0-windows\CuEngine.exe selftest-policy
python -m unittest tests.test_v2_3_aura_and_hardening -v
```

---

## How to Submit a Contribution

### Reporting Bugs or Requesting Features

* Search existing [GitHub Issues](https://github.com/unhuconlon-afk/CompMaster/issues) first to avoid duplicates.
* Use the provided **Bug Report** or **Feature Request** issue forms and include `python -m cu_mcp doctor` output for environment issues.
* **Do NOT open a public issue for security vulnerabilities.** See [SECURITY.md](SECURITY.md) for private reporting instructions.

### Pull Request Workflow

1. Fork the repository and create a branch from `main` (e.g., `fix/uia-modal-focus` or `feat/linux-backend`).
2. Make your changes following existing code style (clear type hints in Python, clean C# formatting, concise docstrings).
3. Add or update unit tests in `tests/` for bug fixes and new features.
4. Run the full build and test checklist above and ensure all checks pass.
5. Keep commit messages clear and descriptive (e.g., `fix(engine): ...`, `feat(mcp): ...`, `docs: ...`).
6. Open a Pull Request against `main` and fill out the Pull Request template completely.

---

## Repository Map

* `cu_mcp/` — Universal MCP server (`stdio` and loopback Streamable HTTP), Control Center, lifecycle, `DesktopBackend` abstraction, modular tools.
* `engine/CuEngine/` — `.NET 9` UIA3/UIA2, `SendInput`, WinRT OCR, Skill Replay, embedded `PolicyGuard`.
* `engine/CuWatchdog/` — `.NET 9` out-of-process emergency kill switch (`Win+Alt+K`, `TerminateJobObject`).
* `engine/CuTray/` — `.NET 9` System Tray and Ocean-Blue 4-Edge `AuraOverlay`.
* `cli/` — Unified CLI, `policy_rules.json`, L0–L3 policy engine, WORM SQLite audit log, telemetry.
* `daemon/` — Chrome MV3 Native Host, ARIA normalizer, local Vision/OCR, Skill Compiler, PiP isolation.
* `browser-extension/` — Chrome MV3 extension.
* `hooks/` — Fail-closed `PreToolUse` security guardrail hook.
* `benchmarks/` — WAA-Local, engine scalability, replay scaling, and OS-Harm safety benchmarks.
* `tests/` — Unit, integration, packaging, and red-team test suites.

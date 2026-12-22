# Development, Testing & Release Packaging

Developer guide for building CompMaster from source, running lint/typecheck and the full test suite (285 tests via `unittest discover`), packaging release zips, and troubleshooting common Windows issues.

## Requirements

* **Windows 10 / 11**
* **Python 3.10+** (pure standard library — zero `pip` packages required)
* **.NET 9 SDK** (only needed when building from source; release zips bundle prebuilt `CmEngine.exe`, `CmGuard.exe`, and `CmTray.exe`)

## Project Structure

```text
CompMaster/
├── cm_mcp/                  # Single Python namespace: Universal MCP Server (12 cm_* tools), 16 client setup, updater
│   ├── control_center/      # 3-language Control Center package (routes, static assets, i18n, auth/CSRF)
│   ├── _cli/                # Unified cm CLI, policy_rules.json (single source), L0-L3 policy, WORM audit, telemetry
│   ├── _daemon/             # Chrome MV3 Native Host, ARIA normalizer, Local Vision/OCR, Skill Compiler, PiP
│   ├── ed25519.py           # Pure-stdlib RFC 8032 Ed25519 signature verifier for self-updater
│   ├── logging_utils.py     # Side-effect-free stdlib logging helpers
│   ├── lifecycle.py         # Multi-client PID leases + lazy CmGuard / CmEngine / CmTray bootstrap
│   ├── setup_clients.py     # 16 MCP harnesses, truthful 3-state detection, backups & 1-click install/uninstall
│   ├── updater.py           # Opt-in GitHub Release checker + Ed25519 & SHA-256 verified self-updater (never an MCP tool)
│   ├── backends/            # DesktopBackend abstraction & RLock-synchronized WindowsDesktopBackend
│   ├── tools/               # Modular MCP cm_* tools with MCP 2025-03-26 annotations
│   └── transports/          # stdio & stateful Streamable HTTP (Host + Origin + Bearer + Mcp-Session-Id)
├── engine/
│   ├── CompMaster.sln       # Unified .NET 9 solution (TreatWarningsAsErrors via Directory.Build.props)
│   ├── Directory.Build.props
│   ├── Shared/CmEnv.cs      # Shared environment helper linked into all 3 C# projects
│   ├── CmEngine/            # .NET 9 UIA3/UIA2, SendInput, WGC/OCR, Skill Replay, embedded PolicyGuard
│   ├── CmGuard/             # .NET 9 Out-of-process emergency kill guard
│   └── CmTray/              # .NET 9 WinForms System Tray + 3-language UI + per-monitor StatusOverlay
├── browser-extension/       # Chrome MV3 Extension (Tab Group isolation, chrome.storage.session persistence)
├── hooks/                   # Fail-closed PreToolUse security guardrail hook (shell + IDE file tools)
├── scripts/                 # Release packager, Ed25519 release signer (sign_release.py), installers, host registration
└── tests/                   # Full unittest suite (285 tests, incl. 68 Python <-> C# policy golden vectors)
```

## Build from Source

```powershell
# 1. Build clean .NET 9 Release binaries (zero NuGet deps; excludes WpfTestBench.cs)
dotnet build engine/CompMaster.sln -c Release

# (Optional) Build with WpfTestBench enabled when running live/benchmark selftest suites:
# dotnet build engine/CompMaster.sln -c Release -p:IncludeTestBench=true

# 2. Verify environment, binaries, policy parity, and native selftests
python -m cm_mcp doctor
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-policy
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-policy --vectors tests\fixtures\policy_golden_vectors.json
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-input-gap
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-app-identity
.\engine\CmTray\bin\Release\net9.0-windows\CmTray.exe --self-check

# 3. Open the local Control Center & System Tray (optional)
python -m cm_mcp dashboard

# 4. Register the MCP server with detected local AI clients (optional)
python -m cm_mcp install --clients auto --dry-run
python -m cm_mcp install --clients auto
```

`cm_mcp/_cli/policy_rules.json` is embedded directly into `CmEngine.exe` at compile time (`<EmbeddedResource>`), so no loose policy file is read from disk at runtime by the C# daemon. If you modify it, rebuild `CmEngine.csproj` so the embedded resource stays in sync, and verify with `CmEngine.exe selftest-policy`.

## Testing & Packaging

```powershell
# Lint & typecheck (dev-only tools; zero runtime pip deps)
python -m ruff check cm_mcp hooks scripts
python -m mypy cm_mcp

# Run the full test suite (285 tests; headless/hardware tests skip automatically under CI=true)
python -m unittest discover -s tests -p "test_*.py" -v

# Rebuild clean Release binaries (without WpfTestBench) & package release zips + SHA256SUMS.txt
dotnet build engine/CompMaster.sln -c Release -t:Rebuild -p:IncludeTestBench=false
python scripts/package_plugin.py --target all --out-dir dist

# Verify downloaded release archive integrity on Windows
Get-FileHash .\compmaster-v3.2.0.zip -Algorithm SHA256
Select-String -Path .\SHA256SUMS.txt -Pattern 'compmaster.*\.zip$'
```

Release artifacts are `compmaster-v3.2.0.zip` (Antigravity Plugin) and `compmaster-mcp-v3.2.0.zip` (Universal MCP for the 16 supported harnesses), published with `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` (Ed25519). Automated lint/typecheck, builds, full Windows `unittest discover`, native selftests, and release zip packaging run on GitHub Actions (`windows-latest`) via [`.github/workflows/windows-ci-release.yml`](../.github/workflows/windows-ci-release.yml). See [release.md](release.md) for the mandatory pre-tag release checklist.

## Notes & Troubleshooting

* **Prebuilt binaries & SmartScreen:** Prebuilt `.exe` binaries (`CmEngine.exe`, `CmGuard.exe`, `CmTray.exe`) are compiled transparently from this open-source repo on GitHub Actions (`windows-latest`). You can either verify their `SHA256SUMS.txt` digest or build locally from source in 3 commands above.
* **NTFS `Low Mandatory Level` labels (`icacls` remediation):** `cm-mcp doctor` and daemon bootstrap detect NTFS `Low Mandatory Level` labels on engine binaries and print remediation:
  ```powershell
  icacls .\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe /setintegritylevel Medium
  ```
* **Guard Latch Locked (`409 GUARD_LATCH_LOCKED`):** When `CmGuard.exe` triggers a kill switch, an agent cannot self-resume over HTTP. Unlock manually from the System Tray menu or by clicking Resume in the authenticated Control Center UI.
* **Status Edge Indicator Not Showing or Showing in Captures:** Toggle the indicator from the `CmTray.exe` right-click menu or test directly with `CmTray.exe --test-overlay 2`. The overlay sets `WDA_EXCLUDEFROMCAPTURE` so it will not appear in screenshots, screen recordings, or OCR crops.
* **Pre-Tool Guard Blocking Local Files:** `hooks/pre_tool_guard.py` intentionally blocks both shell commands and IDE file tools (`read_file`, `view_file`, `write_to_file`, etc.) from accessing runtime secret/state files (`control_center.json`, `mcp_http.token`, `session.key`, `.env`, `.ssh`), `.cm_state/`, and local MCP/Control Center loopback ports.
* **Running Multiple Instances (`--state-dir`):** Named Pipes are hashed per `stateDir` (`cm_daemon_{UserName}_{sha256[:8]}`), so standalone MCP servers, plugins, and test suites with different state directories do not collide.
* **Experimental Persistent IPC & Profiling:** Set `CM_IPC_PERSISTENT=1` to opt into one byte-stream NDJSON Named Pipe connection per MCP process (off by default; benchmarks did not show a clear speedup over one request per connection). `CM_IPC_READ_TIMEOUT_S` overrides the per-request pipe read deadline. `cm state --profile` and engine `profile: true` snapshot requests include a per-stage timing breakdown, while engine action requests with `profile: true` return settle scan/poll counters.
* **Policy Rule Parity:** If you modify `cm_mcp/_cli/policy_rules.json`, rebuild `CmEngine.csproj` so the `<EmbeddedResource>` stays in sync; verify with `CmEngine.exe selftest-policy --vectors tests\fixtures\policy_golden_vectors.json` and `python -m unittest tests.test_policy_golden_vectors`.

See [architecture.md](architecture.md) for execution flow and MCP tool reference, [security.md](security.md) for guardrail details, [benchmarks.md](benchmarks.md) for benchmark reproduction, and [../CHANGELOG.md](../CHANGELOG.md) for release history.

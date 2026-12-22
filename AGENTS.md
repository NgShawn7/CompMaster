# CompMaster — Repository Agent Guide

> Short navigation map (Progressive Disclosure). Do **not** preload all docs into context; read only the file relevant to your current task.

## 1. Source of Truth & Doc Sync Rules

- **Code is the Source of Truth:** During normal coding, if any `docs/*.md` file conflicts with actual code, trust the code and briefly flag the stale doc instead of scanning the entire repo.
- **No proactive full-repo doc audits:** Do not verify doc-to-code sync on every session.
- **On-demand Doc Sync (`/sync-docs` or after major architecture/API changes):**
  1. Read the `commit:` field in the YAML frontmatter of living docs in `docs/`.
  2. Run `git diff <commit>..HEAD --stat` (and targeted diffs) to see only what changed since the last sync.
  3. Update affected docs and bump their `commit:` and `updated:` frontmatter fields for user review.

## 2. Documentation Map (`docs/`)

| File | When to read |
| --- | --- |
| `docs/ADR-001-core-engine-and-ipc.md` | Changing `CmEngine` (.NET 9), UIA3/UIA2, Named Pipe IPC, or transport design. |
| `docs/architecture.md` | Reviewing the 4-tier execution flow, 12 MCP tools, Control Center UI, or Skill Studio behavior. |
| `docs/benchmarks.md` | Checking verified benchmark numbers, reproduction commands, or raw results in `benchmarks/results/`. |
| `docs/security.md` | Changing L0–L3 policy, kill switch, IPC/hook hardening, per-app consent, or app identity verification. |
| `docs/development.md` | Building from source, running selftests, packaging release zips, or troubleshooting Windows setup. |
| `docs/release.md` | Preparing any release: mandatory version sync, signing keys/secret, clean rebuild, lint/typecheck/tests, packaging, clean git/benchmark checks. |
| `docs/PROGRESS.md` | Resuming multi-phase R&D work or checking historical phase checkpoints. |
| `docs/STRATEGY_v2.3_ROADMAP.md` | Planning v2.3+ features, distribution, Skill Studio, or Grounding VLM work. |
| `docs/REDTEAM_REPORT.md` | Reviewing adversarial security test results (`tests.test_phase5_redteam`). |
| `docs/PHASE*_PLAN.md`, `docs/computer_use_rd_roadmap.md` | Historical phase specs (read-only reference unless explicitly updating). |
| `rules/AGENTS.md` | Runtime security rules shipped **inside the plugin** for MCP consumers (not repo dev rules). |

> Internal research/idea notes (if present locally) live in `docs/local do not push github/` (gitignored, not public).

## 3. Codebase Layout

- `engine/CompMaster.sln` — Single .NET 9 solution for `CmEngine`, `CmGuard`, and `CmTray`; `engine/Directory.Build.props` treats warnings as errors, and `engine/Shared/CmEnv.cs` is shared across projects.
- `engine/CmEngine/` — Windows UIA3/UIA2, input, WGC capture, OCR, PiP, and `PolicyGuard.cs` (L0–L3) with embedded `cm_mcp/_cli/policy_rules.json`; `WpfTestBench.cs` is excluded from Release builds unless `-p:IncludeTestBench=true`.
- `engine/CmGuard/` & `engine/CmTray/` — Out-of-process kill switch (`TerminateJobObject`) and 3-language system tray/status overlay.
- `cm_mcp/` — Single Python namespace for the Universal MCP server (`stdio` + Streamable HTTP, `cli.py`, `server.py`, `bootstrap.py`, tools/registry, transports, backends), 16 MCP harness installers (`setup_clients.py`), opt-in safe self-updater (`updater.py`), local Control Center package (`cm_mcp/control_center/` with routes, static assets, and `en`/`vi`/`zh` i18n), CLI/policy helpers (`cm_mcp/_cli/`), and stdlib orchestration (`cm_mcp/_daemon/`: Chrome MV3 bridge `tier1_browser/`, OCR/grounding/Router/Fusion `tier2_vision/`, ROI `tier3_roi/`, PiP `pip_isolation/`, 0-token Skill Compiler `skill_compiler/`).
- `cli/`, `daemon/`, `mcp/` — Thin root compatibility shims re-exporting `cm_mcp._cli`, `cm_mcp._daemon`, and `cm_mcp.server`/`bootstrap`; excluded from setuptools packages, wheels, and release zips.
- `browser-extension/` — Chrome MV3 extension for DOM/ARIA & Tab Group isolation.
- `tests/` — Standard `unittest` suite (`python -m unittest discover -s tests -p "test_*.py" -v`) plus shared golden parity fixtures (`tests/fixtures/policy_golden_vectors.json`).
- Tooling (`pyproject.toml`) — Packages only `cm_mcp*`; CI runs Ruff (`ruff check cm_mcp hooks scripts`) and mypy (`mypy cm_mcp`) with the repo config before tests and packaging.

## 4. Security & Git Boundaries (Always Enforce)

- Never read, print, or mutate `.cm_state/` (or legacy `.cu_state/`), `session.key`, `control_center.json`, `mcp_http.token`, `.env`, or `.ssh`.
- Never weaken L0–L3 policy gates, `CmGuard` one-way latch, or loopback-only grounding defaults.
- Never disable or weaken `is_allowed_host` checks on local HTTP/Control Center requests; Host/Origin validation is a mandatory security boundary.
- Never add an environment-variable, config-file, or command-line bypass for Ed25519 release checksum verification (`UPDATER_SIGNING_PUBKEY_HEX` is the only trusted key; empty/malformed fails closed).
- **Never create or push a `v*` tag** until the full mandatory checklist in `docs/release.md` has passed (version sync, signing key/secret, clean Release rebuild without WpfTestBench, lint/typecheck/tests, packaging, clean git and benchmark verification).
- **Never stage, commit, or push** anything inside `docs/local do not push github/` or `docs/IDEAS.md` (local-only private notes, ignored in `.gitignore`). Never use `git add -f` on them.

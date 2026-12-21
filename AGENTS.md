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
| `docs/PROGRESS.md` | Resuming multi-phase R&D work or checking historical phase checkpoints. |
| `docs/STRATEGY_v2.3_ROADMAP.md` | Planning v2.3+ features, distribution, Skill Studio, or Grounding VLM work. |
| `docs/REDTEAM_REPORT.md` | Reviewing adversarial security test results (`tests.test_phase5_redteam`). |
| `docs/PHASE*_PLAN.md`, `docs/computer_use_rd_roadmap.md` | Historical phase specs (read-only reference unless explicitly updating). |
| `rules/AGENTS.md` | Runtime security rules shipped **inside the plugin** for MCP consumers (not repo dev rules). |

> Internal research/idea notes (if present locally) live in `docs/local do not push github/` (gitignored, not public).

## 3. Codebase Layout

- `engine/CmEngine/` — .NET 9 Windows UIA3/UIA2, input, WGC capture, OCR, PiP, and `PolicyGuard.cs` (L0–L3).
- `engine/CmGuard/` & `engine/CmTray/` — Out-of-process kill switch (`TerminateJobObject`) and 3-language system tray/status overlay.
- `cm_mcp/` — Universal MCP server (`stdio` + Streamable HTTP), tool registrations (`cm_mcp/tools/`), 16 MCP harness installers (`setup_clients.py`), opt-in safe self-updater (`updater.py`), and local Control Center (`control_center.py`).
- `daemon/` — Python stdlib orchestration: Chrome MV3 bridge (`tier1_browser/`), OCR & Local Grounding VLM (`tier2_vision/`), ROI crop (`tier3_roi/`), PiP (`pip_isolation/`), and 0-token Skill Compiler (`skill_compiler/`).
- `browser-extension/` — Chrome MV3 extension for DOM/ARIA & Tab Group isolation.
- `tests/` — Standard `unittest` suite (`python -m unittest discover -s tests -v`).

## 4. Security & Git Boundaries (Always Enforce)

- Never read, print, or mutate `.cm_state/` (or legacy `.cu_state/`), `session.key`, `control_center.json`, `mcp_http.token`, `.env`, or `.ssh`.
- Never weaken L0–L3 policy gates, `CmGuard` one-way latch, or loopback-only grounding defaults.
- **Never stage, commit, or push** anything inside `docs/local do not push github/` or `docs/IDEAS.md` (local-only private notes, ignored in `.gitignore`). Never use `git add -f` on them.

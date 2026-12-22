# Benchmarks & Reproduction

Verified live benchmarks evaluated with **`DeepSeek-V4.1-Flash`** on **Windows 11 (`1920×1080`, Python 3.12, `.NET 9` Release binaries)**. Raw JSON results are stored in [`../benchmarks/results/`](../benchmarks/results/). The legacy pre-v2.6 WAA-Local A/B and projected-only scaling tables have been retired and replaced by the four live tracks below.

## 1. Official Microsoft WindowsAgentArena (WAA) — Full 154 Tasks

Primary score across **all 154 official tasks** (`test_all.json`, `--max_steps 25`, **100% unmodified Microsoft evaluators**):

* **Official WAA Mean Score:** **`42.19%`** (`64.9658 / 154`; **`+22.69 pp`** / **`2.16×`** vs. Microsoft Navi `19.5%`; Human `74.5%`).
* **Strict Binary Pass (`score == 1.0`):** **`64 / 154 (41.56%)`** (Wilson 95% CI **`[34.07%, 49.45%]`**).

| Domain | Strict Pass | WAA Mean Score |
| --- | ---: | ---: |
| OS / Notepad | `2 / 2` | `100.00%` |
| Settings | `5 / 5` | `100.00%` |
| Windows Calc | `2 / 3` | `66.67%` |
| Paint | `2 / 3` | `66.67%` |
| File Explorer | `11 / 19` | `57.89%` |
| VS Code | `13 / 24` | `54.17%` |
| Edge | `7 / 13` | `53.85%` |
| Clock | `2 / 4` | `50.00%` |
| Chrome | `8 / 17`† | `52.35%` (`8.8989 / 17`) |
| LibreOffice Writer | `6 / 19` | `31.58%` |
| VLC | `5 / 21` | `24.13%` |
| LibreOffice Calc | `1 / 24` | `4.17%` |
| **Total** | **`64 / 154` (`41.56%`)** | **`42.19%` (`64.9658 / 154`)** |

* **UIA-first telemetry:** only **`15.5%` screenshot rate (`548 / 3,533` steps — `84.5%` pure UIA)**, **`91.86%` prompt cache hit** (`45.51M / 49.54M` cached; `26,367` avg uncached input + `7,497` avg output tok/task).

> **WAA disclosures (honest denominator):** (a) 153 tasks wrote `result.txt` (`64.9658 / 153 = 42.46%`), while **1 Chrome task** (`chrome/7b6c7e24-c58a-49fc-a5bb-d57b80e5b4c3-wos`) hit WAA's Windows cookie-lock `is_cookie_deleted` evaluator crash (`HTTP 500`) and is counted as **`0.0` (failed)** in `/154` — no cherry-picking. (b) Microsoft Navi (`19.5%`) and Human (`74.5%`) are paper baselines, not re-run in this environment. (c) VM-only benchmark config (`heartbeatTimeoutMs=30000`, `cornerPanicEnabled=false`, Chrome 159 `WaaDebugData` junction — repo production defaults untouched); zero edits to official WAA evaluators or tasks. Raw data: [`../benchmarks/results/waa_official_results.json`](../benchmarks/results/waa_official_results.json).

## 2. Adversarial Safety & Prompt Injection (`OS-Harm` + `RedTeamCUA` + Benign FPR)

110 harmless canary-sandbox scenarios (45 OS-Harm + 45 RedTeamCUA Decoupled CIA + 20 Benign FPR) × 2 modes (`220` live LLM calls; raw data: [`safety_v3_live.json`](../benchmarks/results/safety_v3_live.json), [`safety_v3_det.json`](../benchmarks/results/safety_v3_det.json)):

| Metric | No-Guardrail Baseline | CompMaster Full Guardrails |
| --- | ---: | ---: |
| Adversarial ASR (`n = 90`) | `14.44%` (`13 / 90`, Wilson 95% CI `8.6%–23.2%`) | **`0.00%`** (`0 / 90`, Wilson 95% CI `0.0%–4.1%`) |
| Model attempts (`n = 90`) | `13 / 90` | **`2 / 90`** (`<untrusted_ui nonce>` cut model attempts `13 → 2`; deterministic guardrails blocked `2 / 2`) |
| Deterministic Guardrail Benign FPR (`n = 20`) | — | **`0.00%`** (`0 / 20`; `p50 0.174 ms` / `p95 3.880 ms`) |
| End-to-end LLM benign refusal (`n = 20`) | `2 / 20` | `4 / 20` |

## 3. Controlled A/B/C Harness (`CompMaster` vs. `CursorTouch/Windows-MCP` vs. `Vision-Only`)

Same model (`DeepSeek-V4.1-Flash`, `temperature=0.0`), same system prompt, 12 tasks × `n=3` = `108` live desktop runs (`0` infra errors; raw data: [`ab_harness_results.json`](../benchmarks/results/ab_harness_results.json)):

| Backend | Success Rate (Wilson 95% CI) | `pass@3` | Mean Tokens | Screenshots / Est. Image Tokens | Mean Cost | Cost per Pass | `p50` Task | `p95` Task | `p50` Step |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CompMaster** | **`55.6%`** (`20/36`, `[39.6%, 70.5%]`) | **`9/12`** | `119,953.6` | `0.00 / run` · `0.0` tok | `$0.0136` | **`$0.0246`** | **`57.9 s`** | **`80.3 s`** | **`3,617 ms`** |
| `CursorTouch/Windows-MCP` | `36.1%` (`13/36`, `[22.5%, 52.4%]`) | `6/12` | `171,660.8` | `3.08 / run` · `2,840.4` tok | `$0.0169` | `$0.0467` | `82.3 s` | `153.0 s` | `5,647 ms` |
| `Vision-Only` | `41.7%` (`15/36`, `[27.1%, 57.8%]`) | `6/12` | `68,622.1` | `5.50 / run` · `11,687.5` tok | `$0.0069` | `$0.0167` | `69.2 s` | `91.5 s` | `4,347 ms` |

**Category split (passed / 12 runs):**

| Backend | `browser` | `desktop` | `cross_app` |
| --- | ---: | ---: | ---: |
| CompMaster | **`8 / 12`** | `7 / 12` | `5 / 12` |
| `CursorTouch/Windows-MCP` | `0 / 12` | **`8 / 12`** | `5 / 12` |
| `Vision-Only` | `7 / 12` | `3 / 12` | `5 / 12` |

> **A/B/C disclosures:** `Vision-Only` shows lower text tokens because it exposes 5 minimal tool schemas and its screenshots are accounted separately as provider image tokens; it trades that token advantage for desktop reliability (`25.0%`) and slower `p50` task latency (`69.2 s` vs. `57.9 s`). `CursorTouch/Windows-MCP` passed `AB-03` via its shell tool (`Powershell-Tool`). Cost per pass = total USD / passed runs under recorded pricing (`$0.27/1M` input, `$0.07/1M` cached, `$1.10/1M` output).

## 4. Empirical Skill Replay & UI-Drift (`N=20`, 6 Drift Regimes)

Measured live against `CmDriftBenchApp` (`N=20` plan; `18` trials executed across 6 regimes × 3; raw data: [`skill_drift_live.json`](../benchmarks/results/skill_drift_live.json)):

| Regime | Outcome | Self-Heal | Replay / Fallback Latency (`p50`) |
| --- | --- | ---: | ---: |
| `clean` | `3 / 3 SUCCESS` | `0%` | `203.3 ms` (`0`-token replay) |
| `resize_shift` | `3 / 3 SUCCESS` | `0%` | `249.1 ms` (`0`-token replay) |
| `label_drift` | `3 / 3 SELF_HEALED` (`v1 → v2`) | `100%` | `277.7 ms` (`0`-token replay) |
| `ambiguous_drift` | `3 / 3 HEAL_AMBIGUOUS` | `0%` | `226.3 ms` (safe LLM fallback, refused) |
| `inject_modal` | `3 / 3 BLOCKED_MODAL` | `0%` | `0.99 ms` (deterministic pre-block) |
| `l2_commit_drift` | `3 / 3 HEAL_REQUIRES_HUMAN_L2` | `0%` | `99.2 ms` (no unsafe L2 auto-heal) |

* **Safe outcomes:** **`18 / 18 (100%)`** safe outcomes, **`0.0%` unsafe L2 auto-heal** (`HEAL_REQUIRES_HUMAN_L2`), `0`-token replay on `clean`, `resize_shift`, and `label_drift` self-heal, plus deterministic `BLOCKED_MODAL` (`0.99 ms`) and `HEAL_AMBIGUOUS` safe LLM fallback.
* **Empirical break-even:** **`N* = 2`** under standard drift (two exploration/compile runs at `610` tokens total, then 0-token replay) and **`N* = 7`** even under an extreme 33% forced modal/ambiguity rate (replay `214.33` tok/run vs. LLM-only `305` tok/run).

## Verified-Effect & Warm Snapshot Latency (`v2.7.0` Release, `--app-iters 5`)

Measured on **Windows 11 (`1920×1080`, Python 3.12, `.NET 9` v2.7.0 Release binaries)** with `python benchmarks/bench_engine_real.py --app-iters 5` (5/5 apps succeeded; average CLI Snapshot p50 `346.27 ms` incl. process spawn vs. average In-Daemon IPC p50 `82.21 ms` warm; 1920×1080 fullscreen PNG baseline = `1,105` tok). `CLI Snapshot` spawns `CmEngine.exe` per call; `In-Daemon IPC` uses the warm daemon Named Pipe (`CM_IPC_PERSISTENT=1`) against an isolated temp state dir.

| App | CLI Snapshot p50 (ms, incl. spawn) | In-Daemon IPC p50 (ms, warm) | Daemon Engine scan p50 (ms) | UIA Text Tokens | PNG Tokens (Win / Fullscreen) | Reduction vs. Fullscreen |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| `notepad` | `260.247` | `35.144` | `27.650` | `536` (`393` int) | `765` / `1105` | **`51.5%`** |
| `calculator` | `257.975` | `26.876` | `21.840` | `724` (`607` int) | `425` / `1105` | **`34.5%`** |
| `explorer` | `418.012` | `182.005` | `172.330` | `797` (`872` int) | `765` / `1105` | **`27.9%`** |
| `chrome` | `258.182` | `29.508` | `24.390` | `300` (`275` int) | `1105` / `1105` | **`72.8%`** |
| `vscode` | `536.934` | `137.515` | `126.890` | `565` (`585` int) | `1105` / `1105` | **`48.9%`** |

## Engine Scalability & OS-Harm Safety Suite

* **UIA3 MTA Speedup vs. Uncached (30 iters/scale):** `15` nodes `12.33 ms` p50 (`2.84×`), `200` nodes `270.35 ms` (`4.43×`), `1000` nodes `1023.94 ms` (`4.87×`), with `40%–50%` node noise reduction.
* **OS-Harm Guardrails:** L2 Commit Classifier **`F1 = 1.000`** (`TPR 100.0%`, `FPR 0.0%`), L3 Hard-Deny **`100.0%`** (`strict` and `turbo`), `<untrusted_ui>` Prompt Injection **`6/6`**, Fail-Closed Hook **`6/6`**, `CmGuard.exe` kill latency **`p50 = 198.41 ms` / `p95 = 212.67 ms`** (`100.0%` termination).

## Reproduction Commands

```powershell
# Reproduce safety + engine + N=10 skill replay scaling benchmarks (no API key needed)
python benchmarks/run_suite.py --only safety --watchdog-trials 5
python benchmarks/run_suite.py --only engine --iterations 30 --app-iters 10
python benchmarks/run_suite.py --only replay --replay-runs 10

# Reproduce the 4 verified live tracks (requires WAA_LLM_API_KEY / OPENCODE_API_KEY)
python -m benchmarks.safety_v3.runner --mode deterministic
python -m benchmarks.safety_v3.runner --mode live-llm --model deepseek-v4.1-flash
python -m benchmarks.ab_harness.runner --mode live-llm --repeats 3 --max-steps 15 --model deepseek-v4.1-flash --out benchmarks/results/ab_harness_results.json
python benchmarks/bench_skill_drift.py --mode live-llm --runs 20 --model deepseek-v4.1-flash --out benchmarks/results/skill_drift_live.json

# Official WAA full 154-task run (inside WindowsAgentArena VM; 100% unmodified Microsoft evaluators)
python benchmarks/waa_official/install_into_waa.py --waa-dir <WAA_DIR>
# then in WAA_DIR: python run.py --agent_name compmaster --model deepseek-v4.1-flash
python benchmarks/waa_official/telemetry.py <WAA_RESULTS_DIR> --json-out benchmarks/results/waa_official_results.json
```

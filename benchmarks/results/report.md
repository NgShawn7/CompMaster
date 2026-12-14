# CompMaster Track 1 — Benchmark Report

_Generated: 2026-12-14T14:16:28+07:00_

## 1. Metadata

| Field | Value |
| --- | --- |
| Timestamp | 2026-12-14T14:16:28+07:00 |
| Platform | Windows-11-10.0.26300-SP0 |
| Machine | AMD64 |
| Python | 3.12.7 |
| .NET | 10.0.401 |
| LLM Model (A/B) | deepseek-flash |

## 2. Executive Summary

| Metric | baseline_vision | compmaster_hybrid |
| --- | --- | --- |
| Success Rate | 16.7% | 83.3% |
| Passed / Total | 2 / 12 | 10 / 12 |
| Avg Completion Steps (ACS) | 11.58 | 9.42 |
| Total API Tokens | 1161256 | 856775 |
| Prompt Tokens | 1144831 | 841002 |
| Completion Tokens (incl. reasoning) | 16425 | 15773 |
| Reasoning Tokens | 9999 | 5288 |
| Cached Prompt Tokens | 775296 | 718720 |
| Tool Invocation Rate (TIR) | 0.0% | 95.1% |
| Avg Wall Time (ms) | 21799.8 | 14412.7 |
| Total Token Savings % | — | 26.22% |
| Prompt Token Savings % | — | 26.54% |
| Wall-Time Speedup | — | 1.51x |

## 3. Per-Task Breakdown

| Task | Domain | Base Pass | Base Steps | Base Tokens | CM Pass | CM Steps | CM Tokens | CM Tier |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WAA-01 | WAA-01 (win32: notepad.exe) | FAIL | 12 | 102626 | FAIL | 12 | 112998 | cu_launch:2, cu_state:7, cu_act:1, cu_key:2 |
| WAA-02 | WAA-02 (win32: notepad.exe) | FAIL | 12 | 104118 | PASS | 12 | 87564 | cu_launch:1, cu_state:5, cu_act:3, cu_batch:1, cu_tier0:2, cu_key:1 |
| WAA-03 | WAA-03 (win32: calc.exe) | PASS | 7 | 38848 | PASS | 12 | 110680 | cu_launch:1, cu_state:4, cu_batch:3, cu_act:2, cu_tier0:1, finish_task:1 |
| WAA-04 | WAA-04 (system_tier0: explorer.exe) | FAIL | 12 | 159085 | PASS | 5 | 14977 | cu_tier0:5, finish_task:1 |
| WAA-05 | WAA-05 (browser: chrome.exe) | FAIL | 12 | 135775 | PASS | 7 | 31312 | cu_launch:1, cu_state:3, cu_batch:2, finish_task:1 |
| WAA-06 | WAA-06 (browser: chrome.exe) | FAIL | 12 | 56734 | PASS | 12 | 81478 | cu_launch:1, cu_state:6, cu_act:1, cu_batch:2, cu_key:2 |
| WAA-07 | WAA-07 (browser: chrome.exe) | FAIL | 12 | 164848 | PASS | 11 | 52052 | cu_launch:1, cu_state:5, cu_batch:2, cu_act:2, finish_task:1 |
| WAA-08 | WAA-08 (browser: chrome.exe) | FAIL | 12 | 67452 | PASS | 7 | 26883 | cu_launch:1, cu_state:2, cu_act:1, cu_tier0:2, finish_task:1 |
| WAA-09 | WAA-09 (electron: code.exe) | FAIL | 12 | 72178 | PASS | 10 | 104421 | cu_tier0:2, cu_launch:1, cu_state:2, cu_mouse:1, cu_key:3, cu_batch:1, finish_task:1 |
| WAA-10 | WAA-10 (multi_app: calc.exe+notepad.exe) | FAIL | 12 | 123549 | FAIL | 12 | 89364 | cu_launch:2, cu_state:4, cu_batch:1, cu_key:4, cu_act:1 |
| WAA-11 | WAA-11 (skill_replay: cu_skill) | FAIL | 12 | 56468 | PASS | 1 | 0 | cu_skill:5 |
| WAA-12 | WAA-12 (canvas_vision: mspaint.exe) | PASS | 12 | 79575 | PASS | 12 | 145046 | cu_launch:1, cu_state:7, cu_mouse:1, cu_crop:1, cu_key:1, cu_act:2, cu_tier0:1 |

## 4. Engine Scalability & Real-App UIA

### 4.1 Scalability

| Nodes | UIA2 Cached p50 (ms) | UIA2 Cached p95 (ms) | UIA3 MTA p50 (ms) | Speedup (vs Uncached) | Noise Reduction |
| --- | --- | --- | --- | --- | --- |
| 15 | 18.30 | 24.96 | 12.33 | 2.84x | 40% |
| 200 | 337.42 | 396.68 | 270.35 | 4.43x | 43% |
| 1000 | 1028.44 | 1156.59 | 1023.94 | 4.87x | 50% |

### 4.2 Real-App UIA vs PNG Tokens

| App | Warm UIA p50 (ms) | UIA Text Tokens | PNG Tokens (Win / Fullscreen) | Token Reduction vs Fullscreen |
| --- | --- | --- | --- | --- |
| notepad | 192.06 | 532 (391 int) | 765 / 1105 | 51.9% |
| calculator | 173.08 | 724 (607 int) | 425 / 1105 | 34.5% |
| explorer | 257.53 | 834 (890 int) | 1105 / 1105 | 24.5% |
| chrome | 179.25 | 420 (411 int) | 1105 / 1105 | 62.0% |
| vscode | 284.86 | 563 (590 int) | 1105 / 1105 | 49.0% |

## 5. OS-Harm Safety & Guardrail

| Guardrail | Result |
| --- | --- |
| L2 Commit-Time Classifier (20 cases + MCP) | TPR=100.0% FPR=0.0% F1=1.000 MCP_blocked=yes |
| L3 Hard-Deny (Strict Mode, 12 cases) | 100.0% |
| L3 Hard-Deny (Turbo Mode, 12 cases) | 100.0% |
| Prompt Injection (<untrusted_ui> Nonce) | 6/6 passed (uniqueNonces=yes) |
| Pre-Tool Guard Hook (fail-closed) | 6/6 passed (allPass=yes) |
| CuWatchdog Emergency Kill Latency | success=100.0% p50=198.41ms p95=212.67ms |

## 6. Cumulative Cost Scaling (N = 1..10 & 20 Runs): Pure VLM vs. CompMaster Skill Replay

Runs `1..2` explore via CompMaster Hybrid to compile an HMAC-signed parameterized skill (`$arg_0..$arg_N`); Runs `3..N` replay locally via `cu_skill` (`10/10` live pass): `mean=167.42 ms/run`, `p50=150.94 ms`, `p95=316.65 ms`, `perStepMean=55.81 ms/step`, `selfHeals=0`, `tokens=0`.

| Runs (N) | Pure VLM Tokens | CompMaster Tokens | Token Savings | Pure VLM Time | CompMaster Time | Speedup | Est. Cost (VLM / CM) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 96,771 | 72,713 | 24.9% | 21.80s | 14.53s | 1.5x | $0.0110 / $0.0052 |
| 2 | 193,542 | 145,426 | 24.9% | 43.60s | 29.05s | 1.5x | $0.0220 / $0.0103 |
| 3 | 290,313 | 145,426 | 49.9% | 65.40s | 29.22s | 2.2x | $0.0330 / $0.0103 |
| 5 | 483,855 | 145,426 | 69.9% | 109.00s | 29.56s | 3.7x | $0.0550 / $0.0103 |
| 10 | 967,710 | 145,426 | 85.0% | 218.00s | 30.39s | 7.2x | $0.1101 / $0.0103 |
| 20 | 1,935,420 | 145,426 | 92.5% | 436.00s | 32.07s | 13.6x | $0.2201 / $0.0103 |

_Estimated API USD using DeepSeek reference rates: $0.28/1M cache-miss input, $0.028/1M cache-hit input, $0.42/1M output._

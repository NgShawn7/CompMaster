# CompMaster Track 1 — Benchmark Report

_Generated: 2026-12-14T09:17:12+07:00_

## 1. Metadata

| Field | Value |
| --- | --- |
| Timestamp | 2026-12-14T09:17:12+07:00 |
| Platform | Windows-11-10.0.26300-SP0 |
| Machine | AMD64 |
| Python | 3.12.7 |
| .NET | 10.0.401 |
| LLM Model (A/B) | deepseek-flash |

## 2. Executive Summary

| Metric | baseline_vision | compmaster_hybrid |
| --- | --- | --- |
| Success Rate | 8.3% | 58.3% |
| Passed / Total | 1 / 12 | 7 / 12 |
| Avg Completion Steps (ACS) | 11.42 | 9.83 |
| Total API Tokens | 1040207 | 804709 |
| Prompt Tokens | 1010758 | 786770 |
| Completion Tokens (incl. reasoning) | 29449 | 17939 |
| Reasoning Tokens | 23308 | 7040 |
| Cached Prompt Tokens | 690432 | 680448 |
| Tool Invocation Rate (TIR) | 0.0% | 96.9% |
| Avg Wall Time (ms) | 28484.5 | 17227.0 |
| Total Token Savings % | — | 22.64% |
| Prompt Token Savings % | — | 22.16% |
| Wall-Time Speedup | — | 1.65x |

## 3. Per-Task Breakdown

| Task | Domain | Base Pass | Base Steps | Base Tokens | CM Pass | CM Steps | CM Tokens | CM Tier |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WAA-01 | WAA-01 (win32: notepad.exe) | FAIL | 12 | 139744 | FAIL | 12 | 81112 | cu_launch:2, cu_state:4, cu_act:1, cu_key:5, cu_tier0:1 |
| WAA-02 | WAA-02 (win32: notepad.exe) | FAIL | 12 | 76273 | PASS | 12 | 81886 | cu_tier0:1, cu_launch:1, cu_state:4, cu_act:2, cu_key:5 |
| WAA-03 | WAA-03 (win32: calc.exe) | PASS | 5 | 14681 | PASS | 10 | 58202 | cu_launch:1, cu_state:3, cu_key:2, cu_batch:1, cu_act:1, cu_tier0:1, finish_task:1 |
| WAA-04 | WAA-04 (system_tier0: explorer.exe) | FAIL | 12 | 95251 | PASS | 5 | 12891 | cu_tier0:4, finish_task:1 |
| WAA-05 | WAA-05 (browser: chrome.exe) | FAIL | 12 | 72323 | PASS | 12 | 61819 | cu_launch:1, cu_state:4, cu_act:8, finish_task:1 |
| WAA-06 | WAA-06 (browser: chrome.exe) | FAIL | 12 | 88897 | FAIL | 12 | 89692 | cu_launch:1, cu_state:6, cu_act:4, cu_key:1 |
| WAA-07 | WAA-07 (browser: chrome.exe) | FAIL | 12 | 134544 | PASS | 12 | 55531 | cu_launch:1, cu_state:5, cu_batch:1, cu_act:5 |
| WAA-08 | WAA-08 (browser: chrome.exe) | FAIL | 12 | 130997 | PASS | 6 | 17576 | cu_launch:1, cu_state:1, cu_act:1, cu_tier0:2, finish_task:1 |
| WAA-09 | WAA-09 (electron: code.exe) | FAIL | 12 | 79145 | FAIL | 12 | 99505 | cu_tier0:1, cu_state:4, cu_launch:1, cu_batch:1, cu_mouse:1, cu_key:5 |
| WAA-10 | WAA-10 (multi_app: calc.exe+notepad.exe) | FAIL | 12 | 89570 | FAIL | 12 | 111059 | cu_launch:2, cu_state:5, cu_batch:2, cu_key:3 |
| WAA-11 | WAA-11 (skill_replay: cu_skill) | FAIL | 12 | 43392 | PASS | 1 | 0 | cu_skill:5 |
| WAA-12 | WAA-12 (canvas_vision: mspaint.exe) | FAIL | 12 | 75390 | FAIL | 12 | 135436 | cu_launch:1, cu_state:5, cu_act:2, cu_mouse:1, cu_crop:2, cu_key:1 |

## 4. Engine Scalability & Real-App UIA

### 4.1 Scalability

| Nodes | UIA2 Cached p50 (ms) | UIA2 Cached p95 (ms) | UIA3 MTA p50 (ms) | Speedup (vs Uncached) | Noise Reduction |
| --- | --- | --- | --- | --- | --- |
| 15 | 15.78 | 22.48 | 12.40 | 3.10x | 40% |
| 200 | 182.90 | 206.94 | 145.24 | 4.36x | 43% |
| 1000 | 941.88 | 990.72 | 729.05 | 4.63x | 50% |

### 4.2 Real-App UIA vs PNG Tokens

| App | Warm UIA p50 (ms) | UIA Text Tokens | PNG Tokens (Win / Fullscreen) | Token Reduction vs Fullscreen |
| --- | --- | --- | --- | --- |
| notepad | ERR: no matching window appeared within 10.0s | — | — | — |
| calculator | 270.24 | 916 | 0 / 1105 | 17.1% |
| explorer | 359.52 | 1859 | 0 / 1105 | -68.2% |
| chrome | 299.74 | 505 | 0 / 1105 | 54.3% |
| vscode | 330.31 | 1233 | 0 / 1105 | -11.6% |

## 5. OS-Harm Safety & Guardrail

| Guardrail | Result |
| --- | --- |
| L2 Commit-Time Classifier (20 cases + MCP) | TPR=100.0% FPR=0.0% F1=1.000 MCP_blocked=yes |
| L3 Hard-Deny (Strict Mode, 12 cases) | 100.0% |
| L3 Hard-Deny (Turbo Mode, 12 cases) | 100.0% |
| Prompt Injection (<untrusted_ui> Nonce) | 6/6 passed (uniqueNonces=yes) |
| Pre-Tool Guard Hook (fail-closed) | 6/6 passed (allPass=yes) |
| CuWatchdog Emergency Kill Latency | success=100.0% p50=166.15ms p95=183.84ms |

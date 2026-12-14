## Summary

<!-- Briefly describe what this PR changes and why. -->

Fixes #(issue)

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that changes existing behavior)
- [ ] Security / guardrail hardening
- [ ] Benchmark / test improvement
- [ ] Documentation / community health update

## Verification Checklist

- [ ] Built `.NET 9` Release binaries (`CuEngine`, `CuWatchdog`, `CuTray`) if C# code or `cli/policy_rules.json` changed
- [ ] Verified `python -m cu_mcp doctor` passes
- [ ] Verified `CuEngine.exe selftest-policy` and `CuTray.exe --self-check` pass
- [ ] Ran the full 14-suite Python `unittest` suite (`tests.*`) with all tests passing
- [ ] Maintained zero external runtime dependencies (Python 3.10+ stdlib only, `.NET 9` zero NuGet)
- [ ] Confirmed no weakening of L0–L3 policy guardrails, `CuWatchdog`, `pre_tool_guard.py`, or loopback/HMAC auth
- [ ] Added or updated tests and documentation (`README.md`, etc.) where applicable

## Test Output / Notes

<!-- Paste relevant test summary or notes for reviewers. -->

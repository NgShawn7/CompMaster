# Release Checklist

Mandatory checklist before creating or pushing any `v*` tag or publishing a GitHub Release. The Windows CI & Release workflow triggers on `tags: ["v*"]`; do not tag until every gate below passes.

## 1. Version and Changelog Sync

- Bump the version consistently in all user-facing release manifests and confirm the exact same string:
  - `pyproject.toml` (`project.version`; keep console scripts `cm-mcp = "cm_mcp.cli:main"` and `cm = "cm_mcp._cli.cm:main"`).
  - `plugin.json` (`version`).
  - `README.md` (release badge, download archive names, documentation links/version references).
  - `CHANGELOG.md` (add a new `## [vX.Y.Z](...) — YYYY-MM-DD` section at the top with highlights).
  - Also sync `cm_mcp/__init__.py` (`__version__`) and `browser-extension/manifest.json` (enforced by `test_version_parity_across_all_manifests`).
- Release archives are named from `plugin.json`: `compmaster-vX.Y.Z.zip` (Antigravity Plugin) and `compmaster-mcp-vX.Y.Z.zip` (Standalone Universal MCP).

## 2. Updater Signing Key and GitHub Secret

- Generate an Ed25519 keypair offline with `python scripts/sign_release.py --keygen`. Store the private seed (`private_key_hex`, 64 hex characters) outside the repository (password manager / secure offline backup). Never commit it.
- Embed the public key (`public_key_hex`, 64 hex characters) into `UPDATER_SIGNING_PUBKEY_HEX` in `cm_mcp/updater.py`. An empty or malformed key fails closed and self-update verification will reject every release.
- Configure the GitHub repository Secret `UPDATER_SIGNING_KEY` with the private seed hex. The release job uses `scripts/sign_release.py --sign dist/SHA256SUMS.txt` to publish `dist/SHA256SUMS.txt.sig` alongside the archives.
- Do not introduce any environment-variable, config-file, or command-line bypass for Ed25519 verification of release checksums; verification must trust only the embedded `UPDATER_SIGNING_PUBKEY_HEX`.
- Local dry run before tagging:
  ```powershell
  $env:UPDATER_SIGNING_KEY = "<private-seed-hex>"
  python scripts/sign_release.py --sign dist/SHA256SUMS.txt
  python scripts/sign_release.py --verify dist/SHA256SUMS.txt dist/SHA256SUMS.txt.sig --key <public-key-hex>
  ```

## 3. Build, Lint, Typecheck and Test Gates

Run from the repository root in PowerShell (CI-equivalent):

```powershell
# Build with WpfTestBench enabled so live/self-test suites can run
dotnet build engine/CompMaster.sln -c Release -p:IncludeTestBench=true

# Native selftests (including embedded policy SHA-256 + full golden-vector parity)
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-policy
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-policy --vectors tests\fixtures\policy_golden_vectors.json
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-input-gap
.\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe selftest-app-identity
.\engine\CmTray\bin\Release\net9.0-windows\CmTray.exe --self-check
python -m cm_mcp doctor

# Lint, typecheck, full test discovery
python -m ruff check cm_mcp hooks scripts
python -m mypy cm_mcp
python -m unittest discover -s tests -p "test_*.py" -v
```

- All lint/typecheck commands must exit `0`; mypy uses the `pyproject.toml` config and scans the full single `cm_mcp` namespace.
- All unit tests must pass (including `tests/test_policy_golden_vectors.py` Python <-> `CmEngine.exe` parity; only documented headless/live skips are acceptable).
- `cm_mcp/_cli/policy_rules.json` remains the single policy source embedded into `CmEngine.exe`; after any edit, rebuild `CmEngine` and re-verify `rulesSha256` parity.

## 4. Clean Release Rebuild and WpfTestBench Exclusion

```powershell
dotnet build engine/CompMaster.sln -c Release -t:Rebuild -p:IncludeTestBench=false
$out = & .\engine\CmEngine\bin\Release\net9.0-windows\CmEngine.exe bench-phase0 2>&1
if ($LASTEXITCODE -eq 0) { throw "Release CmEngine.exe unexpectedly includes WpfTestBench (bench-phase0 succeeded)." }
if (($out | Out-String) -notmatch "Unknown subcommand") { throw "Unexpected bench-phase0 output: $out" }
```

- The solution rebuild must report `0 Warning(s), 0 Error(s)`.
- Never ship Debug binaries or Release binaries built with `IncludeTestBench=true`; `bench-phase0` must be rejected with `Unknown subcommand`.

## 5. Package and Verify Release Artifacts

```powershell
python scripts/package_plugin.py --target all --out-dir dist
Get-Content dist/SHA256SUMS.txt
```

- Both `compmaster-vX.Y.Z.zip` and `compmaster-mcp-vX.Y.Z.zip` must validate with `"ok": true`.
- Bundles expose the single `cm_mcp` namespace (`cm_mcp/_cli/policy_rules.json`, `cm_mcp/control_center/static/*`, `cm_mcp/control_center/i18n/*`, `cm_mcp/server.py`, `cm_mcp/bootstrap.py`) and must not include root legacy `cli/`, `daemon/`, or `mcp/` shims, runtime state, secrets, or `scripts/azure_waa/`.
- Verify `SHA256SUMS.txt` contains both archive digests, and (when signing locally) that `SHA256SUMS.txt.sig` verifies against the embedded public key.

## 6. Clean Git and Benchmark Verification

- `git status --short` must contain only the intended release changes; commit them before tagging. No untracked runtime state (`.cm_state/`, `.cu_state/`, `dist/`, caches), no secrets (`.env`, `session.key`, keypairs), no `docs/local do not push github/` files, and no unrelated working-tree changes staged.
- Confirm benchmark claims are still accurate: if engine/policy/OCR/UI changes could affect measured metrics, re-run the relevant benchmark(s) and update `benchmarks/results/` + `docs/benchmarks.md` using the reproducible commands there. Never hand-edit raw benchmark JSON; if results are unchanged, record that no benchmark drift is expected.
- Confirm `UPDATER_SIGNING_PUBKEY_HEX` is populated and matches the `UPDATER_SIGNING_KEY` secret before tagging.
- Only then create and push the `vX.Y.Z` tag. After the workflow finishes, verify the GitHub Release contains both zips, `SHA256SUMS.txt`, and `SHA256SUMS.txt.sig`, then spot-check `cm-mcp update check` / signature verification on a clean install.

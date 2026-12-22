# Azure 4-VM Parallel Official WAA Orchestrator

Runs the official Microsoft **WindowsAgentArena (WAA)** 154-task suite in parallel across four Azure `Standard_E4ds_v4` VMs (4 vCPU / 32 GB RAM / 150 GB NVMe temp SSD / nested KVM each), using the verified **4/4 quota per region** on Azure for Students.

## Topology (Verified)

| Shard | Region | Resource group | VM | Notes |
| --- | --- | --- | --- | --- |
| `0` | `eastasia` | `rg-waa-lab` | `vm-ubuntu-e4dsv4` | Pre-existing VM, reused (`adminUser=azureuser`) |
| `1` | `japaneast` | `rg-waa-jp` | `vm-waa-shard1` | Created by `provision` |
| `2` | `koreacentral` | `rg-waa-kr` | `vm-waa-shard2` | Created by `provision` |
| `3` | `indonesiacentral` | `rg-waa-id` | `vm-waa-shard3` | Created by `provision` |

- Golden image: private blob `waa-images/data_v3_golden.img.zst` in the `--storage-account` (in `rg-waa-lab`).
- The SAS URL is generated at runtime with **read-only** permission and a **12-hour** expiry, passed only in a temp `0600` file, and never printed or committed.
- VMs only allow inbound **TCP/22 from the caller's public IP** via a dedicated NSG rule. WAA ports `5000`, `38451`, `8006`, `3390` are bound to loopback on the VM and never opened in Azure.
- All 4 VMs get an Azure **auto-shutdown** safety backstop 4 hours ahead, and `run` deallocates each VM in its `finally` block by default (`--auto-deallocate`, on by default).

## Files

- `provision_and_run.py` — pure Python 3.10+ stdlib CLI (`shard-tasks`, `provision`, `run`, `deallocate-all`, `cleanup`).
- `remote_worker.sh` — executed on each Ubuntu VM (installs Docker/zstd/jq if missing, verifies `/dev/kvm`, downloads/decompresses golden image to `/mnt/waa_storage/data.img`, points Docker storage at `/mnt/waa/docker`, boots `winarena`, syncs `C:\CompMaster`, starts CompMaster MCP inside Windows, runs official `run.py`, cleans up secrets/container on `EXIT`).

## Prerequisites

- `az login` completed against the subscription that holds `rg-waa-lab` + the storage account.
- `ssh` + `scp` available, and the matching SSH private key (or ssh-agent) for `azureuser`.
- A local official WAA checkout passed as `--waa-dir` (root, `client/`, or `src/win-arena-container/client/` containing `run.py` and `evaluation_examples_windows/test_all.json`). Its `run.py` is used as an overlay on the VM's `/client/run.py`, so local WAA integration patches are preserved; `install_into_waa.py` then installs the CompMaster adapter.
- Release binaries built before running:
  - `engine/CmEngine/bin/Release/net9.0-windows/CmEngine.exe`
  - `engine/CmGuard/bin/Release/net9.0-windows/CmGuard.exe`
  - `engine/CmTray/bin/Release/net9.0-windows/CmTray.exe`
- `OPENCODE_API_KEY` exported in your shell (read only by the orchestrator; never logged).

## 1. Inspect Sharding (Dry Run)

```powershell
python scripts/azure_waa/provision_and_run.py shard-tasks `
  --test-all <WAA_DIR>/evaluation_examples_windows/test_all.json `
  --shards 4 --out-dir .\shards
```

Deterministic round-robin over domain-grouped tasks, heavy domains first. Guarantees exact task count, zero duplicates, zero drops, shard counts differ by at most 1, and heavy domains (`libreoffice_calc`, `vs_code`, `vlc`, `file_explorer`, `libreoffice_writer`) are balanced across all 4 VMs.

## 2. Provision (Preview First)

```powershell
# Preview only (no Azure mutations, no network calls)
python scripts/azure_waa/provision_and_run.py provision `
  --storage-account <ACCOUNT> `
  --ssh-pubkey $HOME\.ssh\id_ed25519.pub `
  --my-ip 203.0.113.10 `
  --dry-run

# Execute
python scripts/azure_waa/provision_and_run.py provision `
  --storage-account <ACCOUNT> `
  --ssh-pubkey $HOME\.ssh\id_ed25519.pub

# If the existing VM needs its authorized key rotated:
python scripts/azure_waa/provision_and_run.py provision `
  --storage-account <ACCOUNT> `
  --ssh-pubkey $HOME\.ssh\id_ed25519.pub `
  --reset-existing-ssh
```

Does: `az account show`, verifies `rg-waa-lab` + storage account, creates `rg-waa-jp`/`rg-waa-kr`/`rg-waa-id`, creates NSGs with a single TCP/22 rule restricted to `<caller-ip>/32`, creates `Standard_E4ds_v4` Ubuntu 24.04 VMs (64 GB OS disk, SSH auth, user `azureuser`), starts `vm-ubuntu-e4dsv4`, and enables 4-hour Azure auto-shutdown on all four VMs.

## 3. Run Parallel WAA (Preview First)

```powershell
$env:OPENCODE_API_KEY = "<your key>"   # do not commit or paste into logs

# Preview only
python scripts/azure_waa/provision_and_run.py run `
  --storage-account <ACCOUNT> `
  --waa-dir <WAA_DIR> `
  --compmaster-dir . `
  --results-out .\results\waa_4vm `
  --model deepseek-v4.1-flash --max-steps 25 --shards 4 `
  --ssh-key $HOME\.ssh\id_ed25519 `
  --dry-run

# Execute
python scripts/azure_waa/provision_and_run.py run `
  --storage-account <ACCOUNT> `
  --waa-dir <WAA_DIR> `
  --compmaster-dir . `
  --results-out .\results\waa_4vm `
  --model deepseek-v4.1-flash --max-steps 25 --shards 4 `
  --ssh-key $HOME\.ssh\id_ed25519
```

Behavior:
- Generates a 12-hour read-only SAS URL; writes it only to a temporary `0600` secrets file.
- Packages CompMaster source + Release binaries into a tarball and runs each shard VM in parallel: `scp` upload → `ssh remote_worker.sh` → pull `results_shard_<i>/` via `tar | ssh`.
- Each worker's `finally` block runs `az vm deallocate ... --no-wait` when `--auto-deallocate` is on (default). Use `--no-auto-deallocate` only if you explicitly want to inspect the VMs afterward.
- Merges all shard outputs into `<results-out>/merged/`, writes `run_manifest.json`, logs per shard under `<results-out>/logs/`, and runs/prints:

```powershell
python benchmarks/waa_official/telemetry.py <results-out>\merged `
  --json-out <results-out>\waa_official_results.json `
  --md-out <results-out>\waa_official_report.md
```

Optional override if `test_all.json` is not inside `--waa-dir`: `--test-all <path>`.

## 4. Emergency Stop & Cleanup

```powershell
# Stop billing on ALL 4 VMs immediately (idempotent, --no-wait)
python scripts/azure_waa/provision_and_run.py deallocate-all
python scripts/azure_waa/provision_and_run.py deallocate-all --dry-run

# Delete the 3 temporary shard resource groups (rg-waa-jp, rg-waa-kr, rg-waa-id)
python scripts/azure_waa/provision_and_run.py cleanup --delete-shards --dry-run
python scripts/azure_waa/provision_and_run.py cleanup --delete-shards

# Also delete the storage account (leaves rg-waa-lab and vm-ubuntu-e4dsv4 intact)
python scripts/azure_waa/provision_and_run.py cleanup --delete-shards --include-storage `
  --storage-account <ACCOUNT> --dry-run
```

## Cost-Safety Notes

- `Standard_E4ds_v4` bills while allocated, even if idle. `run` deallocates each VM **as soon as its shard finishes** (default `--auto-deallocate`), and `provision` sets a 4-hour Azure auto-shutdown backstop.
- If a run fails or you press `Ctrl+C`, run `deallocate-all`; it issues non-blocking deallocates for all four VMs.
- The golden image is downloaded once per boot to `/mnt/waa_storage` (150 GB NVMe temp SSD), Docker storage is relocated to `/mnt/waa/docker`, so the 64 GB OS disk is not exhausted.
- Secrets (`OPENCODE_API_KEY`, SAS URL) are never printed/logged, are written only to a local `0600` temp file deleted immediately after `scp`, and are deleted on the VM by `remote_worker.sh`'s `EXIT` trap alongside a clean `docker stop` of `winarena`.

## Verification (No Azure Mutations)

```powershell
python -m py_compile scripts\azure_waa\provision_and_run.py
bash -n scripts/azure_waa/remote_worker.sh
python scripts\azure_waa\provision_and_run.py --help
```

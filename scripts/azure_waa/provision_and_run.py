#!/usr/bin/env python3
"""Azure 4-VM parallel orchestrator for the official WindowsAgentArena (WAA) benchmark.

Pure Python 3.10+ standard library. Designed for an Azure for Students
subscription with exactly four ``Standard_E4ds_v4`` VMs (one per region):

    shard 0  eastasia         rg-waa-lab  vm-ubuntu-e4dsv4  (pre-existing VM)
    shard 1  japaneast        rg-waa-jp   vm-waa-shard1
    shard 2  koreacentral     rg-waa-kr   vm-waa-shard2
    shard 3  indonesiacentral rg-waa-id   vm-waa-shard3

The golden WAA image stays in private Azure Blob Storage
(``waa-images/data_v3_golden.img.zst``) and is read via a short-lived,
read-only SAS URL generated at runtime and never printed or stored in git.

Safety properties:
  * ``--dry-run`` never calls ``az``, never touches SSH and never fetches SAS.
  * Azure NSGs allow ONLY TCP/22 from the caller's public IP; WAA ports
    5000 / 38451 / 8006 are never opened publicly.
  * All VMs get an Azure auto-shutdown backstop 4 hours ahead.
  * ``run`` deallocates each VM in a ``finally`` block by default
    (``--auto-deallocate`` defaults to True) so no idle VM minutes accrue.
  * Runtime secrets are passed through a local 0600 temp file, uploaded over
    SSH, removed locally right after ``scp`` and removed on the VM by
    ``remote_worker.sh``'s EXIT trap. Secrets are redacted from all logs.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import datetime as dt
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional, Sequence

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
REMOTE_WORKER_PATH = SCRIPT_DIR / "remote_worker.sh"

ADMIN_USER = "azureuser"
VM_SIZE = "Standard_E4ds_v4"
UBUNTU_IMAGE = "Ubuntu2404"
OS_DISK_GB = 64
STORAGE_CONTAINER = "waa-images"
GOLDEN_BLOB = "data_v3_golden.img.zst"
REMOTE_STAGE_DIR = "waa_run"
AUTO_SHUTDOWN_HOURS = 4
SAS_TTL_HOURS = 12
DEFAULT_MODEL = "deepseek-v4.1-flash"
DEFAULT_MAX_STEPS = 25
SSH_PORT = 22


@dataclasses.dataclass(frozen=True)
class VmSpec:
    shard: int
    name: str
    rg: str
    region: str
    existing: bool = False

    @property
    def nsg_name(self) -> str:
        return f"nsg-waa-shard{self.shard}"


VM_SPECS: tuple[VmSpec, ...] = (
    VmSpec(0, "vm-ubuntu-e4dsv4", "rg-waa-lab", "eastasia", True),
    VmSpec(1, "vm-waa-shard1", "rg-waa-jp", "japaneast", False),
    VmSpec(2, "vm-waa-shard2", "rg-waa-kr", "koreacentral", False),
    VmSpec(3, "vm-waa-shard3", "rg-waa-id", "indonesiacentral", False),
)
SHARD_RGS: tuple[str, ...] = ("rg-waa-jp", "rg-waa-kr", "rg-waa-id")

REQUIRED_RELEASE_BINARIES: tuple[str, ...] = (
    "engine/CmEngine/bin/Release/net9.0-windows/CmEngine.exe",
    "engine/CmGuard/bin/Release/net9.0-windows/CmGuard.exe",
    "engine/CmTray/bin/Release/net9.0-windows/CmTray.exe",
)

# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------

_PRINT_LOCK = threading.Lock()


def log(msg: str) -> None:
    with _PRINT_LOCK:
        print(msg, flush=True)


def tlog(shard: int, msg: str) -> None:
    with _PRINT_LOCK:
        print(f"[shard{shard}] {msg}", flush=True)


def sh_join(argv: Sequence[Any]) -> str:
    return shlex.join([str(a) for a in argv])


def redact_text(text: str, secrets: Iterable[str]) -> str:
    if not text:
        return text
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "***REDACTED***")
    return text


def require_tool(name: str) -> None:
    if shutil.which(name) is None:
        raise RuntimeError(f"Required executable not found on PATH: {name}")


def run_az(
    args: Sequence[str],
    *,
    dry_run: bool = False,
    capture: bool = False,
    check: bool = True,
    redact: Sequence[str] = (),
) -> subprocess.CompletedProcess[str]:
    """Run an Azure CLI command (or print it in dry-run mode)."""
    full = ["az", *[str(a) for a in args]]
    display = sh_join(full)
    for secret in redact:
        if secret:
            display = display.replace(secret, "<redacted>")
    if dry_run:
        log(f"[dry-run] {display}")
        return subprocess.CompletedProcess(full, 0, stdout="", stderr="")
    cp = subprocess.run(full, text=True, stdout=subprocess.PIPE if capture else None, stderr=subprocess.PIPE if capture else None)
    if check and cp.returncode != 0:
        detail = ((cp.stderr or "") + (cp.stdout or "")).strip() if capture else f"exit code {cp.returncode}"
        detail = redact_text(detail, redact)
        raise RuntimeError(f"Azure CLI failed ({display}): {detail}")
    return cp


def get_caller_ip(override: Optional[str], dry_run: bool) -> str:
    if override:
        return str(ipaddress.ip_address(override.strip()))
    if dry_run:
        return "203.0.113.10"  # documentation placeholder, no network in dry-run
    last_error: Optional[BaseException] = None
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "CompMaster-Azure-WAA/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                text = resp.read().decode("utf-8", errors="replace").strip()
            return str(ipaddress.ip_address(text))
        except Exception as exc:  # pragma: no cover - network path
            last_error = exc
    raise RuntimeError(f"Could not detect caller public IP ({last_error}); pass --my-ip <ip>")


def ip_prefix(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    return f"{addr}/{32 if addr.version == 4 else 128}"


# ---------------------------------------------------------------------------
# Shard splitting
# ---------------------------------------------------------------------------

def load_test_all(path: Path) -> dict[str, list[str]]:
    if not path.is_file():
        raise FileNotFoundError(f"test_all.json not found: {path}")
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"test_all.json must be a JSON object mapping domain -> [task_id]: {path}")
    task_map: dict[str, list[str]] = {}
    for domain, tasks in raw.items():
        if not isinstance(tasks, list):
            raise ValueError(f"Domain '{domain}' in {path} must map to a list of task ids")
        task_map[str(domain)] = [str(t) for t in tasks]
    if not any(task_map.values()):
        raise ValueError(f"test_all.json contains no tasks: {path}")
    return task_map


def split_tasks(task_map: dict[str, list[str]], n_shards: int) -> list[dict[str, list[str]]]:
    """Deterministically round-robin tasks across shards, heavy domains first.

    Sorting domains by descending size and distributing tasks globally in
    round-robin order guarantees:
      * exact partition (every task assigned exactly once, zero drops/dupes),
      * shard task counts differ by at most one,
      * each domain is spread as evenly as possible across all shards, so
        heavy domains (libreoffice_calc, vs_code, vlc, file_explorer,
        libreoffice_writer) are balanced across the 4 VMs.
    """
    if n_shards < 1:
        raise ValueError("--shards must be >= 1")
    shards: list[dict[str, list[str]]] = [{} for _ in range(n_shards)]
    domains = sorted(task_map.keys(), key=lambda d: (-len(task_map[d]), d))
    cursor = 0
    for domain in domains:
        for task_id in sorted(task_map[domain]):
            target = cursor % n_shards
            shards[target].setdefault(domain, []).append(task_id)
            cursor += 1
    # Preserve the original domain order from test_all.json in every shard.
    ordered: list[dict[str, list[str]]] = []
    original_order = list(task_map.keys())
    for shard in shards:
        ordered.append({domain: shard[domain] for domain in original_order if domain in shard})
    validate_split(task_map, ordered)
    return ordered


def validate_split(task_map: dict[str, list[str]], shards: Sequence[dict[str, list[str]]]) -> None:
    expected: list[tuple[str, str]] = [
        (domain, task_id) for domain, tasks in task_map.items() for task_id in tasks
    ]
    actual: list[tuple[str, str]] = [
        (domain, task_id)
        for shard in shards
        for domain, tasks in shard.items()
        for task_id in tasks
    ]
    if len(actual) != len(expected):
        raise ValueError(f"Shard split dropped/added tasks: input={len(expected)}, output={len(actual)}")
    if len(set(actual)) != len(actual):
        raise ValueError("Shard split produced duplicate (domain, task_id) entries")
    if sorted(actual) != sorted(expected):
        raise ValueError("Shard split content differs from input test_all.json")
    if len(set(expected)) != len(expected):
        raise ValueError("Input test_all.json contains duplicate (domain, task_id) entries")


def write_shards(
    task_map: dict[str, list[str]],
    shards: Sequence[dict[str, list[str]]],
    out_dir: Path,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_shards: list[dict[str, Any]] = []
    for idx, shard in enumerate(shards):
        path = out_dir / f"shard_{idx}.json"
        path.write_text(json.dumps(shard, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        domain_counts = {domain: len(tasks) for domain, tasks in shard.items()}
        manifest_shards.append(
            {
                "shard": idx,
                "file": path.name,
                "task_count": sum(domain_counts.values()),
                "domain_counts": domain_counts,
            }
        )
    manifest = {
        "source_domains": {domain: len(tasks) for domain, tasks in task_map.items()},
        "total_tasks": sum(len(tasks) for tasks in task_map.values()),
        "num_shards": len(shards),
        "strategy": "round-robin over domain-grouped tasks, heavy domains first",
        "shards": manifest_shards,
    }
    (out_dir / "shard_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def cmd_shard_tasks(args: argparse.Namespace) -> int:
    task_map = load_test_all(Path(args.test_all).expanduser())
    shards = split_tasks(task_map, int(args.shards))
    out_dir = Path(args.out_dir).expanduser()
    manifest = write_shards(task_map, shards, out_dir)
    total = manifest["total_tasks"]
    log(f"Wrote {len(shards)} shard files to {out_dir}")
    log(f"Total tasks: {total}; duplicates: 0; drops: 0 (validated)")
    for item in manifest["shards"]:
        log(
            f"  shard_{item['shard']}.json: {item['task_count']} tasks across "
            f"{len(item['domain_counts'])} domains"
        )
    heavy = ("libreoffice_calc", "vs_code", "vlc", "file_explorer", "libreoffice_writer")
    present_heavy = [d for d in heavy if d in task_map]
    if present_heavy:
        log("Heavy-domain distribution:")
        for domain in present_heavy:
            per_shard = [item["domain_counts"].get(domain, 0) for item in manifest["shards"]]
            log(f"  {domain}: {per_shard} (sum={sum(per_shard)})")
    return 0


# ---------------------------------------------------------------------------
# Provisioning
# ---------------------------------------------------------------------------

def ensure_nsg_and_ssh_rule(spec: VmSpec, source_prefix: str, *, dry_run: bool) -> str:
    nsg = spec.nsg_name
    run_az(
        ["network", "nsg", "create", "-g", spec.rg, "-n", nsg, "-l", spec.region, "--output", "none"],
        dry_run=dry_run,
    )
    run_az(
        [
            "network", "nsg", "rule", "create",
            "-g", spec.rg,
            "--nsg-name", nsg,
            "-n", "allow-ssh-caller",
            "--priority", "1000",
            "--direction", "Inbound",
            "--access", "Allow",
            "--protocol", "Tcp",
            "--source-address-prefixes", source_prefix,
            "--source-port-ranges", "*",
            "--destination-address-prefixes", "*",
            "--destination-port-ranges", "22",
            "--description", "SSH only from orchestrator caller IP; no WAA ports exposed",
            "--output", "none",
        ],
        dry_run=dry_run,
    )
    if dry_run:
        return nsg
    cp = run_az(
        ["network", "nsg", "show", "-g", spec.rg, "-n", nsg, "--query", "id", "-o", "tsv"],
        capture=True,
    )
    return (cp.stdout or "").strip() or nsg


def attach_nsg_to_existing_vm(spec: VmSpec, nsg_ref: str, *, dry_run: bool) -> None:
    if dry_run:
        run_az(
            [
                "network", "nic", "update",
                "-g", spec.rg,
                "--name", f"<{spec.name}-nic>",
                "--network-security-group", spec.nsg_name,
                "--output", "none",
            ],
            dry_run=True,
        )
        return
    cp = run_az(
        [
            "vm", "show", "-g", spec.rg, "-n", spec.name,
            "--query", "networkProfile.networkInterfaces[0].id", "-o", "tsv",
        ],
        capture=True,
    )
    nic_id = (cp.stdout or "").strip()
    if not nic_id:
        raise RuntimeError(f"Could not resolve NIC for existing VM {spec.name} in {spec.rg}")
    nic_name = nic_id.rsplit("/", 1)[-1]
    run_az(
        [
            "network", "nic", "update",
            "-g", spec.rg,
            "--name", nic_name,
            "--network-security-group", nsg_ref,
            "--output", "none",
        ]
    )


def cmd_provision(args: argparse.Namespace) -> int:
    dry = bool(args.dry_run)
    pubkey_path = Path(args.ssh_pubkey).expanduser()
    pubkey_text = ""
    if pubkey_path.is_file():
        pubkey_text = pubkey_path.read_text(encoding="utf-8").strip()
        if not pubkey_text and not dry:
            raise RuntimeError(f"SSH public key file is empty: {pubkey_path}")
    elif not dry:
        raise FileNotFoundError(f"SSH public key file not found: {pubkey_path}")

    if dry:
        run_az(["account", "show", "--query", "{name:name,id:id}", "-o", "json"], dry_run=True)
        run_az(["group", "show", "--name", "rg-waa-lab", "--query", "name", "-o", "tsv"], dry_run=True)
        run_az(
            [
                "storage", "account", "show",
                "--name", args.storage_account,
                "--resource-group", "rg-waa-lab",
                "--query", "name", "-o", "tsv",
            ],
            dry_run=True,
        )
    else:
        require_tool("az")
        cp = run_az(["account", "show", "--query", "{name:name,id:id}", "-o", "json"], capture=True)
        account_info = json.loads((cp.stdout or "{}").strip() or "{}")
        log(f"Azure account: {account_info.get('name', '<unknown>')} ({account_info.get('id', '<unknown>')})")
        run_az(["group", "show", "--name", "rg-waa-lab", "--query", "name", "-o", "tsv"], capture=True)
        run_az(
            [
                "storage", "account", "show",
                "--name", args.storage_account,
                "--resource-group", "rg-waa-lab",
                "--query", "name", "-o", "tsv",
            ],
            capture=True,
        )

    caller_ip = get_caller_ip(args.my_ip, dry)
    source_prefix = ip_prefix(caller_ip)
    shutdown_hhmm = (
        dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=AUTO_SHUTDOWN_HOURS)
    ).strftime("%H%M")
    log(f"Caller public IP: {caller_ip} (NSG SSH allowlist: {source_prefix})")
    log(f"Auto-shutdown backstop: {shutdown_hhmm} UTC daily (~{AUTO_SHUTDOWN_HOURS}h from now)")

    for spec in VM_SPECS:
        log(f"--- shard{spec.shard}: {spec.name} / {spec.rg} / {spec.region} ---")
        if spec.existing:
            if dry:
                run_az(
                    ["vm", "show", "-g", spec.rg, "-n", spec.name, "--query", "name", "-o", "tsv"],
                    dry_run=True,
                )
            else:
                cp = run_az(
                    ["vm", "show", "-g", spec.rg, "-n", spec.name, "--query", "name", "-o", "tsv"],
                    capture=True,
                    check=False,
                )
                if cp.returncode != 0 or not (cp.stdout or "").strip():
                    raise RuntimeError(
                        f"Existing VM not found: {spec.name} in {spec.rg}. "
                        "provision reuses vm-ubuntu-e4dsv4; create it or check az login/subscription."
                    )
        else:
            run_az(
                ["group", "create", "--name", spec.rg, "--location", spec.region, "--output", "none"],
                dry_run=dry,
            )

        nsg_ref = ensure_nsg_and_ssh_rule(spec, source_prefix, dry_run=dry)

        if spec.existing:
            attach_nsg_to_existing_vm(spec, nsg_ref, dry_run=dry)
            run_az(["vm", "start", "-g", spec.rg, "-n", spec.name, "--output", "none"], dry_run=dry)
            if args.reset_existing_ssh:
                key_value = pubkey_text or "<ssh-pubkey>"
                run_az(
                    [
                        "vm", "user", "update",
                        "-g", spec.rg,
                        "-n", spec.name,
                        "-u", ADMIN_USER,
                        "--ssh-key-value", key_value,
                    ],
                    dry_run=dry,
                    redact=[pubkey_text] if pubkey_text else [],
                )
        else:
            run_az(
                [
                    "vm", "create",
                    "-g", spec.rg,
                    "-n", spec.name,
                    "-l", spec.region,
                    "--image", UBUNTU_IMAGE,
                    "--size", VM_SIZE,
                    "--admin-username", ADMIN_USER,
                    "--authentication-type", "ssh",
                    "--ssh-key-values", str(pubkey_path) if pubkey_path.is_file() else "<ssh-pubkey>",
                    "--os-disk-size-gb", str(OS_DISK_GB),
                    "--nsg", nsg_ref,
                    "--public-ip-sku", "Standard",
                    "--output", "none",
                ],
                dry_run=dry,
            )
            if dry:
                run_az(
                    ["vm", "show", "-d", "-g", spec.rg, "-n", spec.name, "--query", "publicIps", "-o", "tsv"],
                    dry_run=True,
                )
            else:
                ip_cp = run_az(
                    ["vm", "show", "-d", "-g", spec.rg, "-n", spec.name, "--query", "publicIps", "-o", "tsv"],
                    capture=True,
                )
                log(f"Created {spec.name} at public IP {(ip_cp.stdout or '').strip()}")

        run_az(
            [
                "vm", "auto-shutdown",
                "-g", spec.rg,
                "-n", spec.name,
                "--time", shutdown_hhmm,
                "--output", "none",
            ],
            dry_run=dry,
        )

    log(
        "Provisioning complete. Inbound exposure is limited to TCP/22 from the caller IP; "
        "WAA ports 5000/38451/8006 stay closed at the Azure NSG."
    )
    return 0


# ---------------------------------------------------------------------------
# Deallocate & cleanup
# ---------------------------------------------------------------------------

def deallocate_one(
    spec: VmSpec,
    *,
    dry_run: bool,
    log_fn: Callable[[str], None] = log,
) -> bool:
    if dry_run:
        log(f"[dry-run] az vm deallocate -g {spec.rg} -n {spec.name} --no-wait")
        return True
    cp = run_az(["vm", "deallocate", "-g", spec.rg, "-n", spec.name, "--no-wait"], check=False)
    if cp.returncode != 0:
        log_fn(f"WARNING: deallocate failed for {spec.name} ({spec.rg}) exit={cp.returncode}")
        return False
    log_fn(f"Deallocate requested: {spec.name} ({spec.rg})")
    return True


def cmd_deallocate_all(args: argparse.Namespace) -> int:
    dry = bool(args.dry_run)
    if not dry:
        require_tool("az")
    log("Stopping/deallocating all 4 WAA shard VMs (billing stops once deallocated)...")
    failures = 0
    for spec in VM_SPECS:
        if not deallocate_one(spec, dry_run=dry):
            failures += 1
    if failures:
        log(f"Deallocate finished with {failures} warning(s); verify in Azure portal if needed.")
    else:
        log("All 4 VM deallocate requests issued.")
    return 1 if failures else 0


def cmd_cleanup(args: argparse.Namespace) -> int:
    dry = bool(args.dry_run)
    if not dry:
        require_tool("az")
    failures = 0
    if args.delete_shards:
        for rg in SHARD_RGS:
            if dry:
                run_az(
                    ["group", "delete", "--name", rg, "--yes", "--no-wait", "--output", "none"],
                    dry_run=True,
                )
                continue
            cp = run_az(
                ["group", "delete", "--name", rg, "--yes", "--no-wait", "--output", "none"],
                check=False,
            )
            if cp.returncode != 0:
                failures += 1
                log(f"WARNING: could not delete resource group {rg} (it may already be deleted).")
        if not dry:
            log("Requested deletion of temporary shard resource groups: rg-waa-jp, rg-waa-kr, rg-waa-id.")
    else:
        log("No resource groups deleted (pass --delete-shards to delete rg-waa-jp, rg-waa-kr, rg-waa-id).")

    if args.include_storage:
        if not args.storage_account:
            raise RuntimeError("--include-storage requires --storage-account <acct>")
        if dry:
            run_az(
                [
                    "storage", "account", "delete",
                    "--name", args.storage_account,
                    "--resource-group", "rg-waa-lab",
                    "--yes",
                    "--output", "none",
                ],
                dry_run=True,
            )
        else:
            cp = run_az(
                [
                    "storage", "account", "delete",
                    "--name", args.storage_account,
                    "--resource-group", "rg-waa-lab",
                    "--yes",
                    "--output", "none",
                ],
                check=False,
            )
            if cp.returncode != 0:
                failures += 1
                log(f"WARNING: could not delete storage account {args.storage_account}.")
            else:
                log(f"Requested deletion of storage account {args.storage_account} in rg-waa-lab.")
    log("rg-waa-lab (and its VM vm-ubuntu-e4dsv4) are preserved by cleanup; use deallocate-all to stop billing.")
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# CompMaster bundle / WAA resolution helpers
# ---------------------------------------------------------------------------

_EXCLUDED_DIR_NAMES = frozenset(
    {
        ".git",
        ".cm_state",
        ".cu_state",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "promo-video",
        "obj",
        ".mypy_cache",
    }
)
_EXCLUDED_REL_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("benchmarks", "results"),
    ("docs", "local do not push github"),
)
_SENSITIVE_FILE_NAMES = frozenset(
    {
        ".env",
        "session.key",
        "mcp_http.token",
        "control_center.json",
        "id_rsa",
        "id_ed25519",
    }
)


def _iter_repo_files(repo_dir: Path) -> Iterator[tuple[Path, str]]:
    repo_dir = repo_dir.resolve()
    for root, dirs, files in os.walk(repo_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        rel_root = root_path.relative_to(repo_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            full = root_path / d
            rel = rel_root / d
            if d in _EXCLUDED_DIR_NAMES:
                continue
            if rel.parts[:2] in _EXCLUDED_REL_PREFIXES:
                continue
            if full.is_symlink():
                continue
            # Exclude Debug engine outputs; keep Release binaries.
            if len(rel.parts) >= 4 and rel.parts[0] == "engine" and rel.parts[2] == "bin" and rel.parts[3] == "Debug":
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fname in sorted(files):
            full = root_path / fname
            if full.is_symlink() or not full.is_file():
                continue
            lower = fname.lower()
            if lower in _SENSITIVE_FILE_NAMES or lower.startswith(".env"):
                continue
            if lower.endswith((".pyc", ".pyo", ".key")):
                continue
            rel_path = (rel_root / fname).as_posix()
            yield full, rel_path


def inspect_compmaster_bundle(repo_dir: Path) -> dict[str, Any]:
    files = 0
    total_bytes = 0
    for path, _rel in _iter_repo_files(repo_dir):
        files += 1
        try:
            total_bytes += path.stat().st_size
        except OSError:
            pass
    missing = [rel for rel in REQUIRED_RELEASE_BINARIES if not (repo_dir / rel).is_file()]
    return {"files": files, "bytes": total_bytes, "missing_binaries": missing}


def build_compmaster_bundle(repo_dir: Path, out_tar: Path) -> dict[str, Any]:
    summary = inspect_compmaster_bundle(repo_dir)
    if summary["missing_binaries"]:
        raise RuntimeError(
            "CompMaster Release binaries are missing: "
            + ", ".join(summary["missing_binaries"])
            + ". Build engine/CmEngine, CmGuard and CmTray in Release first."
        )
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar, "w:gz") as tf:
        for path, rel in _iter_repo_files(repo_dir):
            info = tf.gettarinfo(str(path), arcname=f"CompMaster/{rel}")
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            with path.open("rb") as fh:
                tf.addfile(info, fh)
    summary["size_mb"] = round(out_tar.stat().st_size / (1024.0 * 1024.0), 2)
    return summary


def build_waa_overlay(run_py: Path, out_tar: Path) -> None:
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar, "w:gz") as tf:
        tf.add(str(run_py), arcname="run.py")


def resolve_waa_paths(waa_dir: Path, test_all_override: Optional[str]) -> dict[str, Optional[Path]]:
    waa = waa_dir.expanduser()
    client_candidates = [waa, waa / "client", waa / "src" / "win-arena-container" / "client"]
    client_root: Optional[Path] = None
    for candidate in client_candidates:
        if (candidate / "run.py").is_file():
            client_root = candidate
            break
    run_py = (client_root / "run.py") if client_root else None
    if run_py is None and (waa / "run.py").is_file():
        client_root = waa
        run_py = waa / "run.py"

    test_all: Optional[Path] = None
    if test_all_override:
        candidate = Path(test_all_override).expanduser()
        if candidate.is_file():
            test_all = candidate
    else:
        candidates: list[Path] = []
        if client_root is not None:
            candidates.append(client_root / "evaluation_examples_windows" / "test_all.json")
        for base in client_candidates:
            candidates.append(base / "evaluation_examples_windows" / "test_all.json")
        candidates.append(waa / "test_all.json")
        seen: set[str] = set()
        for candidate in candidates:
            key = str(candidate)
            if key in seen:
                continue
            seen.add(key)
            if candidate.is_file():
                test_all = candidate
                break
    return {"client_root": client_root, "run_py": run_py, "test_all": test_all}


# ---------------------------------------------------------------------------
# Secret handling & SSH helpers
# ---------------------------------------------------------------------------

def write_secret_env_file(path: Path, entries: dict[str, str]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("# CompMaster Azure WAA runtime secrets. Deleted on exit; never logged.\n")
            for key, value in entries.items():
                fh.write(f"export {key}={shlex.quote(value)}\n")
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def build_ssh_opts(ssh_key: Optional[str], port: int = SSH_PORT) -> list[str]:
    opts = [
        "-T",
        "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=20",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=10",
        "-o", "LogLevel=ERROR",
    ]
    if ssh_key:
        opts += ["-i", str(Path(ssh_key).expanduser()), "-o", "IdentitiesOnly=yes"]
    return opts


def build_scp_opts(ssh_key: Optional[str], port: int = SSH_PORT) -> list[str]:
    opts = [
        "-P", str(port),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=20",
        "-o", "LogLevel=ERROR",
    ]
    if ssh_key:
        opts += ["-i", str(Path(ssh_key).expanduser()), "-o", "IdentitiesOnly=yes"]
    return opts


def generate_sas_url(account: str) -> tuple[str, str]:
    require_tool("az")
    expiry = (
        dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=SAS_TTL_HOURS)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    cp = run_az(
        [
            "storage", "blob", "generate-sas",
            "--account-name", account,
            "--container-name", STORAGE_CONTAINER,
            "--name", GOLDEN_BLOB,
            "--permissions", "r",
            "--expiry", expiry,
            "--auth-mode", "login",
            "--https-only",
            "--output", "tsv",
        ],
        capture=True,
    )
    token = (cp.stdout or "").strip().lstrip("?")
    if not token:
        raise RuntimeError("Azure CLI returned an empty SAS token")
    url = f"https://{account}.blob.core.windows.net/{STORAGE_CONTAINER}/{GOLDEN_BLOB}?{token}"
    log(f"Generated read-only {SAS_TTL_HOURS}h SAS URL for {STORAGE_CONTAINER}/{GOLDEN_BLOB} (value redacted).")
    return url, token


def ensure_vm_running_and_ip(
    spec: VmSpec,
    log_fn: Callable[[str], None],
    *,
    dry_run: bool = False,
) -> str:
    if dry_run:
        log_fn(f"[dry-run] az vm get-instance-view -g {spec.rg} -n {spec.name} ...")
        log_fn(f"[dry-run] az vm start -g {spec.rg} -n {spec.name}  # if not PowerState/running")
        log_fn(f"[dry-run] az vm show -d -g {spec.rg} -n {spec.name} --query publicIps -o tsv")
        return "<vm-public-ip>"
    status_cp = run_az(
        [
            "vm", "get-instance-view",
            "-g", spec.rg,
            "-n", spec.name,
            "--query", "instanceView.statuses[?starts_with(code,'PowerState/')].code | [0]",
            "-o", "tsv",
        ],
        capture=True,
    )
    state = (status_cp.stdout or "").strip()
    log_fn(f"VM {spec.name} power state: {state or 'unknown'}")
    if state != "PowerState/running":
        log_fn(f"Starting VM {spec.name} ({spec.rg}) ...")
        run_az(["vm", "start", "-g", spec.rg, "-n", spec.name, "--output", "none"])
    ip_cp = run_az(
        ["vm", "show", "-d", "-g", spec.rg, "-n", spec.name, "--query", "publicIps", "-o", "tsv"],
        capture=True,
    )
    ip = (ip_cp.stdout or "").strip()
    if not ip:
        raise RuntimeError(f"VM {spec.name} has no public IP")
    return ip


def run_streaming(
    cmd: Sequence[str],
    log_path: Path,
    shard: int,
    secrets: Sequence[str],
) -> int:
    with log_path.open("a", encoding="utf-8", errors="replace") as fh:
        proc = subprocess.Popen(
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            clean = redact_text(raw_line.rstrip("\r\n"), secrets)
            fh.write(clean + "\n")
            fh.flush()
            tlog(shard, clean)
        rc = proc.wait()
    return rc


def extract_tar_bytes_safely(data: bytes, dest: Path) -> int:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    extracted = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = member.name.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts or name.startswith("/"):
                if member.isfile() or member.isdir():
                    log(f"WARNING: skipping unsafe tar member {member.name!r}")
                continue
            target = root.joinpath(*parts)
            try:
                target.resolve().relative_to(root)
            except ValueError:
                raise RuntimeError(f"Refusing unsafe tar path: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, target.open("wb") as out_fh:
                    shutil.copyfileobj(src, out_fh)
                extracted += 1
            # Symlinks, hardlinks, devices are intentionally skipped.
    return extracted


def pull_results(
    ip: str,
    *,
    stage_idx: int,
    results_out: Path,
    ssh_key: Optional[str],
    ssh_user: str,
    ssh_port: int,
    log_fn: Callable[[str], None],
    secrets: Sequence[str],
) -> None:
    result_name = f"results_shard_{stage_idx}"
    ssh_opts = build_ssh_opts(ssh_key, ssh_port)
    # -T on scp/ssh options is harmless for ssh, but scp does not accept -T; strip it.
    ssh_opts = [o for o in ssh_opts if o != "-T"]
    remote_cmd = f"tar -C /mnt/waa -czf - {shlex.quote(result_name)}"
    cmd = ["ssh", *ssh_opts, f"{ssh_user}@{ip}", remote_cmd]
    cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if cp.returncode != 0 or not cp.stdout:
        detail = redact_text(cp.stderr.decode("utf-8", "replace").strip(), secrets)
        raise RuntimeError(f"Could not pull {result_name}: {detail or 'empty archive'}")
    local_dir = results_out / result_name
    if local_dir.exists():
        shutil.rmtree(local_dir, ignore_errors=True)
    count = extract_tar_bytes_safely(cp.stdout, results_out)
    log_fn(f"Pulled {result_name} ({len(cp.stdout)} bytes, {count} files) -> {local_dir}")


def merge_result_dirs(shard_dirs: Sequence[Path], merged_dir: Path) -> dict[str, Any]:
    if merged_dir.exists():
        shutil.rmtree(merged_dir, ignore_errors=True)
    merged_dir.mkdir(parents=True, exist_ok=True)
    copied = 0
    conflicts = 0
    result_txt = 0
    per_shard: dict[int, int] = {}
    for idx, src in enumerate(shard_dirs):
        if not src.is_dir():
            per_shard[idx] = 0
            continue
        shard_count = 0
        for root, _dirs, files in os.walk(src):
            root_path = Path(root)
            rel_dir = root_path.relative_to(src)
            out_dir = merged_dir / rel_dir
            out_dir.mkdir(parents=True, exist_ok=True)
            for name in files:
                src_file = root_path / name
                dest_file = out_dir / name
                if dest_file.exists():
                    try:
                        same = dest_file.read_bytes() == src_file.read_bytes()
                    except OSError:
                        same = False
                    if not same:
                        conflicts += 1
                        alt = out_dir / f"{name}.conflict_shard{idx}"
                        shutil.copy2(src_file, alt)
                    continue
                shutil.copy2(src_file, dest_file)
                copied += 1
                shard_count += 1
                if name == "result.txt":
                    result_txt += 1
        per_shard[idx] = shard_count
    return {
        "files": copied,
        "result_txt": result_txt,
        "conflicts": conflicts,
        "per_shard_files": per_shard,
    }


# ---------------------------------------------------------------------------
# Parallel run
# ---------------------------------------------------------------------------

def cmd_run(args: argparse.Namespace) -> int:
    dry = bool(args.dry_run)
    comp_dir = Path(args.compmaster_dir).expanduser().resolve()
    if not comp_dir.is_dir():
        raise FileNotFoundError(f"--compmaster-dir not found: {comp_dir}")
    n_shards = int(args.shards)
    if n_shards < 1 or n_shards > len(VM_SPECS):
        raise ValueError(f"--shards must be between 1 and {len(VM_SPECS)}")
    if int(args.max_steps) < 1:
        raise ValueError("--max-steps must be >= 1")

    waa = resolve_waa_paths(Path(args.waa_dir), args.test_all)
    if dry:
        if waa["run_py"] is None:
            log(
                "[dry-run] WARNING: no WAA run.py found under --waa-dir; "
                "the VM will use /client/run.py extracted from the winarena Docker image."
            )
        if waa["test_all"] is None:
            log(
                "[dry-run] WARNING: no test_all.json found under --waa-dir and --test-all not given; "
                "shard generation would be skipped."
            )
    else:
        if waa["test_all"] is None:
            raise FileNotFoundError(
                "Could not locate official WAA test_all.json under --waa-dir. "
                "Expected <waa-dir>/evaluation_examples_windows/test_all.json, "
                "<waa-dir>/src/win-arena-container/client/evaluation_examples_windows/test_all.json, "
                "or pass --test-all <path>."
            )
        if waa["run_py"] is None:
            log("WARNING: local WAA run.py not found; using /client/run.py extracted from the winarena image.")

    results_out = Path(args.results_out).expanduser().resolve()
    logs_dir = results_out / "logs"
    shards_dir = results_out / "shards"
    logs_dir.mkdir(parents=True, exist_ok=True)
    shards_dir.mkdir(parents=True, exist_ok=True)

    shard_paths: list[Path] = [shards_dir / f"shard_{i}.json" for i in range(n_shards)]
    if waa["test_all"] is not None:
        task_map = load_test_all(waa["test_all"])
        shard_maps = split_tasks(task_map, n_shards)
        manifest = write_shards(task_map, shard_maps, shards_dir)
        log(
            f"Generated {n_shards} shard file(s) in {shards_dir} "
            f"(total={manifest['total_tasks']} tasks, duplicates=0, drops=0)"
        )
    else:
        manifest = None

    api_key = (os.environ.get("OPENCODE_API_KEY") or os.environ.get("WAA_LLM_API_KEY") or "").strip()
    if not dry:
        if not api_key:
            raise RuntimeError(
                "OPENCODE_API_KEY (or WAA_LLM_API_KEY) is not set in the environment. "
                "Export it in the shell running this orchestrator; it is never logged."
            )
        for tool in ("az", "ssh", "scp"):
            require_tool(tool)
        if not REMOTE_WORKER_PATH.is_file():
            raise FileNotFoundError(f"remote_worker.sh not found: {REMOTE_WORKER_PATH}")

    specs = list(VM_SPECS[:n_shards])
    tmp_dir = Path(tempfile.mkdtemp(prefix="cm_waa_"))
    try:
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError:
            pass
        bundle_tar = tmp_dir / "compmaster_bundle.tar.gz"
        overlay_tar = tmp_dir / "waa_overlay.tar.gz"
        use_overlay = waa["run_py"] is not None

        if dry:
            bundle_info = inspect_compmaster_bundle(comp_dir)
            log(
                f"[dry-run] would package CompMaster source + Release binaries from {comp_dir} "
                f"into {bundle_tar} (approx {bundle_info['files']} files, "
                f"{bundle_info['bytes'] / (1024.0 * 1024.0):.1f} MB uncompressed)"
            )
            if bundle_info["missing_binaries"]:
                log(
                    "[dry-run] WARNING: missing Release binaries: "
                    + ", ".join(bundle_info["missing_binaries"])
                )
            if use_overlay:
                log(f"[dry-run] would package WAA run.py overlay from {waa['run_py']}")
        else:
            bundle_info = build_compmaster_bundle(comp_dir, bundle_tar)
            log(
                f"Packaged CompMaster bundle: {bundle_info['files']} files, "
                f"{bundle_info['size_mb']:.2f} MB compressed"
            )
            if use_overlay:
                assert waa["run_py"] is not None
                build_waa_overlay(waa["run_py"], overlay_tar)
                log(f"Packaged WAA run.py overlay from {waa['run_py']}")

        sas_url = ""
        sas_token = ""
        if dry:
            expiry = (
                dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=SAS_TTL_HOURS)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            run_az(
                [
                    "storage", "blob", "generate-sas",
                    "--account-name", args.storage_account,
                    "--container-name", STORAGE_CONTAINER,
                    "--name", GOLDEN_BLOB,
                    "--permissions", "r",
                    "--expiry", expiry,
                    "--auth-mode", "login",
                    "--https-only",
                    "--output", "tsv",
                ],
                dry_run=True,
            )
            log(
                "[dry-run] SAS value redacted above; at runtime it is written only to a 0600 temp file "
                "uploaded over SSH and deleted on exit."
            )
        else:
            sas_url, sas_token = generate_sas_url(args.storage_account)

        secrets_list = [s for s in (api_key, sas_url, sas_token) if s and len(s) >= 4]
        if dry:
            log(f"OPENCODE_API_KEY: {'set (redacted)' if api_key else 'not set (dry-run placeholder)'}")
        else:
            log("OPENCODE_API_KEY: set (redacted)")

        ssh_key = args.ssh_key
        ssh_user = args.ssh_user
        ssh_port = int(args.ssh_port)
        auto_deallocate = bool(args.auto_deallocate)

        def shard_worker(spec: VmSpec, idx: int) -> dict[str, Any]:
            result: dict[str, Any] = {
                "shard": idx,
                "vm": spec.name,
                "resource_group": spec.rg,
                "region": spec.region,
                "status": "pending",
                "worker_rc": None,
                "results_pulled": False,
            }
            log_path = logs_dir / f"shard_{idx}.log"
            shard_path = shard_paths[idx]

            def wlog(msg: str) -> None:
                clean = redact_text(str(msg), secrets_list)
                with _PRINT_LOCK:
                    with log_path.open("a", encoding="utf-8") as fh:
                        fh.write(clean + "\n")
                tlog(idx, clean)

            ip: Optional[str] = None
            local_secrets = tmp_dir / f"secrets_{idx}.env"
            try:
                if dry:
                    wlog(
                        f"[dry-run] VM {spec.name} ({spec.rg}/{spec.region}) "
                        "prepare ~/waa_run and scp: CompMaster bundle, "
                        f"{shard_path.name}, remote_worker.sh, secrets_{idx}.env (0600, redacted)"
                        + (", waa_overlay.tar.gz" if use_overlay else "")
                    )
                    overlay_arg = (
                        f' --waa-overlay-tar "$HOME/{REMOTE_STAGE_DIR}/waa_overlay.tar.gz"'
                        if use_overlay
                        else ""
                    )
                    wlog(
                        f'[dry-run] ssh {ssh_user}@<vm-ip> bash "$HOME/{REMOTE_STAGE_DIR}/remote_worker.sh"'
                        f" --shard-index {idx}"
                        f' --shard-file "$HOME/{REMOTE_STAGE_DIR}/{shard_path.name}"'
                        f' --compmaster-tar "$HOME/{REMOTE_STAGE_DIR}/{bundle_tar.name}"'
                        f' --secrets-file "$HOME/{REMOTE_STAGE_DIR}/secrets_{idx}.env"'
                        f" --model {shlex.quote(args.model)}"
                        f" --max-steps {int(args.max_steps)}"
                        f" --result-name results_shard_{idx}"
                        + overlay_arg
                    )
                    wlog(
                        f"[dry-run] pull tar -C /mnt/waa -czf - results_shard_{idx} | ssh -> "
                        f"{results_out / f'results_shard_{idx}'}"
                    )
                    if auto_deallocate:
                        wlog(
                            f"[dry-run] finally: az vm deallocate -g {spec.rg} -n {spec.name} --no-wait"
                        )
                    result["status"] = "dry_run"
                    return result

                ip = ensure_vm_running_and_ip(spec, wlog)
                wlog(f"VM public IP: {ip}")
                ssh_opts = build_ssh_opts(ssh_key, ssh_port)
                scp_opts = build_scp_opts(ssh_key, ssh_port)

                mkdir_cmd = ["ssh", *ssh_opts, f"{ssh_user}@{ip}", f"mkdir -p {REMOTE_STAGE_DIR}"]
                mkdir_cp = subprocess.run(mkdir_cmd, capture_output=True, text=True)
                if mkdir_cp.returncode != 0:
                    detail = redact_text((mkdir_cp.stderr or mkdir_cp.stdout or "").strip(), secrets_list)
                    raise RuntimeError(f"ssh mkdir ~/{REMOTE_STAGE_DIR} failed: {detail}")
                wlog(f"Prepared remote stage ~/{REMOTE_STAGE_DIR}")

                upload_files: list[Path] = [bundle_tar]
                if not shard_path.is_file():
                    raise FileNotFoundError(f"Shard file missing: {shard_path}")
                upload_files.append(shard_path)
                upload_files.append(REMOTE_WORKER_PATH)
                if use_overlay and overlay_tar.is_file():
                    upload_files.append(overlay_tar)
                upload_files.append(local_secrets)

                try:
                    write_secret_env_file(
                        local_secrets,
                        {"WAA_IMAGE_SAS_URL": sas_url, "OPENCODE_API_KEY": api_key},
                    )
                    scp_cmd = [
                        "scp",
                        *scp_opts,
                        *[str(p) for p in upload_files],
                        f"{ssh_user}@{ip}:{REMOTE_STAGE_DIR}/",
                    ]
                    scp_cp = subprocess.run(scp_cmd, capture_output=True, text=True)
                    if scp_cp.returncode != 0:
                        detail = redact_text((scp_cp.stderr or scp_cp.stdout or "").strip(), secrets_list)
                        raise RuntimeError(f"scp upload failed: {detail}")
                finally:
                    try:
                        local_secrets.unlink(missing_ok=True)
                    except OSError:
                        pass
                wlog(f"Uploaded bundle, shard {idx}, worker script and 0600 secrets file to {spec.name}")

                remote_cmd = (
                    f'bash "$HOME/{REMOTE_STAGE_DIR}/remote_worker.sh"'
                    f" --shard-index {idx}"
                    f' --shard-file "$HOME/{REMOTE_STAGE_DIR}/{shard_path.name}"'
                    f' --compmaster-tar "$HOME/{REMOTE_STAGE_DIR}/{bundle_tar.name}"'
                    f' --secrets-file "$HOME/{REMOTE_STAGE_DIR}/secrets_{idx}.env"'
                    f" --model {shlex.quote(str(args.model))}"
                    f" --max-steps {int(args.max_steps)}"
                    f" --result-name results_shard_{idx}"
                )
                if use_overlay:
                    remote_cmd += f' --waa-overlay-tar "$HOME/{REMOTE_STAGE_DIR}/{overlay_tar.name}"'

                ssh_exec_cmd = ["ssh", *ssh_opts, f"{ssh_user}@{ip}", remote_cmd]
                wlog(f"Executing remote_worker.sh on {spec.name} ...")
                rc = run_streaming(ssh_exec_cmd, log_path, idx, secrets_list)
                result["worker_rc"] = rc
                wlog(f"remote_worker.sh finished with exit code {rc}")

                try:
                    pull_results(
                        ip,
                        stage_idx=idx,
                        results_out=results_out,
                        ssh_key=ssh_key,
                        ssh_user=ssh_user,
                        ssh_port=ssh_port,
                        log_fn=wlog,
                        secrets=secrets_list,
                    )
                    result["results_pulled"] = True
                except Exception as exc:
                    wlog(f"WARNING: results pull failed: {exc}")

                if rc == 0 and result["results_pulled"]:
                    result["status"] = "ok"
                elif result["results_pulled"]:
                    result["status"] = "partial"
                else:
                    result["status"] = "failed"

            except Exception as exc:
                msg = redact_text(str(exc), secrets_list)
                wlog(f"ERROR: {msg}")
                result["status"] = "failed"
                result["error"] = msg
            finally:
                if auto_deallocate and not dry:
                    wlog(f"Auto-deallocating {spec.name} ({spec.rg}) to stop billing ...")
                    try:
                        result["deallocated"] = deallocate_one(
                            spec, dry_run=False, log_fn=lambda m, _w=wlog: _w(m)
                        )
                    except Exception as exc:
                        wlog(f"WARNING: auto-deallocate failed: {redact_text(str(exc), secrets_list)}")
                elif dry and auto_deallocate:
                    result["deallocated"] = "dry_run_planned"
            return result

        log(
            f"Starting {n_shards} parallel WAA shard worker(s) "
            f"(model={args.model}, max_steps={args.max_steps}, auto_deallocate={auto_deallocate})"
        )
        results: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(specs)) as executor:
            futures = [executor.submit(shard_worker, spec, idx) for idx, spec in enumerate(specs)]
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())
        results.sort(key=lambda item: int(item.get("shard", 0)))

        run_manifest = {
            "created_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "dry_run": dry,
            "model": args.model,
            "max_steps": int(args.max_steps),
            "num_shards": n_shards,
            "storage_account": args.storage_account,
            "shard_plan": manifest,
            "shards": results,
        }
        (results_out / "run_manifest.json").write_text(
            json.dumps(run_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

        merged_dir = results_out / "merged"
        telemetry_py = comp_dir / "benchmarks" / "waa_official" / "telemetry.py"
        tele_cmd = [
            sys.executable,
            str(telemetry_py),
            str(merged_dir),
            "--json-out",
            str(results_out / "waa_official_results.json"),
            "--md-out",
            str(results_out / "waa_official_report.md"),
        ]

        if dry:
            log(f"[dry-run] would merge shard results into {merged_dir}")
            log(f"Telemetry command: {sh_join(tele_cmd)}")
            log("[dry-run] complete; no Azure resources or SSH hosts were contacted.")
            return 0

        shard_dirs = [results_out / f"results_shard_{i}" for i in range(n_shards)]
        merge_info = merge_result_dirs(shard_dirs, merged_dir)
        log(
            f"Merged shard results into {merged_dir}: {merge_info['files']} files, "
            f"{merge_info['result_txt']} result.txt, conflicts={merge_info['conflicts']}"
        )
        log(f"Telemetry command: {sh_join(tele_cmd)}")
        if telemetry_py.is_file():
            cp = subprocess.run(tele_cmd, text=True, capture_output=True)
            telemetry_output = redact_text((cp.stdout or "") + (cp.stderr or ""), secrets_list)
            (results_out / "telemetry.log").write_text(telemetry_output, encoding="utf-8")
            log(
                f"Telemetry finished with exit code {cp.returncode}. "
                f"Report: {results_out / 'waa_official_report.md'} ; "
                f"JSON: {results_out / 'waa_official_results.json'}"
            )
        else:
            log("telemetry.py not found in --compmaster-dir; run the printed telemetry command manually.")

        failed = [r for r in results if r.get("status") != "ok"]
        if failed:
            log(
                "Run finished with non-OK shards: "
                + ", ".join(f"shard{r['shard']}={r.get('status')}" for r in failed)
            )
            return 1
        log("All shards completed successfully.")
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="provision_and_run.py",
        description=(
            "Azure 4-VM parallel official WindowsAgentArena (WAA) orchestrator "
            "(Standard_E4ds_v4 x4 across eastasia/japaneast/koreacentral/indonesiacentral)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_shard = sub.add_parser(
        "shard-tasks",
        help="Deterministically split official WAA test_all.json into balanced shard JSON files.",
    )
    p_shard.add_argument("--test-all", required=True, help="Path to WAA test_all.json")
    p_shard.add_argument("--shards", type=int, default=4, help="Number of shards (default: 4)")
    p_shard.add_argument("--out-dir", required=True, help="Directory for shard_0.json .. shard_N-1.json")
    p_shard.set_defaults(func=cmd_shard_tasks)

    p_prov = sub.add_parser(
        "provision",
        help="Create/start the 4 Azure VMs, lock down NSG to caller-IP SSH, enable 4h auto-shutdown.",
    )
    p_prov.add_argument("--storage-account", required=True, help="Azure Storage account holding waa-images")
    p_prov.add_argument("--ssh-pubkey", required=True, help="Path to SSH public key (.pub) for azureuser")
    p_prov.add_argument(
        "--reset-existing-ssh",
        action="store_true",
        help="Update the authorized SSH key on pre-existing vm-ubuntu-e4dsv4",
    )
    p_prov.add_argument("--my-ip", default=None, help="Override caller public IPv4/IPv6 for the NSG rule")
    p_prov.add_argument("--dry-run", action="store_true", help="Print planned Azure CLI commands only")
    p_prov.set_defaults(func=cmd_provision)

    p_run = sub.add_parser(
        "run",
        help="Run official WAA across 4 shard VMs in parallel, pull/merge results, auto-deallocate.",
    )
    p_run.add_argument("--storage-account", required=True, help="Azure Storage account holding waa-images")
    p_run.add_argument("--waa-dir", required=True, help="Local WindowsAgentArena checkout (client/run.py/test_all.json)")
    p_run.add_argument("--compmaster-dir", required=True, help="Local CompMaster repository root")
    p_run.add_argument("--results-out", required=True, help="Local output directory for results/logs/merged report")
    p_run.add_argument("--model", default=DEFAULT_MODEL, help=f"WAA model name (default: {DEFAULT_MODEL})")
    p_run.add_argument("--max-steps", type=int, default=DEFAULT_MAX_STEPS, help=f"Max steps per task (default: {DEFAULT_MAX_STEPS})")
    p_run.add_argument("--shards", type=int, default=4, help="Number of shard VMs to use (1-4, default: 4)")
    p_run.add_argument(
        "--auto-deallocate",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Deallocate each VM in a finally block after its worker finishes (default: True)",
    )
    p_run.add_argument("--ssh-key", default=None, help="SSH private key path (default: ssh-agent/default key)")
    p_run.add_argument("--ssh-user", default=ADMIN_USER, help=f"SSH user (default: {ADMIN_USER})")
    p_run.add_argument("--ssh-port", type=int, default=SSH_PORT, help=f"SSH port (default: {SSH_PORT})")
    p_run.add_argument("--test-all", default=None, help="Override path to WAA test_all.json")
    p_run.add_argument("--dry-run", action="store_true", help="Print planned actions without Azure/SSH/network calls")
    p_run.set_defaults(func=cmd_run)

    p_dealloc = sub.add_parser(
        "deallocate-all",
        help="Emergency: deallocate all 4 WAA shard VMs immediately (--no-wait).",
    )
    p_dealloc.add_argument("--dry-run", action="store_true", help="Print planned Azure CLI commands only")
    p_dealloc.set_defaults(func=cmd_deallocate_all)

    p_clean = sub.add_parser(
        "cleanup",
        help="Delete temporary shard resource groups (rg-waa-jp/kr/id); rg-waa-lab is preserved.",
    )
    p_clean.add_argument("--delete-shards", action="store_true", help="Delete rg-waa-jp, rg-waa-kr, rg-waa-id")
    p_clean.add_argument(
        "--include-storage",
        action="store_true",
        help="Also delete the Storage account (requires --storage-account); rg-waa-lab stays.",
    )
    p_clean.add_argument("--storage-account", default=None, help="Storage account name for --include-storage")
    p_clean.add_argument("--dry-run", action="store_true", help="Print planned Azure CLI commands only")
    p_clean.set_defaults(func=cmd_cleanup)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        if args.command == "run" and not getattr(args, "dry_run", False) and getattr(args, "auto_deallocate", True):
            sys.stderr.write("\nInterrupted: deallocating active shard VMs...\n")
            try:
                require_tool("az")
                for spec in VM_SPECS[: int(getattr(args, "shards", len(VM_SPECS)))]:
                    deallocate_one(spec, dry_run=False, log_fn=lambda m: sys.stderr.write(m + "\n"))
            except Exception as exc:  # pragma: no cover - emergency path
                sys.stderr.write(f"Emergency deallocate error: {exc}\n")
        return 130
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

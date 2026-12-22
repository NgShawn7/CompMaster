"""Safe, reversible, hash-verified computer-use skill synchronization (stdlib only).

Installs the canonical ``skills/computer-use/SKILL.md`` bundle into per-harness skill
directories while tracking ownership in a sibling ``.compmaster-managed.json`` manifest.
User-modified or unmanaged skills are never silently overwritten without a timestamped
backup, and uninstall only removes files whose hashes still match the managed manifest.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import time
from typing import Any, Dict, Optional, Set, Tuple

from cm_mcp import __version__

SKILL_MANAGED_FILE = ".compmaster-managed.json"
SHARED_SKILL_CLIENTS = frozenset({"goose", "hermes"})

SKILL_REL_DIR = Path("skills") / "computer-use"
SKILL_FILE = "SKILL.md"
REF_REL_PATH = Path("references") / "cli-and-guardrails.md"

_NAMESPACE_TOKEN = "(server `desktop`, auto-namespaced in Antigravity under `compmaster`)"  # noqa: S105 - documentation token, not a credential
_CMD_TOKEN = r"$env:USERPROFILE\.gemini\config\plugins\compmaster\cm.cmd"  # noqa: S105 - command template, not a credential

_UNSUPPORTED_CLIENTS = frozenset(
    {"claude-desktop", "vscode", "zed", "windsurf", "roo-code", "kiro"}
)


def _dsh_home(home: Path) -> Path:
    env_home = os.environ.get("DSH_HOME")
    if env_home and str(env_home).strip():
        return Path(env_home).expanduser()
    return home / ".dsh"


def default_skill_dirs(home: Optional[Path] = None) -> Dict[str, Optional[Path]]:
    """Return the default per-harness ``computer-use`` skill directory map.

    Unsupported harnesses map to ``None`` because they rely on MCP
    ``initialize.instructions`` and have no native skill folder convention.
    """
    h = Path(home) if home is not None else Path.home()
    dsh_dir = _dsh_home(h) / "skills" / "computer-use"
    codex_env = os.environ.get("CODEX_SKILLS_PATH")
    if codex_env and str(codex_env).strip():
        codex_dir = Path(codex_env).expanduser() / "computer-use"
    else:
        codex_dir = h / ".codex" / "skills" / "computer-use"
    if (h / ".hermes").exists():
        hermes_dir = h / ".hermes" / "skills" / "computer-use"
    else:
        hermes_dir = h / ".agents" / "skills" / "computer-use"
    return {
        "dsh": dsh_dir,
        "antigravity": h / ".gemini" / "config" / "plugins" / "compmaster" / "skills" / "computer-use",
        "claude-code": h / ".claude" / "skills" / "computer-use",
        "codex": codex_dir,
        "cursor": h / ".cursor" / "skills" / "computer-use",
        "opencode": h / ".config" / "opencode" / "skills" / "computer-use",
        "gemini-cli": h / ".gemini" / "skills" / "computer-use",
        "cline": h / ".cline" / "skills" / "computer-use",
        "hermes": hermes_dir,
        "goose": h / ".agents" / "skills" / "computer-use",
        "claude-desktop": None,
        "vscode": None,
        "zed": None,
        "windsurf": None,
        "roo-code": None,
        "kiro": None,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _namespace_sentence(client_name: str) -> str:
    name = str(client_name or "").strip().lower()
    if name == "dsh":
        return "(server `compmaster`, namespaced in DeepSeek Harness as `mcp__compmaster__cm_*`)"
    if name == "claude-code":
        return "(server `compmaster`, namespaced in Claude Code as `mcp__compmaster__cm_*`)"
    if name == "antigravity":
        return _NAMESPACE_TOKEN
    return "(server `compmaster`, providing `cm_*` tools)"


def render_skill_bundle(client_name: str, root_dir: Path) -> Dict[str, Any]:
    """Render the canonical skill bundle tailored to one harness.

    Returns deterministic UTF-8 text plus SHA-256 digests for ``SKILL.md`` and the
    CLI/guardrails reference file. Missing optional references yield an empty string
    and the hash of empty bytes.
    """
    root = Path(root_dir)
    src_dir = root / SKILL_REL_DIR
    skill_path = src_dir / SKILL_FILE
    skill_text = skill_path.read_text(encoding="utf-8-sig")
    skill_text = skill_text.replace(_NAMESPACE_TOKEN, _namespace_sentence(client_name))
    cm_cmd = str(Path(root) / "cm.cmd")
    skill_text = skill_text.replace(_CMD_TOKEN, cm_cmd)

    ref_path = skill_path.parent / REF_REL_PATH
    if ref_path.is_file():
        ref_text = ref_path.read_text(encoding="utf-8-sig").replace(_CMD_TOKEN, cm_cmd)
    else:
        ref_text = ""

    return {
        "client": str(client_name or "").strip().lower(),
        "version": __version__,
        "skillText": skill_text,
        "refText": ref_text,
        "skillSha256": _sha256_text(skill_text),
        "refSha256": _sha256_text(ref_text),
    }


def _read_manifest(path: Path) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Return (manifest, corrupt). Missing manifest returns (None, False)."""
    if not path.exists():
        return None, False
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            return data, False
        return None, True
    except Exception:
        return None, True


def _manifest_clients(manifest: Optional[Dict[str, Any]]) -> Set[str]:
    if not isinstance(manifest, dict):
        return set()
    raw = manifest.get("clients")
    if not isinstance(raw, list):
        return set()
    return {str(c).strip() for c in raw if str(c).strip()}


def _hash_file(path: Path) -> Optional[str]:
    try:
        return _sha256_bytes(path.read_bytes())
    except OSError:
        return None


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{time.time_ns() % 1000000000}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


def _backup_skill_file(skill_md: Path) -> Optional[Path]:
    stamp = time.strftime("%Y%m%d_%H%M%S")
    bak = skill_md.with_name(f"{skill_md.name}.bak.{stamp}")
    if bak.exists():
        bak = skill_md.with_name(f"{skill_md.name}.bak.{stamp}_{time.time_ns() % 1000000:06d}")
    try:
        shutil.copy2(skill_md, bak)
        return bak
    except OSError:
        return None


def inspect_client_skill(
    client_name: str,
    skill_dir: Optional[Path],
    root_dir: Path,
) -> Dict[str, Any]:
    """Read-only classification of a harness skill directory."""
    if skill_dir is None:
        return {
            "supported": False,
            "skillDir": None,
            "status": "unsupported",
            "installedVersion": None,
            "expectedVersion": __version__,
        }

    sdir = Path(skill_dir)
    skill_md = sdir / SKILL_FILE
    manifest_path = sdir / SKILL_MANAGED_FILE

    if not skill_md.is_file():
        manifest, _corrupt = _read_manifest(manifest_path)
        installed_version = (
            str(manifest.get("version")) if isinstance(manifest, dict) and manifest.get("version") else None
        )
        return {
            "supported": True,
            "skillDir": str(sdir),
            "status": "missing",
            "installedVersion": installed_version,
            "expectedVersion": __version__,
        }

    manifest, corrupt = _read_manifest(manifest_path)
    actual_skill_sha = _hash_file(skill_md)
    installed_version = (
        str(manifest.get("version"))
        if isinstance(manifest, dict) and manifest.get("version")
        else None
    )

    if corrupt or not isinstance(manifest, dict):
        return {
            "supported": True,
            "skillDir": str(sdir),
            "status": "custom_modified",
            "installedVersion": installed_version,
            "expectedVersion": __version__,
        }

    manifest_skill_sha = str(manifest.get("skillSha256") or "")
    if not manifest_skill_sha or actual_skill_sha != manifest_skill_sha:
        return {
            "supported": True,
            "skillDir": str(sdir),
            "status": "custom_modified",
            "installedVersion": installed_version,
            "expectedVersion": __version__,
        }

    expected = render_skill_bundle(client_name, root_dir)
    ref_path = sdir / REF_REL_PATH
    ref_ok = True
    if ref_path.exists():
        ref_ok = _hash_file(ref_path) == expected["refSha256"]
    synced = (
        manifest_skill_sha == expected["skillSha256"]
        and ref_ok
        and str(manifest.get("version") or "") == __version__
    )
    return {
        "supported": True,
        "skillDir": str(sdir),
        "status": "synced" if synced else "outdated",
        "installedVersion": installed_version,
        "expectedVersion": __version__,
    }


def sync_client_skill(
    client_name: str,
    skill_dir: Optional[Path],
    root_dir: Path,
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Atomically install/refresh the tailored skill bundle into ``skill_dir``."""
    if skill_dir is None:
        return {"status": "UNSUPPORTED", "supported": False, "skillDir": None}

    sdir = Path(skill_dir)
    bundle = render_skill_bundle(client_name, root_dir)
    skill_md = sdir / SKILL_FILE
    ref_path = sdir / REF_REL_PATH
    manifest_path = sdir / SKILL_MANAGED_FILE

    existing_manifest, manifest_corrupt = _read_manifest(manifest_path)
    existing_clients = _manifest_clients(existing_manifest)

    backup_path: Optional[Path] = None
    if skill_md.exists():
        needs_backup = manifest_corrupt or not isinstance(existing_manifest, dict)
        if not needs_backup:
            manifest_skill_sha = str(
                (existing_manifest or {}).get("skillSha256") or ""
            )
            actual_sha = _hash_file(skill_md)
            if not manifest_skill_sha or actual_sha != manifest_skill_sha:
                needs_backup = True
        if needs_backup and not dry_run:
            backup_path = _backup_skill_file(skill_md)

    norm_client = str(client_name or "").strip().lower()
    clients = sorted(existing_clients | ({norm_client} if norm_client else set()))
    manifest_payload: Dict[str, Any] = {
        "managedBy": "compmaster",
        "version": __version__,
        "clients": clients,
        "skillSha256": bundle["skillSha256"],
        "refSha256": bundle["refSha256"],
        "syncedAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    if not dry_run:
        _atomic_write_text(skill_md, bundle["skillText"])
        _atomic_write_text(ref_path, bundle["refText"])
        _atomic_write_text(
            manifest_path,
            json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n",
        )

    return {
        "status": "WOULD_SYNC" if dry_run else "SYNCED",
        "supported": True,
        "skillDir": str(sdir),
        "backupPath": str(backup_path) if backup_path else None,
        "clients": clients,
        "version": __version__,
    }


def _prune_empty_dir(path: Path) -> None:
    try:
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
    except OSError:
        pass


def remove_client_skill(
    client_name: str,
    skill_dir: Optional[Path],
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Reference-counted removal of a managed skill bundle.

    Refuses to delete any file that is unmanaged or modified relative to the
    ownership manifest.
    """
    if skill_dir is None:
        return {"status": "UNSUPPORTED", "supported": False, "skillDir": None}

    sdir = Path(skill_dir)
    skill_md = sdir / SKILL_FILE
    if not skill_md.exists():
        return {"status": "NOT_PRESENT", "supported": True, "skillDir": str(sdir)}

    manifest_path = sdir / SKILL_MANAGED_FILE
    manifest, corrupt = _read_manifest(manifest_path)
    if corrupt or not isinstance(manifest, dict):
        return {"status": "SKIPPED_USER_MODIFIED", "supported": True, "skillDir": str(sdir)}

    manifest_skill_sha = str(manifest.get("skillSha256") or "")
    actual_sha = _hash_file(skill_md)
    if not manifest_skill_sha or actual_sha != manifest_skill_sha:
        return {"status": "SKIPPED_USER_MODIFIED", "supported": True, "skillDir": str(sdir)}

    norm_client = str(client_name or "").strip().lower()
    clients = _manifest_clients(manifest)
    remaining = sorted(c for c in clients if c != norm_client)
    if remaining:
        if not dry_run:
            updated = dict(manifest)
            updated["clients"] = remaining
            _atomic_write_text(
                manifest_path,
                json.dumps(updated, ensure_ascii=False, indent=2) + "\n",
            )
        return {
            "status": "WOULD_KEEP_SHARED" if dry_run else "KEPT_SHARED",
            "supported": True,
            "skillDir": str(sdir),
            "remainingClients": remaining,
        }

    if not dry_run:
        for target in (skill_md, sdir / REF_REL_PATH, manifest_path):
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
        _prune_empty_dir(sdir / "references")
        _prune_empty_dir(sdir)

    return {
        "status": "WOULD_REMOVE" if dry_run else "REMOVED",
        "supported": True,
        "skillDir": str(sdir),
    }

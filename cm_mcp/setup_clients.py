"""Auto-discover & configure universal MCP harnesses (16 clients, truthful 3-state detection)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from cm_mcp import __version__, lifecycle, skill_sync
from cm_mcp.paths import ROOT_DIR, ensure_sys_paths, get_default_standalone_state_dir, get_state_dir

ensure_sys_paths()

from cm_mcp._daemon.tier2_vision import get_grounding_status_public  # noqa: E402

SERVER_KEY = "compmaster"
ALL_CLIENT_NAMES = (
    "claude-desktop",
    "claude-code",
    "cursor",
    "windsurf",
    "vscode",
    "codex",
    "antigravity",
    "opencode",
    "dsh",
    "hermes",
    "gemini-cli",
    "cline",
    "roo-code",
    "goose",
    "zed",
    "kiro",
)

CLIENT_DISPLAY_META: Dict[str, Dict[str, str]] = {
    "claude-desktop": {"displayName": "Claude Desktop", "format": "json", "category": "desktop"},
    "claude-code": {"displayName": "Claude Code", "format": "json", "category": "cli"},
    "cursor": {"displayName": "Cursor", "format": "json", "category": "ide"},
    "windsurf": {"displayName": "Windsurf", "format": "json", "category": "ide"},
    "vscode": {"displayName": "VS Code", "format": "jsonc", "category": "ide"},
    "codex": {"displayName": "Codex", "format": "toml", "category": "cli"},
    "antigravity": {"displayName": "Antigravity", "format": "json", "category": "ide"},
    "opencode": {"displayName": "OpenCode", "format": "jsonc", "category": "cli"},
    "dsh": {"displayName": "DeepSeek Harness", "format": "yaml", "category": "cli"},
    "hermes": {"displayName": "Hermes Agent", "format": "yaml", "category": "agent"},
    "gemini-cli": {"displayName": "Gemini CLI", "format": "json", "category": "cli"},
    "cline": {"displayName": "Cline", "format": "json", "category": "agent"},
    "roo-code": {"displayName": "Roo Code", "format": "json", "category": "agent"},
    "goose": {"displayName": "Goose", "format": "yaml", "category": "agent"},
    "zed": {"displayName": "Zed", "format": "jsonc", "category": "ide"},
    "kiro": {"displayName": "Kiro", "format": "jsonc", "category": "ide"},
}

_JSONC_CLIENTS = frozenset({"opencode", "zed", "kiro", "vscode"})
_DSH_BEGIN = "# BEGIN compmaster"
_DSH_END = "# END compmaster"
_DSH_BLOCK_RE = re.compile(
    r"(?ms)^[ \t]*#\s*BEGIN compmaster[ \t]*\r?\n.*?^[ \t]*#\s*END compmaster[ \t]*(?:\r?\n|\Z)"
)


def _opencode_path(home: Path) -> Path:
    base = home / ".config" / "opencode"
    jsonc = base / "opencode.jsonc"
    json_plain = base / "opencode.json"
    if json_plain.exists() and not jsonc.exists():
        return json_plain
    return jsonc


def _dsh_home(home: Path) -> Path:
    env_home = os.environ.get("DSH_HOME")
    if env_home and str(env_home).strip():
        return Path(env_home).expanduser()
    return home / ".dsh"


def _dsh_path(home: Path) -> Path:
    # DSH composes $DSH_HOME/cordis.patch.yml across every profile (desktop, web, cli).
    return _dsh_home(home) / "cordis.patch.yml"


def _hermes_path(home: Path, local_app: Path) -> Path:
    fallback = home / ".hermes" / "config.yaml"
    if fallback.exists():
        return fallback
    return local_app / "hermes" / "config.yaml"


def _cline_path(home: Path, appdata: Path) -> Path:
    fallback = home / ".cline" / "data" / "settings" / "cline_mcp_settings.json"
    if fallback.exists():
        return fallback
    return appdata / "Code" / "User" / "globalStorage" / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json"


def default_client_paths(home: Optional[Path] = None) -> Dict[str, Path]:
    h = home or Path.home()
    appdata = Path(os.environ.get("APPDATA") or (h / "AppData" / "Roaming"))
    local_app = Path(os.environ.get("LOCALAPPDATA") or (h / "AppData" / "Local"))
    if os.name == "nt":
        return {
            "claude-desktop": appdata / "Claude" / "claude_desktop_config.json",
            "claude-code": h / ".claude.json",
            "cursor": h / ".cursor" / "mcp.json",
            "windsurf": h / ".codeium" / "windsurf" / "mcp_config.json",
            "vscode": appdata / "Code" / "User" / "mcp.json",
            "codex": h / ".codex" / "config.toml",
            "antigravity": h / ".gemini" / "config" / "plugins" / "compmaster" / "mcp_config.json",
            "opencode": _opencode_path(h),
            "dsh": _dsh_path(h),
            "hermes": _hermes_path(h, local_app),
            "gemini-cli": h / ".gemini" / "settings.json",
            "cline": _cline_path(h, appdata),
            "roo-code": appdata
            / "Code"
            / "User"
            / "globalStorage"
            / "rooveterinaryinc.roo-cline"
            / "settings"
            / "mcp_settings.json",
            "goose": appdata / "Block" / "goose" / "config" / "config.yaml",
            "zed": appdata / "Zed" / "settings.json",
            "kiro": h / ".kiro" / "settings" / "mcp.json",
        }
    return {
        "claude-desktop": h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        "claude-code": h / ".claude.json",
        "cursor": h / ".cursor" / "mcp.json",
        "windsurf": h / ".codeium" / "windsurf" / "mcp_config.json",
        "vscode": h / ".config" / "Code" / "User" / "mcp.json",
        "codex": h / ".codex" / "config.toml",
        "antigravity": h / ".gemini" / "config" / "plugins" / "compmaster" / "mcp_config.json",
        "opencode": _opencode_path(h),
        "dsh": _dsh_path(h),
        "hermes": _hermes_path(h, h / ".local" / "share"),
        "cline": _cline_path(h, h / ".config"),
        "roo-code": h
        / ".config"
        / "Code"
        / "User"
        / "globalStorage"
        / "rooveterinaryinc.roo-cline"
        / "settings"
        / "mcp_settings.json",
        "goose": h / ".config" / "goose" / "config.yaml",
        "zed": h / ".config" / "zed" / "settings.json",
        "kiro": h / ".kiro" / "settings" / "mcp.json",
    }


def is_client_detected(name: str, path: Path) -> bool:
    try:
        p = Path(path)
        if p.exists() or p.parent.exists():
            return True
    except OSError:
        pass
    if name == "antigravity":
        h = Path.home()
        for cand in (
            p.parent.parent,
            h / ".gemini" / "antigravity",
            h / ".gemini" / "config" / "mcp_config.json",
        ):
            try:
                if cand.exists():
                    return True
            except OSError:
                pass
    if name == "dsh":
        env_home = os.environ.get("DSH_HOME")
        if env_home and str(env_home).strip():
            try:
                if Path(env_home).expanduser().exists():
                    return True
            except OSError:
                pass
        h = Path.home()
        appdata = Path(os.environ.get("APPDATA") or (h / "AppData" / "Roaming"))
        try:
            if (appdata / "@deepseek-ai" / "dsh-desktop").exists():
                return True
        except OSError:
            pass
    return False


def detect_installed_clients(paths: Optional[Dict[str, Path]] = None) -> List[str]:
    cfg_map = paths or default_client_paths()
    found: List[str] = []
    for name in ALL_CLIENT_NAMES:
        p = cfg_map.get(name)
        if p is not None and is_client_detected(name, p):
            found.append(name)
    if not found:
        found = ["claude-desktop", "cursor", "vscode"]
    return found


def _resolve_stdio_python(python_exe: Optional[str]) -> str:
    raw = python_exe or sys.executable or "python"
    try:
        p = Path(raw)
        if p.name.lower() == "pythonw.exe":
            sibling = p.with_name("python.exe")
            if sibling.exists():
                return str(sibling)
    except OSError:
        pass
    return raw


def build_mcp_entry(
    client_name: str,
    python_exe: Optional[str] = None,
    root_dir: Path = ROOT_DIR,
    unified_state: bool = False,
) -> Dict[str, Any]:
    py = _resolve_stdio_python(python_exe)
    env: Dict[str, str] = {
        "PYTHONPATH": str(root_dir),
        "PYTHONUNBUFFERED": "1",
        "PYTHONUTF8": "1",
    }
    if unified_state:
        env["CM_STATE_DIR"] = str(get_default_standalone_state_dir())

    entry: Dict[str, Any] = {
        "command": py,
        "args": ["-m", "cm_mcp", "serve"],
        "env": env,
    }
    if client_name == "vscode":
        entry["type"] = "stdio"
    return entry


def _client_payload_entry(client_name: str, base_entry: Dict[str, Any]) -> Dict[str, Any]:
    if client_name == "opencode":
        return {
            "type": "local",
            "command": [base_entry["command"], *base_entry["args"]],
            "environment": dict(base_entry.get("env") or {}),
            "disabled": False,
        }
    if client_name == "zed":
        return {
            "source": "custom",
            "command": {
                "path": base_entry["command"],
                "args": list(base_entry["args"]),
                "env": dict(base_entry.get("env") or {}),
            },
        }
    return base_entry


def _strip_jsonc(text: str) -> str:
    """Strip // and /* */ comments plus trailing commas while preserving strings."""
    if not text:
        return ""
    out: List[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] in "\r\n":
                    out.append(text[i])
                i += 1
            i += 2 if i + 1 < n else 0
            continue
        out.append(ch)
        i += 1
    stripped = "".join(out)

    out2: List[str] = []
    i = 0
    n = len(stripped)
    in_string = False
    while i < n:
        ch = stripped[i]
        if in_string:
            out2.append(ch)
            if ch == "\\" and i + 1 < n:
                out2.append(stripped[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out2.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and stripped[j] in " \t\r\n":
                j += 1
            if j < n and stripped[j] in "}]":
                i += 1
                continue
        out2.append(ch)
        i += 1
    return "".join(out2)


def _backup_file(path: Path) -> Optional[Path]:
    if not path.exists():
        return None
    stamp = time.strftime("%Y%m%d_%H%M%S")
    bak = path.with_name(f"{path.name}.bak.{stamp}")
    if bak.exists():
        bak = path.with_name(f"{path.name}.bak.{stamp}_{time.time_ns() % 1000000:06d}")
    shutil.copy2(path, bak)
    return bak


def _read_json_file(path: Path, jsonc: bool = False) -> Dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return {}
    if jsonc or path.suffix.lower() in {".jsonc"}:
        raw = _strip_jsonc(raw)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _write_json_file(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _upsert_json_path(
    path: Path,
    key_path: List[str],
    server_key: str,
    entry: Dict[str, Any],
    dry_run: bool,
    jsonc: bool = False,
) -> Dict[str, Any]:
    data = _read_json_file(path, jsonc=jsonc)
    node: Dict[str, Any] = data
    for segment in key_path:
        child = node.get(segment)
        if not isinstance(child, dict):
            child = {}
            node[segment] = child
        node = child
    node[server_key] = entry
    if key_path == ["mcp", "servers"]:
        mcp_node = data.get("mcp")
        if isinstance(mcp_node, dict):
            mcp_node.pop(server_key, None)
    bak_path = None
    if not dry_run:
        bak_path = _backup_file(path)
        _write_json_file(path, data)
    return {
        "configPath": str(path),
        "backupPath": str(bak_path) if bak_path else None,
        "format": "jsonc" if jsonc else "json",
    }


def _remove_json_path(
    path: Path,
    key_path: List[str],
    server_key: str,
    dry_run: bool,
    jsonc: bool = False,
    extra_flat_root: Optional[str] = None,
) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    raw = path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    try:
        data = _read_json_file(path, jsonc=jsonc)
    except Exception:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    node: Any = data
    for segment in key_path:
        if not isinstance(node, dict):
            node = None
            break
        node = node.get(segment)
    removed = isinstance(node, dict) and server_key in node
    if isinstance(node, dict) and server_key in node:
        node.pop(server_key, None)
    if extra_flat_root:
        root_node = data.get(extra_flat_root)
        if isinstance(root_node, dict) and server_key in root_node:
            root_node.pop(server_key, None)
            removed = True
    if not removed:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        _write_json_file(path, data)
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _format_toml_block(server_key: str, entry: Dict[str, Any]) -> str:
    py = json.dumps(entry["command"])
    args = ", ".join(json.dumps(a) for a in entry["args"])
    lines = [
        f"[mcp_servers.{server_key}]",
        f"command = {py}",
        f"args = [{args}]",
        "",
        f"[mcp_servers.{server_key}.env]",
    ]
    for k, v in (entry.get("env") or {}).items():
        lines.append(f"{k} = {json.dumps(v)}")
    return "\n".join(lines) + "\n"


def _strip_toml_server_block(text: str, server_key: str) -> Tuple[str, bool]:
    esc = re.escape(server_key)
    pattern = re.compile(
        rf"(?ms)^\[mcp_servers\.{esc}(?:\.env)?\]\r?\n(?:^(?!\[).*?(?:\r?\n|\Z))*",
    )
    new_text, n = pattern.subn("", text)
    return new_text.strip(), n > 0


def _upsert_codex_toml(path: Path, server_key: str, entry: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    existing = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    cleaned, _ = _strip_toml_server_block(existing, server_key)
    block = _format_toml_block(server_key, entry)
    updated = (cleaned + "\n\n" + block).lstrip() if cleaned else block
    bak_path = None
    if not dry_run:
        bak_path = _backup_file(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(updated, encoding="utf-8")
    return {"configPath": str(path), "backupPath": str(bak_path) if bak_path else None, "format": "toml"}


def _remove_codex_toml(path: Path, server_key: str, dry_run: bool) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    existing = path.read_text(encoding="utf-8-sig")
    cleaned, removed = _strip_toml_server_block(existing, server_key)
    if not removed:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        path.write_text((cleaned + "\n") if cleaned else "", encoding="utf-8")
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _yaml_quote(value: Any) -> str:
    return json.dumps(str(value), ensure_ascii=False)


def _build_dsh_block(entry: Dict[str, Any]) -> str:
    env = entry.get("env") or {}
    cwd = env.get("PYTHONPATH") or str(ROOT_DIR)
    lines = [
        _DSH_BEGIN,
        "- insert:",
        "    - id: mcp-compmaster",
        "      name: '@deepseek-ai/dsh-mcp-client'",
        "      config:",
        "        serverName: compmaster",
        "        transport: stdio",
        f"        command: {_yaml_quote(entry['command'])}",
        "        args:",
    ]
    for arg in entry.get("args") or []:
        lines.append(f"          - {_yaml_quote(arg)}")
    lines.append(f"        cwd: {_yaml_quote(cwd)}")
    lines.append("        env:")
    for k, v in env.items():
        lines.append(f"          {k}: {_yaml_quote(v)}")
    lines.append(_DSH_END)
    return "\n".join(lines) + "\n"


def _strip_dsh_block(text: str) -> Tuple[str, bool]:
    new_text, n = _DSH_BLOCK_RE.subn("", text)
    return new_text, n > 0


def _upsert_dsh_yaml(path: Path, entry: Dict[str, Any], dry_run: bool) -> Dict[str, Any]:
    existing = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    cleaned, _ = _strip_dsh_block(existing)
    block = _build_dsh_block(entry)
    if cleaned:
        if not cleaned.endswith(("\n", "\r\n")):
            cleaned += "\n"
        updated = cleaned + "\n" + block if not cleaned.endswith("\n\n") else cleaned + block
    else:
        updated = block
    bak_path = None
    if not dry_run:
        bak_path = _backup_file(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(updated, encoding="utf-8")
    return {"configPath": str(path), "backupPath": str(bak_path) if bak_path else None, "format": "yaml"}


def _remove_dsh_yaml(path: Path, dry_run: bool) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    existing = path.read_text(encoding="utf-8-sig")
    cleaned, removed = _strip_dsh_block(existing)
    if not removed:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        path.write_text(cleaned, encoding="utf-8")
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _build_yaml_entry(client_name: str, entry: Dict[str, Any]) -> List[str]:
    env = entry.get("env") or {}
    if client_name == "goose":
        lines = [
            "  compmaster:",
            '    name: "CompMaster"',
            '    type: "stdio"',
            f"    cmd: {_yaml_quote(entry['command'])}",
            "    args:",
        ]
        for arg in entry.get("args") or []:
            lines.append(f"      - {_yaml_quote(arg)}")
        lines.append("    envs:")
        for k, v in env.items():
            lines.append(f"      {k}: {_yaml_quote(v)}")
        lines.append("    enabled: true")
        return lines
    lines = [
        "  compmaster:",
        f"    command: {_yaml_quote(entry['command'])}",
        "    args:",
    ]
    for arg in entry.get("args") or []:
        lines.append(f"      - {_yaml_quote(arg)}")
    lines.append("    env:")
    for k, v in env.items():
        lines.append(f"      {k}: {_yaml_quote(v)}")
    return lines


def _find_yaml_section(lines: List[str], section: str) -> Tuple[Optional[int], int]:
    """Return (header_index, section_end_index) for a top-level YAML mapping key."""
    header = None
    for idx, line in enumerate(lines):
        if re.match(rf"^{re.escape(section)}\s*:\s*(?:\{{\s*\}})?\s*(?:#.*)?$", line):
            header = idx
            break
    if header is None:
        return None, len(lines)
    end = len(lines)
    for idx in range(header + 1, len(lines)):
        line = lines[idx]
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            end = idx
            break
    return header, end


def _strip_yaml_child_entry(lines: List[str], start: int, end: int, key: str) -> Tuple[List[str], bool]:
    out_prefix = lines[:start]
    region = lines[start:end]
    out_region: List[str] = []
    removed = False
    i = 0
    key_re = re.compile(rf"^(\s+)(?:{re.escape(key)}|\"{re.escape(key)}\"|'{re.escape(key)}')\s*:")
    while i < len(region):
        line = region[i]
        m = key_re.match(line)
        if m:
            removed = True
            child_indent = len(m.group(1))
            i += 1
            while i < len(region):
                nxt = region[i]
                if not nxt.strip():
                    i += 1
                    continue
                indent = len(nxt) - len(nxt.lstrip(" "))
                if indent > child_indent:
                    i += 1
                    continue
                break
            continue
        out_region.append(line)
        i += 1
    return out_prefix + out_region + lines[end:], removed


def _upsert_yaml_section(
    path: Path, section: str, key: str, entry_lines: List[str], dry_run: bool
) -> Dict[str, Any]:
    existing = path.read_text(encoding="utf-8-sig") if path.exists() else ""
    lines = existing.splitlines()
    header, _end = _find_yaml_section(lines, section)
    if header is None:
        new_lines = list(lines)
        if new_lines and new_lines[-1].strip():
            new_lines.append("")
        new_lines.append(f"{section}:")
        new_lines.extend(entry_lines)
        updated = "\n".join(new_lines) + "\n"
    else:
        # Recompute section end after normalizing header if it was an empty flow map.
        lines[header] = f"{section}:"
        header, end = _find_yaml_section(lines, section)
        cleaned, _ = _strip_yaml_child_entry(lines, (header or 0) + 1, end, key)
        header, end = _find_yaml_section(cleaned, section)
        insert_at = end if header is not None else len(cleaned)
        while insert_at > 0 and not cleaned[insert_at - 1].strip():
            insert_at -= 1
        new_lines = cleaned[:insert_at] + entry_lines + cleaned[insert_at:]
        updated = "\n".join(new_lines) + "\n"
    bak_path = None
    if not dry_run:
        bak_path = _backup_file(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(updated, encoding="utf-8")
    return {"configPath": str(path), "backupPath": str(bak_path) if bak_path else None, "format": "yaml"}


def _remove_yaml_section(path: Path, section: str, key: str, dry_run: bool) -> Dict[str, Any]:
    if not path.exists():
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    existing = path.read_text(encoding="utf-8-sig")
    lines = existing.splitlines()
    header, end = _find_yaml_section(lines, section)
    if header is None:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    cleaned, removed = _strip_yaml_child_entry(lines, header + 1, end, key)
    if not removed:
        return {"configPath": str(path), "status": "NOT_PRESENT"}
    if not dry_run:
        _backup_file(path)
        path.write_text("\n".join(cleaned) + ("\n" if cleaned else ""), encoding="utf-8")
    return {"configPath": str(path), "status": "REMOVED" if not dry_run else "WOULD_REMOVE"}


def _yaml_section_has_key(text: str, section: str, key: str) -> bool:
    lines = text.splitlines()
    header, end = _find_yaml_section(lines, section)
    if header is None:
        return False
    key_re = re.compile(rf"^\s+(?:{re.escape(key)}|\"{re.escape(key)}\"|'{re.escape(key)}')\s*:")
    for line in lines[header + 1 : end]:
        if key_re.match(line):
            return True
    return False


def is_client_configured(name: str, path: Path) -> bool:
    """Read-only truthful check whether `compmaster` is actually configured in the file."""
    try:
        p = Path(path)
        if not p.exists() or not p.is_file():
            return False
        if name == "codex":
            text = p.read_text(encoding="utf-8-sig", errors="replace")
            return bool(
                re.search(
                    r"(?m)^\s*\[mcp_servers\.(?:compmaster|\"compmaster\"|'compmaster')(?:\.env)?\]\s*$",
                    text,
                )
            )
        if name == "dsh":
            text = p.read_text(encoding="utf-8-sig", errors="replace")
            m = _DSH_BLOCK_RE.search(text)
            if not m:
                return False
            block = m.group(0)
            return bool(
                re.search(r"serverName\s*:\s*['\"]?compmaster['\"]?", block)
                and "mcp-compmaster" in block
            )
        if name in {"hermes", "goose"}:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
            section = "mcp_servers" if name == "hermes" else "extensions"
            return _yaml_section_has_key(text, section, SERVER_KEY)
        if name == "opencode":
            data = _read_json_file(p, jsonc=True)
            mcp = data.get("mcp")
            if not isinstance(mcp, dict):
                return False
            servers = mcp.get("servers")
            if isinstance(servers, dict) and SERVER_KEY in servers:
                return True
            return SERVER_KEY in mcp
        if name == "zed":
            data = _read_json_file(p, jsonc=True)
            servers = data.get("context_servers")
            return isinstance(servers, dict) and SERVER_KEY in servers
        if name == "antigravity":
            data = _read_json_file(p, jsonc=False)
            servers = data.get("mcpServers")
            if isinstance(servers, dict) and (SERVER_KEY in servers or "desktop" in servers):
                return True
            return SERVER_KEY in data or "desktop" in data
        root_key = "servers" if name == "vscode" else "mcpServers"
        jsonc = name in _JSONC_CLIENTS
        data = _read_json_file(p, jsonc=jsonc)
        servers = data.get(root_key)
        return isinstance(servers, dict) and SERVER_KEY in servers
    except Exception:
        return False


def _resolve_client_list(clients: Optional[str | List[str]], cfg_map: Dict[str, Path]) -> List[str]:
    if clients is None or clients == "auto":
        return detect_installed_clients(cfg_map)
    if clients == "configured":
        return [
            name
            for name in ALL_CLIENT_NAMES
            if cfg_map.get(name) is not None and is_client_configured(name, cfg_map[name])
        ]
    if clients == "all":
        return list(ALL_CLIENT_NAMES)
    raw = clients.split(",") if isinstance(clients, str) else list(clients)
    out: List[str] = []
    for c in raw:
        name = str(c).strip().lower()
        if not name:
            continue
        if name == "all":
            return list(ALL_CLIENT_NAMES)
        if name == "configured":
            for configured in ALL_CLIENT_NAMES:
                cfg_path = cfg_map.get(configured)
                if cfg_path is not None and is_client_configured(configured, cfg_path) and configured not in out:
                    out.append(configured)
            continue
        if name == "auto":
            for detected in detect_installed_clients(cfg_map):
                if detected not in out:
                    out.append(detected)
            continue
        if name not in cfg_map:
            raise ValueError(f"Unknown client '{name}'. Supported: {', '.join(ALL_CLIENT_NAMES)}")
        if name not in out:
            out.append(name)
    return out


def _install_one(
    name: str,
    path: Path,
    entry: Dict[str, Any],
    dry_run: bool,
) -> Dict[str, Any]:
    if name == "codex":
        return _upsert_codex_toml(path, SERVER_KEY, entry, dry_run=dry_run)
    if name == "dsh":
        return _upsert_dsh_yaml(path, entry, dry_run=dry_run)
    if name in {"hermes", "goose"}:
        section = "mcp_servers" if name == "hermes" else "extensions"
        return _upsert_yaml_section(
            path, section, SERVER_KEY, _build_yaml_entry(name, entry), dry_run=dry_run
        )
    payload = _client_payload_entry(name, entry)
    if name == "opencode":
        return _upsert_json_path(path, ["mcp", "servers"], SERVER_KEY, payload, dry_run=dry_run, jsonc=True)
    if name == "vscode":
        return _upsert_json_path(path, ["servers"], SERVER_KEY, payload, dry_run=dry_run, jsonc=True)
    if name == "zed":
        return _upsert_json_path(path, ["context_servers"], SERVER_KEY, payload, dry_run=dry_run, jsonc=True)
    return _upsert_json_path(
        path,
        ["mcpServers"],
        SERVER_KEY,
        payload,
        dry_run=dry_run,
        jsonc=name in _JSONC_CLIENTS,
    )


def _uninstall_one(name: str, path: Path, dry_run: bool) -> Dict[str, Any]:
    if name == "codex":
        return _remove_codex_toml(path, SERVER_KEY, dry_run=dry_run)
    if name == "dsh":
        return _remove_dsh_yaml(path, dry_run=dry_run)
    if name == "hermes":
        return _remove_yaml_section(path, "mcp_servers", SERVER_KEY, dry_run=dry_run)
    if name == "goose":
        return _remove_yaml_section(path, "extensions", SERVER_KEY, dry_run=dry_run)
    if name == "opencode":
        return _remove_json_path(
            path, ["mcp", "servers"], SERVER_KEY, dry_run=dry_run, jsonc=True, extra_flat_root="mcp"
        )
    if name == "vscode":
        return _remove_json_path(path, ["servers"], SERVER_KEY, dry_run=dry_run, jsonc=True)
    if name == "zed":
        return _remove_json_path(path, ["context_servers"], SERVER_KEY, dry_run=dry_run, jsonc=True)
    return _remove_json_path(
        path,
        ["mcpServers"],
        SERVER_KEY,
        dry_run=dry_run,
        jsonc=name in _JSONC_CLIENTS,
    )


def _resolve_skill_map(
    config_overrides: Optional[Dict[str, Path]],
    skill_overrides: Optional[Dict[str, Optional[Path]]],
) -> Optional[Dict[str, Optional[Path]]]:
    """Resolve skill destinations while preventing isolated tests from touching real user dirs."""
    if skill_overrides is not None:
        return skill_overrides
    if config_overrides is not None:
        return None
    return skill_sync.default_skill_dirs()


def install_clients(
    clients: Optional[str | List[str]] = "auto",
    dry_run: bool = False,
    unified_state: bool = False,
    python_exe: Optional[str] = None,
    root_dir: Path = ROOT_DIR,
    config_overrides: Optional[Dict[str, Path]] = None,
    sync_skill: bool = True,
    skill_overrides: Optional[Dict[str, Optional[Path]]] = None,
) -> Dict[str, Any]:
    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)
    skill_map = _resolve_skill_map(config_overrides, skill_overrides)

    targets = _resolve_client_list(clients, cfg_map)
    results: Dict[str, Any] = {}
    for name in targets:
        path = cfg_map[name]
        base_entry = build_mcp_entry(name, python_exe=python_exe, root_dir=root_dir, unified_state=unified_state)
        info = _install_one(name, path, base_entry, dry_run=dry_run)
        if sync_skill:
            if skill_map is None or (skill_overrides is not None and name not in skill_overrides):
                info["skillSync"] = {"status": "SKIPPED_ISOLATED", "supported": False}
            else:
                info["skillSync"] = skill_sync.sync_client_skill(
                    name,
                    skill_map.get(name),
                    root_dir,
                    dry_run=dry_run,
                )
        results[name] = {"status": "WOULD_INSTALL" if dry_run else "INSTALLED", **info}

    return {
        "ok": True,
        "dryRun": dry_run,
        "unifiedState": unified_state,
        "clients": results,
    }


def uninstall_clients(
    clients: Optional[str | List[str]] = "auto",
    dry_run: bool = False,
    config_overrides: Optional[Dict[str, Path]] = None,
    remove_skill: bool = True,
    skill_overrides: Optional[Dict[str, Optional[Path]]] = None,
) -> Dict[str, Any]:
    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)
    skill_map = _resolve_skill_map(config_overrides, skill_overrides)
    targets = _resolve_client_list(clients, cfg_map)
    results: Dict[str, Any] = {}
    for name in targets:
        path = cfg_map[name]
        info = _uninstall_one(name, path, dry_run=dry_run)
        if remove_skill:
            if skill_map is None or (skill_overrides is not None and name not in skill_overrides):
                info["skillSync"] = {"status": "SKIPPED_ISOLATED", "supported": False}
            else:
                info["skillSync"] = skill_sync.remove_client_skill(
                    name,
                    skill_map.get(name),
                    dry_run=dry_run,
                )
        results[name] = info
    return {"ok": True, "dryRun": dry_run, "clients": results}


def sync_skills(
    clients: Optional[str | List[str]] = "configured",
    dry_run: bool = False,
    root_dir: Path = ROOT_DIR,
    config_overrides: Optional[Dict[str, Path]] = None,
    skill_overrides: Optional[Dict[str, Optional[Path]]] = None,
) -> Dict[str, Any]:
    """Synchronize the computer-use skill bundle into selected harness directories."""
    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)
    if clients is None:
        clients = "configured"
    targets = _resolve_client_list(clients, cfg_map)
    skill_map = _resolve_skill_map(config_overrides, skill_overrides)
    results: Dict[str, Any] = {}
    for name in targets:
        if skill_map is None or (skill_overrides is not None and name not in skill_overrides):
            results[name] = {"status": "SKIPPED_ISOLATED", "supported": False}
        else:
            results[name] = skill_sync.sync_client_skill(
                name,
                skill_map.get(name),
                root_dir,
                dry_run=dry_run,
            )
    return {
        "ok": True,
        "dryRun": bool(dry_run),
        "clients": results,
    }


def _binary_low_integrity(exe_path: Path) -> bool:
    try:
        if not exe_path.exists():
            return False
        creationflags = 0x08000000 if os.name == "nt" else 0
        proc = subprocess.run(
            ["icacls", str(exe_path)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2,
            creationflags=creationflags if os.name == "nt" else 0,
        )
        out = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        return "low mandatory level" in out.lower()
    except Exception:
        return False


def check_binary_integrity_labels(root_dir: Path = ROOT_DIR) -> Dict[str, Any]:
    """Detect Windows NTFS Low Mandatory Level labels on compiled engine binaries."""
    if os.name != "nt":
        return {
            "supported": False,
            "ok": True,
            "lowIntegrityBinaries": [],
            "remediation": "",
        }
    root = Path(root_dir)
    candidates = [
        root / "engine" / "CmEngine" / "bin" / "Release" / "net9.0-windows" / "CmEngine.exe",
        lifecycle.get_guard_path(root),
        lifecycle.get_tray_path(root),
    ]
    low: List[str] = []
    for exe in candidates:
        if exe.exists() and _binary_low_integrity(exe):
            low.append(str(exe))
    remediation = "\n".join(
        f'icacls "{path}" /setintegritylevel Medium' for path in low
    )
    return {
        "supported": True,
        "ok": len(low) == 0,
        "lowIntegrityBinaries": low,
        "remediation": remediation,
    }


def _check_chrome_native_host() -> Dict[str, Any]:
    if os.name != "nt":
        return {"supported": False}
    try:
        import winreg  # type: ignore

        key_path = r"Software\Google\Chrome\NativeMessagingHosts\com.compmaster.bridge"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            manifest_path, _ = winreg.QueryValueEx(key, "")
        return {"supported": True, "registered": True, "manifestPath": manifest_path, "manifestExists": Path(manifest_path).exists()}
    except FileNotFoundError:
        return {"supported": True, "registered": False}
    except Exception as exc:
        return {"supported": True, "registered": False, "error": str(exc)}


def run_doctor(root_dir: Path = ROOT_DIR, config_overrides: Optional[Dict[str, Path]] = None) -> Dict[str, Any]:
    from cm_mcp._cli import cm

    state_dir = get_state_dir()
    eff_state = lifecycle.resolve_active_state_dir(state_dir, root_dir)
    engine_exe = cm.get_engine_path()
    guard_exe = lifecycle.get_guard_path(root_dir)
    tray_exe = lifecycle.get_tray_path(root_dir)
    ping_res = lifecycle._ping_daemon(eff_state, timeout_s=0.35)

    cfg_map = default_client_paths()
    if config_overrides:
        cfg_map.update(config_overrides)

    skill_map = skill_sync.default_skill_dirs()
    client_status: Dict[str, Any] = {}
    for name, path in cfg_map.items():
        meta = CLIENT_DISPLAY_META.get(name, {})
        client_status[name] = {
            "displayName": meta.get("displayName", name),
            "format": meta.get("format", "json"),
            "category": meta.get("category", "cli"),
            "configPath": str(path),
            "configExists": path.exists(),
            "parentExists": path.parent.exists(),
            "detected": bool(is_client_detected(name, path)),
            "configured": bool(is_client_configured(name, path)),
            "skillSync": skill_sync.inspect_client_skill(name, skill_map.get(name), root_dir),
        }

    return {
        "ok": engine_exe.exists() and guard_exe.exists(),
        "version": __version__,
        "python": sys.version.split()[0],
        "pythonExecutable": sys.executable,
        "rootDir": str(root_dir),
        "stateDir": str(eff_state),
        "binaries": {
            "cmEnginePath": str(engine_exe),
            "cmEngineExists": engine_exe.exists(),
            "cmGuardPath": str(guard_exe),
            "cmGuardExists": guard_exe.exists(),
            "cmTrayPath": str(tray_exe),
            "cmTrayExists": tray_exe.exists(),
        },
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "killSwitchActive": (eff_state / "KILL_SWITCH").exists(),
        "groundingVlm": get_grounding_status_public(),
        "liveClientLeases": lifecycle.list_live_client_leases(eff_state),
        "chromeNativeHost": _check_chrome_native_host(),
        "binaryIntegrity": check_binary_integrity_labels(root_dir),
        "clients": client_status,
    }

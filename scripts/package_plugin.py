"""Clean Antigravity Plugin Packager & Validator (scripts/package_plugin.py)."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import zipfile
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent

ALLOWED_PLUGIN_JSON_KEYS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}

FORBIDDEN_PATH_PARTS = {
    ".cm_state",
    ".cu_state",
    "__pycache__",
    ".git",
    "dist",
    "obj",
}

FORBIDDEN_SUFFIXES = (".pyc", ".pyo", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".tmp")
FORBIDDEN_FILENAMES = {"session.key", ".env", "worm_anchor.sha256", "daemon_audit.jsonl", "pip_session.json", "policy_profile.json", "watchdog.pid", "guard.pid", "daemon.heartbeat", "token_metrics.jsonl", "token_dashboard.html", "control_center.json", "mcp_http.token", "status_overlay.json", "aura_state.json"}

CONTROL_CENTER_PACKAGE_REQUIRED = (
    "cm_mcp/control_center/__init__.py",
    "cm_mcp/control_center/server.py",
    "cm_mcp/control_center/auth.py",
    "cm_mcp/control_center/common.py",
    "cm_mcp/control_center/settings.py",
    "cm_mcp/control_center/state.py",
    "cm_mcp/control_center/diagnostics.py",
    "cm_mcp/control_center/renderer.py",
    "cm_mcp/control_center/routes/__init__.py",
    "cm_mcp/control_center/routes/state.py",
    "cm_mcp/control_center/routes/policy.py",
    "cm_mcp/control_center/routes/clients.py",
    "cm_mcp/control_center/routes/updates.py",
    "cm_mcp/control_center/routes/skills.py",
    "cm_mcp/control_center/routes/apps.py",
    "cm_mcp/control_center/routes/system.py",
    "cm_mcp/control_center/static/index.html",
    "cm_mcp/control_center/static/styles.css",
    "cm_mcp/control_center/static/app.js",
    "cm_mcp/control_center/static/locked.html",
    "cm_mcp/control_center/i18n/__init__.py",
    "cm_mcp/control_center/i18n/loader.py",
    "cm_mcp/control_center/i18n/en.json",
    "cm_mcp/control_center/i18n/vi.json",
    "cm_mcp/control_center/i18n/zh.json",
)


def _is_forbidden(rel: Path) -> bool:
    parts_low = {p.lower() for p in rel.parts}
    if parts_low & FORBIDDEN_PATH_PARTS:
        return True
    # Never bundle the external Azure WAA orchestrator (also avoids reading its tree).
    low_parts = [p.lower() for p in rel.parts]
    if len(low_parts) >= 2 and low_parts[0] == "scripts" and low_parts[1] == "azure_waa":
        return True
    if "debug" in parts_low and "bin" in parts_low:
        return True
    name_low = rel.name.lower()
    if name_low in FORBIDDEN_FILENAMES or name_low.startswith(".env."):
        return True
    if any(name_low.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
        return True
    return False


def _copy_engine_shared_files(source_root: Path, stage_dir: Path) -> None:
    """Include engine-wide build files required by the linked Shared sources."""
    for rel in ("Directory.Build.props", "CompMaster.sln", "Shared/CmEnv.cs"):
        src = source_root / "engine" / rel
        if not src.is_file():
            continue
        dest = stage_dir / "engine" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)


def validate_plugin_package(zip_path: Path) -> Dict[str, Any]:
    """Validate zip bundle contents, plugin.json schema, and zero secret/runtime leakage."""
    errors: List[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n.replace("\\", "/") for n in zf.namelist() if not n.endswith("/")]
        if not names:
            return {"ok": False, "errors": ["Empty zip archive."]}

        # Strip common top folder if present
        first_seg = names[0].split("/", 1)[0]
        rel_map = {}
        for n in names:
            rel = n.split("/", 1)[1] if "/" in n and n.startswith(first_seg + "/") else n
            rel_map[rel] = n

        required = [
            "plugin.json",
            "hooks.json",
            "mcp_config.json",
            "cm.cmd",
            "README.md",
            "assets/logo.svg",
            "rules/AGENTS.md",
            "skills/computer-use/SKILL.md",
            "cm_mcp/_cli/__init__.py",
            "cm_mcp/_cli/cm.py",
            "cm_mcp/_cli/policy.py",
            "cm_mcp/_cli/policy_profile.py",
            "cm_mcp/_cli/app_consent.py",
            "cm_mcp/_cli/policy_rules.json",
            "cm_mcp/_cli/token_telemetry.py",
            "hooks/pre_tool_guard.py",
            "cm_mcp/__init__.py",
            "cm_mcp/cli.py",
            "cm_mcp/server.py",
            "cm_mcp/bootstrap.py",
            *CONTROL_CENTER_PACKAGE_REQUIRED,
            "cm_mcp/protocol.py",
            "cm_mcp/lifecycle.py",
            "cm_mcp/registry.py",
            "cm_mcp/resources.py",
            "cm_mcp/prompts.py",
            "cm_mcp/setup_clients.py",
            "cm_mcp/transports/stdio.py",
            "cm_mcp/transports/http_local.py",
            "cm_mcp/backends/windows.py",
            "pyproject.toml",
            "cm-mcp.cmd",
            "cm_mcp/_daemon/__init__.py",
            "browser-extension/manifest.json",
            "engine/CmEngine/bin/Release/net9.0-windows/CmEngine.exe",
            "engine/CmGuard/bin/Release/net9.0-windows/CmGuard.exe",
            "engine/CmTray/bin/Release/net9.0-windows/CmTray.exe",
            "engine/Directory.Build.props",
            "engine/CompMaster.sln",
            "engine/Shared/CmEnv.cs",
        ]
        for req in required:
            if req not in rel_map:
                errors.append(f"Missing required plugin file: {req}")

        # Validate zero forbidden files inside package
        for rel_str in rel_map:
            if _is_forbidden(Path(rel_str)):
                errors.append(f"Forbidden runtime/secret file leaked into package: {rel_str}")
            if rel_str.startswith(("cli/", "daemon/", "mcp/")):
                errors.append(f"Legacy root namespace leaked into package (use cm_mcp): {rel_str}")

        # Validate plugin.json schema
        if "plugin.json" in rel_map:
            try:
                pj = json.loads(zf.read(rel_map["plugin.json"]).decode("utf-8-sig"))
                unknown = set(pj.keys()) - ALLOWED_PLUGIN_JSON_KEYS
                if unknown:
                    errors.append(f"Disallowed top-level plugin.json keys: {sorted(unknown)}")
                if not pj.get("name") or not pj.get("description"):
                    errors.append("plugin.json requires non-empty name and description.")
                logo = pj.get("logo")
                if logo and logo not in rel_map:
                    errors.append(f"plugin.json logo '{logo}' not bundled in archive.")
            except Exception as exc:
                errors.append(f"Invalid plugin.json: {exc}")

        # Validate mcp_config.json schema
        if "mcp_config.json" in rel_map:
            try:
                mc = json.loads(zf.read(rel_map["mcp_config.json"]).decode("utf-8-sig"))
                if not isinstance(mc.get("mcpServers"), dict) or not mc["mcpServers"]:
                    errors.append("mcp_config.json requires a non-empty mcpServers object.")
            except Exception as exc:
                errors.append(f"Invalid mcp_config.json: {exc}")

        # Validate rules/AGENTS.md has no YAML frontmatter
        if "rules/AGENTS.md" in rel_map:
            rules_txt = zf.read(rel_map["rules/AGENTS.md"]).decode("utf-8-sig").lstrip()
            if rules_txt.startswith("---"):
                errors.append("rules/AGENTS.md must be plain markdown without YAML frontmatter.")

    return {"ok": len(errors) == 0, "fileCount": len(names), "errors": errors}


def build_plugin_package(out_dir: Path, source_root: Path = ROOT_DIR) -> Dict[str, Any]:
    plugin_meta = json.loads((source_root / "plugin.json").read_text(encoding="utf-8-sig"))
    name = str(plugin_meta.get("name") or "compmaster")
    version = str(plugin_meta.get("version") or "1.0.0")
    bundle_name = f"{name}-v{version}"

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / bundle_name
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    root_files = ["plugin.json", "hooks.json", "mcp_config.json", "cm.cmd", "cm-mcp.cmd", "pyproject.toml", "README.md", "NuGet.Config"]
    for rf in root_files:
        src = source_root / rf
        if src.exists():
            shutil.copy2(src, stage_dir / rf)

    copy_dirs = ["assets", "rules", "skills", "hooks", "cm_mcp", "browser-extension", "scripts"]
    for dname in copy_dirs:
        src_dir = source_root / dname
        if not src_dir.exists():
            continue
        for fpath in src_dir.rglob("*"):
            if fpath.is_dir():
                continue
            rel = fpath.relative_to(source_root)
            if _is_forbidden(rel):
                continue
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)

    # Include CmEngine & CmGuard C# sources/csproj + Release build binaries (exclude obj/ & bin/Debug)
    for proj_name in ("CmEngine", "CmGuard", "CmTray"):
        engine_dir = source_root / "engine" / proj_name
        if not engine_dir.exists():
            continue
        for fpath in engine_dir.glob("*"):
            if fpath.is_file():
                if proj_name == "CmEngine" and fpath.name == "WpfTestBench.cs":
                    continue
                rel = fpath.relative_to(source_root)
                if not _is_forbidden(rel):
                    dest = stage_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fpath, dest)

        rel_bin = engine_dir / "bin" / "Release" / "net9.0-windows"
        if rel_bin.exists():
            for fpath in rel_bin.rglob("*"):
                if fpath.is_file():
                    rel = fpath.relative_to(source_root)
                    if not _is_forbidden(rel):
                        dest = stage_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(fpath, dest)
    _copy_engine_shared_files(source_root, stage_dir)

    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists():
        zip_path.unlink()

    sha_lines: List[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(stage_dir.rglob("*")):
            if fpath.is_dir():
                continue
            arcname = f"{bundle_name}/{fpath.relative_to(stage_dir).as_posix()}"
            zf.write(fpath, arcname)
            digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
            sha_lines.append(f"{digest}  {arcname}")

    zip_digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_lines.append(f"{zip_digest}  {zip_path.name}")
    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")

    validation = validate_plugin_package(zip_path)
    return {
        "ok": validation["ok"],
        "bundleName": bundle_name,
        "stageDir": str(stage_dir),
        "zipPath": str(zip_path),
        "sumsPath": str(sums_path),
        "zipSha256": zip_digest,
        "validation": validation,
    }


def build_mcp_bundle(out_dir: Path, source_root: Path = ROOT_DIR) -> Dict[str, Any]:
    """Build standalone Universal MCP distribution archive (`compmaster-mcp-vX.Y.Z.zip`)."""
    plugin_meta = json.loads((source_root / "plugin.json").read_text(encoding="utf-8-sig"))
    version = str(plugin_meta.get("version") or "2.0.0")
    bundle_name = f"compmaster-mcp-v{version}"

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = out_dir / bundle_name
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    for rf in ["pyproject.toml", "cm-mcp.cmd", "cm.cmd", "README.md", "NuGet.Config"]:
        src = source_root / rf
        if src.exists():
            shutil.copy2(src, stage_dir / rf)

    for dname in ["cm_mcp", "hooks", "browser-extension", "scripts"]:
        src_dir = source_root / dname
        if not src_dir.exists():
            continue
        for fpath in src_dir.rglob("*"):
            if fpath.is_dir():
                continue
            rel = fpath.relative_to(source_root)
            if _is_forbidden(rel):
                continue
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)

    for proj_name in ("CmEngine", "CmGuard", "CmTray"):
        engine_dir = source_root / "engine" / proj_name
        if not engine_dir.exists():
            continue
        for fpath in engine_dir.glob("*"):
            if fpath.is_file():
                if proj_name == "CmEngine" and fpath.name == "WpfTestBench.cs":
                    continue
                rel = fpath.relative_to(source_root)
                if not _is_forbidden(rel):
                    dest = stage_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fpath, dest)
        rel_bin = engine_dir / "bin" / "Release" / "net9.0-windows"
        if rel_bin.exists():
            for fpath in rel_bin.rglob("*"):
                if fpath.is_file():
                    rel = fpath.relative_to(source_root)
                    if not _is_forbidden(rel):
                        dest = stage_dir / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(fpath, dest)
    _copy_engine_shared_files(source_root, stage_dir)

    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists():
        zip_path.unlink()

    sha_lines: List[str] = []
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(stage_dir.rglob("*")):
            if fpath.is_dir():
                continue
            arcname = f"{bundle_name}/{fpath.relative_to(stage_dir).as_posix()}"
            zf.write(fpath, arcname)
            digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
            sha_lines.append(f"{digest}  {arcname}")

    zip_digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_lines.append(f"{zip_digest}  {zip_path.name}")
    sums_path = out_dir / "SHA256SUMS.txt"
    existing: Dict[str, str] = {}
    if sums_path.exists():
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            parts = line.split("  ", 1)
            if len(parts) == 2:
                existing[parts[1]] = line
    for line in sha_lines:
        parts = line.split("  ", 1)
        if len(parts) == 2:
            existing[parts[1]] = line
    sums_path.write_text("\n".join(existing.values()) + "\n", encoding="utf-8")

    errors: List[str] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n.replace("\\", "/") for n in zf.namelist() if not n.endswith("/")]
        rels = {n.split("/", 1)[1] if "/" in n else n for n in names}
        for req in (
            "pyproject.toml",
            "cm-mcp.cmd",
            "cm.cmd",
            "cm_mcp/_cli/__init__.py",
            "cm_mcp/_cli/cm.py",
            "cm_mcp/_cli/policy_rules.json",
            "cm_mcp/cli.py",
            "cm_mcp/server.py",
            "cm_mcp/bootstrap.py",
            "cm_mcp/_daemon/__init__.py",
            *CONTROL_CENTER_PACKAGE_REQUIRED,
            "cm_mcp/protocol.py",
            "engine/CmEngine/bin/Release/net9.0-windows/CmEngine.exe",
            "engine/CmGuard/bin/Release/net9.0-windows/CmGuard.exe",
            "engine/CmTray/bin/Release/net9.0-windows/CmTray.exe",
            "engine/Directory.Build.props",
            "engine/CompMaster.sln",
            "engine/Shared/CmEnv.cs",
        ):
            if req not in rels:
                errors.append(f"Missing required standalone MCP file: {req}")
        for r in rels:
            if _is_forbidden(Path(r)):
                errors.append(f"Forbidden file leaked into MCP package: {r}")
            if r.startswith(("cli/", "daemon/", "mcp/")):
                errors.append(f"Legacy root namespace leaked into MCP package (use cm_mcp): {r}")

    return {
        "ok": len(errors) == 0,
        "bundleName": bundle_name,
        "stageDir": str(stage_dir),
        "zipPath": str(zip_path),
        "sumsPath": str(sums_path),
        "zipSha256": zip_digest,
        "validation": {"ok": len(errors) == 0, "fileCount": len(names), "errors": errors},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Package CompMaster Antigravity Plugin & Standalone Universal MCP")
    parser.add_argument("--out-dir", default=str(ROOT_DIR / "dist"))
    parser.add_argument("--target", choices=["antigravity", "mcp", "all"], default="antigravity")
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    if args.target == "antigravity":
        res = build_plugin_package(out_dir)
    elif args.target == "mcp":
        res = build_mcp_bundle(out_dir)
    else:
        res_ag = build_plugin_package(out_dir)
        res_mcp = build_mcp_bundle(out_dir)
        res = {
            "ok": bool(res_ag.get("ok") and res_mcp.get("ok")),
            "antigravity": res_ag,
            "mcp": res_mcp,
        }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())

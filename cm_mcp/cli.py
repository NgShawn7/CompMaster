"""Universal CLI entrypoint for CompMaster MCP (`cm-mcp` / `python -m cm_mcp`)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import List, Optional

from cm_mcp import __version__, autostart, lifecycle
from cm_mcp.control_center import (
    DEFAULT_CONTROL_CENTER_PORT,
    normalize_language,
    read_ui_settings,
    serve_control_center,
    write_ui_settings,
)
from cm_mcp.paths import ROOT_DIR, get_state_dir
from cm_mcp.protocol import McpServer
from cm_mcp.setup_clients import (
    ALL_CLIENT_NAMES,
    install_clients,
    run_doctor,
    sync_skills,
    uninstall_clients,
)
from cm_mcp.transports import serve_http, serve_stdio
from cm_mcp.updater import (
    apply_staged_update,
    check_for_updates,
    detect_install_kind,
    download_and_verify_release,
    get_update_status,
    has_system_profile,
)

_CLIENT_LIST_HELP = ", ".join(ALL_CLIENT_NAMES)
_SUBCOMMANDS = {
    "serve",
    "install",
    "uninstall",
    "doctor",
    "sync-skills",
    "register-chrome",
    "control-center",
    "dashboard",
    "autostart",
    "update",
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cm-mcp",
        description="Local-First Windows Desktop & Browser Universal MCP Server.",
    )
    parser.add_argument("--version", action="version", version=f"cm-mcp {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the MCP server (default: stdio)")
    p_serve.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=38451)
    p_serve.add_argument("--token", default=None)
    p_serve.add_argument("--state-dir", default=None)
    p_serve.add_argument("--keep-daemon", action="store_true")
    p_serve.add_argument("--client-name", default=None)

    p_inst = sub.add_parser("install", help="Register compmaster into installed MCP harnesses (16 supported)")
    p_inst.add_argument(
        "--clients",
        default="auto",
        help=f"auto | all | comma-separated list ({_CLIENT_LIST_HELP})",
    )
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.add_argument("--unified-state", action="store_true", help="Pin CM_STATE_DIR to shared AppData path across all clients")
    p_inst.add_argument("--no-sync-skill", action="store_true", help="Skip syncing the computer-use skill bundle")

    p_uninst = sub.add_parser("uninstall", help="Remove compmaster from MCP harness configs (16 supported)")
    p_uninst.add_argument(
        "--clients",
        default="auto",
        help=f"auto | all | comma-separated list ({_CLIENT_LIST_HELP})",
    )
    p_uninst.add_argument("--dry-run", action="store_true")
    p_uninst.add_argument("--keep-skill", action="store_true", help="Keep managed computer-use skill files")

    p_sync_skills = sub.add_parser("sync-skills", help="Sync the computer-use skill bundle into harness skill directories")
    p_sync_skills.add_argument(
        "--clients",
        default="configured",
        help=f"configured | auto | all | comma-separated list ({_CLIENT_LIST_HELP})",
    )
    p_sync_skills.add_argument("--dry-run", action="store_true")

    sub.add_parser("doctor", help="Inspect runtime binaries, state dir, Chrome bridge & MCP clients")

    p_chrome = sub.add_parser("register-chrome", help="Register Chrome Native Messaging host for Chrome MV3 extension")
    p_chrome.add_argument("--extension-id", required=True)
    p_chrome.add_argument("--state-dir", default=None)
    p_chrome.add_argument("--dry-run", action="store_true")

    p_cc = sub.add_parser("control-center", help="Run the localhost Control Center web server")
    p_cc.add_argument("--state-dir", default=None)
    p_cc.add_argument("--port", type=int, default=DEFAULT_CONTROL_CENTER_PORT)
    p_cc.add_argument("--no-tray", action="store_true")

    p_dash = sub.add_parser("dashboard", help="Launch Control Center + System Tray and open in browser")
    p_dash.add_argument("--state-dir", default=None)
    p_dash.add_argument("--no-tray", action="store_true")
    p_dash.add_argument("--no-open", action="store_true")

    p_auto = sub.add_parser("autostart", help="Manage per-user Windows logon auto-start for Control Center")
    p_auto.add_argument("action", choices=["enable", "disable", "status"], nargs="?", default="status")
    p_auto.add_argument("--port", type=int, default=DEFAULT_CONTROL_CENTER_PORT)
    p_auto.add_argument("--state-dir", default=None)
    p_auto.add_argument("--no-tray", action="store_true")

    p_upd = sub.add_parser("update", help="Check for updates, view status, or manage opt-in safe self-update")
    upd_sub = p_upd.add_subparsers(dest="update_action", required=True)
    upd_sub.add_parser("check", help="Query GitHub Releases for the latest version (network)")
    upd_sub.add_parser("status", help="Show cached update status (read-only, no network)")
    p_upd_apply = upd_sub.add_parser("apply", help="Download, verify SHA-256, stage, and apply a release")
    p_upd_apply.add_argument("--version", default=None, help="Target version tag, e.g. v3.0.0")
    p_upd_apply.add_argument("--dry-run", action="store_true", help="Verify staged payload without modifying files")
    p_upd_apply.add_argument("--port", type=int, default=DEFAULT_CONTROL_CENTER_PORT)
    p_upd_cfg = upd_sub.add_parser("config", help="Configure opt-in auto-check / auto-apply")
    p_upd_cfg.add_argument("--auto-check", choices=["on", "off"], default=None)
    p_upd_cfg.add_argument("--auto-apply", choices=["on", "off"], default=None)
    return parser


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _run_update_command(args: argparse.Namespace) -> int:
    sd = get_state_dir()
    action = str(getattr(args, "update_action", "") or "").strip().lower()

    if action == "status":
        res = get_update_status(sd, ROOT_DIR, __version__)
        _print_json(res)
        return 0

    if action == "check":
        res = check_for_updates(sd, ROOT_DIR, __version__, force=True)
        _print_json(res)
        return 0 if res.get("ok") else 2

    if action == "config":
        current = read_ui_settings(sd)
        auto_check = current["autoCheckUpdates"]
        auto_apply = current["autoApplyUpdates"]
        changed = False
        if args.auto_check is not None:
            auto_check = args.auto_check == "on"
            changed = True
        if args.auto_apply is not None:
            auto_apply = args.auto_apply == "on"
            changed = True
        if not changed:
            _print_json(
                {
                    "ok": True,
                    "status": "UPDATE_CONFIG",
                    "language": current["language"],
                    "autoCheckUpdates": auto_check,
                    "autoApplyUpdates": auto_apply,
                    "installKind": detect_install_kind(ROOT_DIR),
                }
            )
            return 0
        if args.auto_apply is not None and auto_apply is True:
            if has_system_profile():
                _print_json(
                    {
                        "ok": False,
                        "status": "SYSTEM_PROFILE_LOCKED",
                        "detail": "A system-wide ProgramData policy profile locks self-update.",
                    }
                )
                return 1
            if detect_install_kind(ROOT_DIR) == "git":
                _print_json(
                    {
                        "ok": False,
                        "status": "GIT_CHECKOUT_PROTECTED",
                        "detail": "Git checkouts are updated with git pull; auto-apply is disabled.",
                    }
                )
                return 1
        updated = write_ui_settings(
            sd,
            auto_check_updates=auto_check,
            auto_apply_updates=auto_apply,
        )
        _print_json(
            {
                "ok": True,
                "status": "UPDATE_CONFIG_UPDATED",
                "language": normalize_language(updated.get("language")),
                "autoCheckUpdates": bool(updated.get("autoCheckUpdates")),
                "autoApplyUpdates": bool(updated.get("autoApplyUpdates")),
                "installKind": detect_install_kind(ROOT_DIR),
            }
        )
        return 0

    if action == "apply":
        requested_ver = str(args.version or "").strip()
        if detect_install_kind(ROOT_DIR) == "git" or has_system_profile():
            target_ver = requested_ver.lstrip("vV") or __version__
            res = apply_staged_update(
                sd,
                ROOT_DIR,
                target_ver,
                dry_run=bool(args.dry_run),
                port=int(args.port),
            )
            _print_json(res)
            return 0 if res.get("ok") else 1

        info: dict = {}
        if requested_ver:
            ver_norm = requested_ver.lstrip("vV")
        else:
            info = check_for_updates(sd, ROOT_DIR, __version__, force=True)
            if not info.get("ok"):
                _print_json(info)
                return 2
            ver_norm = str(info.get("latestVersion") or str(info.get("latestTag") or "").lstrip("vV")).strip()
            if not ver_norm:
                _print_json({"ok": False, "status": "NO_RELEASE_FOUND"})
                return 1
            staging_payload = sd / "updates" / "staging" / f"v{ver_norm}" / "payload"
            if not info.get("updateAvailable") and not staging_payload.is_dir():
                _print_json(
                    {
                        "ok": True,
                        "status": "UP_TO_DATE",
                        "updateAvailable": False,
                        "currentVersion": __version__,
                        "latestVersion": info.get("latestVersion"),
                        "latestTag": info.get("latestTag"),
                        "installKind": info.get("installKind"),
                    }
                )
                return 0

        staging_payload = sd / "updates" / "staging" / f"v{ver_norm}" / "payload"
        if not staging_payload.is_dir():
            if not info:
                info = check_for_updates(sd, ROOT_DIR, __version__, force=True)
            if not info.get("ok"):
                _print_json(info)
                return 2
            latest_norm = str(info.get("latestTag") or info.get("latestVersion") or "").lstrip("vV")
            if requested_ver and latest_norm and latest_norm != ver_norm:
                _print_json(
                    {
                        "ok": False,
                        "status": "VERSION_NOT_AVAILABLE",
                        "detail": f"Only the latest GitHub release ({latest_norm}) can be downloaded automatically.",
                        "requestedVersion": ver_norm,
                        "latestVersion": latest_norm,
                    }
                )
                return 1
            if not info.get("zipAssetUrl"):
                _print_json(
                    {
                        "ok": False,
                        "status": "ASSET_NOT_FOUND",
                        "detail": "No matching release zip asset was found.",
                    }
                )
                return 1
            dl = download_and_verify_release(sd, ROOT_DIR, info)
            if not dl.get("ok"):
                _print_json(dl)
                return 1
        res = apply_staged_update(
            sd,
            ROOT_DIR,
            ver_norm,
            dry_run=bool(args.dry_run),
            port=int(args.port),
        )
        _print_json(res)
        return 0 if res.get("ok") else 1

    _print_json({"ok": False, "status": "INVALID_UPDATE_ACTION", "detail": action})
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Default to `serve` when called bare (e.g. `cm-mcp` or `python -m cm_mcp` from stdio hosts)
    if not raw_argv or (raw_argv[0].startswith("-") and raw_argv[0] not in ("-h", "--help", "--version")):
        raw_argv = ["serve", *raw_argv]
    elif raw_argv[0] not in _SUBCOMMANDS and raw_argv[0] not in ("-h", "--help", "--version"):
        # Unknown token -> let argparse show crisp help/error
        pass

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "serve":
        if args.state_dir:
            os.environ["CM_STATE_DIR"] = str(Path(args.state_dir))
        sd = get_state_dir(args.state_dir)
        server = McpServer()
        if args.transport == "http":
            return serve_http(
                server,
                state_dir=sd,
                host=args.host,
                port=args.port,
                token=args.token,
                keep_daemon=bool(args.keep_daemon),
            )
        return serve_stdio(
            server,
            state_dir=sd,
            keep_daemon=bool(args.keep_daemon),
            client_name=args.client_name or "stdio",
        )

    if args.command == "install":
        res = install_clients(
            clients=args.clients,
            dry_run=bool(args.dry_run),
            unified_state=bool(args.unified_state),
            sync_skill=not bool(args.no_sync_skill),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "uninstall":
        res = uninstall_clients(
            clients=args.clients,
            dry_run=bool(args.dry_run),
            remove_skill=not bool(args.keep_skill),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "sync-skills":
        res = sync_skills(clients=args.clients, dry_run=bool(args.dry_run))
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "doctor":
        rep = run_doctor()
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep.get("ok") else 2

    if args.command == "register-chrome":
        ps_script = ROOT_DIR / "scripts" / "register_chrome_host.ps1"
        sd = str(get_state_dir(args.state_dir))
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(ps_script),
            "-ExtensionId",
            args.extension_id,
            "-StateDir",
            sd,
        ]
        if args.dry_run:
            cmd.append("-DryRun")
        rc = subprocess.call(cmd)
        return rc

    if args.command == "control-center":
        sd = get_state_dir(args.state_dir)
        return serve_control_center(sd, port=int(args.port), start_tray=not bool(args.no_tray))

    if args.command == "autostart":
        action = str(args.action or "status").strip().lower()
        res: dict
        if action == "status":
            res = autostart.get_autostart_status(ROOT_DIR)
        elif action in {"enable", "disable"}:
            explicit_state_dir = (
                Path(args.state_dir).expanduser().resolve() if args.state_dir else None
            )
            res = autostart.set_autostart(
                action == "enable",
                ROOT_DIR,
                port=int(args.port),
                state_dir=explicit_state_dir,
                no_tray=bool(args.no_tray),
            )
        else:
            res = {
                "ok": False,
                "status": "INVALID_AUTOSTART_ACTION",
                "detail": f"Unsupported autostart action: {action}",
            }
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if action == "status":
            return 0 if res.get("ok") else 2
        return 0 if res.get("ok") else 1

    if args.command == "dashboard":
        sd = get_state_dir(args.state_dir)
        meta = lifecycle.ensure_control_center_and_tray(
            sd,
            root_dir=ROOT_DIR,
            open_browser=not bool(args.no_open),
            start_tray=not bool(args.no_tray),
            stay_open=True,
        )
        out = meta or {"ok": False, "status": "CONTROL_CENTER_FAILED", "stateDir": str(sd)}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0 if out.get("ok") else 1

    if args.command == "update":
        return _run_update_command(args)

    return 1


if __name__ == "__main__":
    sys.exit(main())

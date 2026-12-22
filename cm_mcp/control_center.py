"""Single-Page Live Local Control Center web app & localhost API (`cm_mcp.control_center`)."""

from __future__ import annotations

from collections import defaultdict
import contextlib
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse
import urllib.request

from cm_mcp import __version__, lifecycle
from cm_mcp.autostart import get_autostart_status, set_autostart
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.paths import ROOT_DIR, ensure_sys_paths
from cm_mcp.setup_clients import (
    ALL_CLIENT_NAMES,
    CLIENT_DISPLAY_META,
    install_clients,
    run_doctor,
    sync_skills,
    uninstall_clients,
)
from cm_mcp.transports.http_local import is_allowed_host, is_allowed_origin
from cm_mcp.updater import (
    GITHUB_RELEASES_URL,
    apply_staged_update,
    check_for_updates,
    detect_install_kind,
    download_and_verify_release,
    get_update_status,
    has_system_profile,
)

ensure_sys_paths()

from audit_worm import WormAuditLog  # noqa: E402
from daemon.skill_compiler import (  # noqa: E402
    SkillCompilationError,
    SkillStore,
    SkillTamperedError,
    TraceRecorder,
    compile_skill_from_traces,
    export_skill_pack,
    extract_structural_signature,
    import_skill_pack,
    inspect_skill_pack,
    mine_compilable_skills,
    validate_skill_id,
)
from daemon.tier1_browser.human_takeover import clear_paused_for_human, get_paused_for_human  # noqa: E402
from policy_profile import (  # noqa: E402
    get_system_profile_path,
    load_policy_profile,
    update_local_app_rules,
    update_local_input_gap,
    write_local_policy_profile,
)
from token_telemetry import reset_metrics, summarize_metrics  # noqa: E402
import app_consent  # noqa: E402
from cli import cm  # noqa: E402

logger = get_logger(__name__)

DEFAULT_CONTROL_CENTER_PORT = 38452
CONTROL_CENTER_INFO_FILE = "control_center.json"
UI_SETTINGS_FILE = "ui_settings.json"
SUPPORTED_LANGUAGES = ("en", "vi", "zh")
DEFAULT_UI_LANGUAGE = "en"
_MAX_BODY_BYTES = 256 * 1024


def normalize_language(raw: Any, default: str = DEFAULT_UI_LANGUAGE) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("zh"):
        return "zh"
    if s.startswith("vi"):
        return "vi"
    if s.startswith("en"):
        return "en"
    d_raw = str(default or DEFAULT_UI_LANGUAGE).strip().lower()
    if d_raw.startswith("zh"):
        return "zh"
    if d_raw.startswith("vi"):
        return "vi"
    if d_raw.startswith("en"):
        return "en"
    return DEFAULT_UI_LANGUAGE


def _is_supported_language_input(raw: Any) -> bool:
    if not isinstance(raw, str):
        return False
    s = raw.strip().lower()
    if s in SUPPORTED_LANGUAGES:
        return True
    for code in SUPPORTED_LANGUAGES:
        if s.startswith(code + "-") or s.startswith(code + "_"):
            return True
    return False


def read_ui_settings(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    language = DEFAULT_UI_LANGUAGE
    auto_check = False
    auto_apply = False
    try:
        path = sd / UI_SETTINGS_FILE
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                language = normalize_language(data.get("language"), DEFAULT_UI_LANGUAGE)
                if isinstance(data.get("autoCheckUpdates"), bool):
                    auto_check = data["autoCheckUpdates"]
                if isinstance(data.get("autoApplyUpdates"), bool):
                    auto_apply = data["autoApplyUpdates"]
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        log_exception(
            logger,
            "Failed to read UI settings; using defaults",
            exc,
            level=logging.WARNING,
        )
    return {
        "language": language,
        "autoCheckUpdates": auto_check,
        "autoApplyUpdates": auto_apply,
    }


def write_ui_settings(
    state_dir: Path,
    *,
    language: Optional[str] = None,
    auto_check_updates: Optional[bool] = None,
    auto_apply_updates: Optional[bool] = None,
) -> Dict[str, Any]:
    sd = Path(state_dir)
    current = read_ui_settings(sd)
    next_language = current["language"]
    if language is not None:
        next_language = normalize_language(language, current["language"])
    next_check = current["autoCheckUpdates"]
    if auto_check_updates is not None:
        next_check = bool(auto_check_updates)
    next_apply = current["autoApplyUpdates"]
    if auto_apply_updates is not None:
        next_apply = bool(auto_apply_updates)
    payload = {
        "language": next_language,
        "autoCheckUpdates": bool(next_check),
        "autoApplyUpdates": bool(next_apply),
    }
    sd.mkdir(parents=True, exist_ok=True)
    tmp_path = sd / f"{UI_SETTINGS_FILE}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp_path, sd / UI_SETTINGS_FILE)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()
    return payload


def _ui_settings_payload(state_dir: Path) -> Dict[str, Any]:
    settings = read_ui_settings(state_dir)
    return {
        "language": settings["language"],
        "supportedLanguages": list(SUPPORTED_LANGUAGES),
        "autoCheckUpdates": settings["autoCheckUpdates"],
        "autoApplyUpdates": settings["autoApplyUpdates"],
    }


def _safe_update_status(state_dir: Path) -> Dict[str, Any]:
    try:
        return get_update_status(Path(state_dir), ROOT_DIR, __version__)
    except Exception as exc:
        return {
            "ok": True,
            "status": "NEVER_CHECKED",
            "currentVersion": __version__,
            "latestVersion": None,
            "latestTag": None,
            "updateAvailable": False,
            "releaseUrl": GITHUB_RELEASES_URL,
            "publishedAt": None,
            "releaseNotes": "",
            "installKind": "mcp_zip",
            "checkedAt": None,
            "cached": False,
            "lastCheckOk": None,
            "error": str(exc)[:200],
        }


_CC_I18N: Dict[str, Dict[str, str]] = {
    "en": {
        "pageTitle": "CompMaster — Local Control Center",
        "localControlCenter": "Local Control Center",
        "navMain": "Main navigation",
        "navItems": "Sections",
        "openNav": "Open navigation",
        "navOverview": "Overview",
        "navActivity": "Activity & Audit",
        "navApps": "App Permissions",
        "navSkills": "Automations",
        "navSettings": "System Settings",
        "versionLabel": "Version",
        "footUpdateAvailable": "Update available",
        "modeGroup": "Protection mode",
        "modeStandard": "Standard",
        "modeFast": "Fast",
        "modeExtended": "Extended",
        "emergencyPause": "Emergency Pause",
        "resumeOperation": "Resume",
        "openPaletteAria": "Open command palette",
        "toggleThemeAria": "Switch between Dark and Light theme",
        "countdownPrefix": "Auto-revert in {time}",
        "bannerKilled": "System is emergency-paused — all automated actions are locked.",
        "bannerUnrestricted": "Extended mode is on — temporary full access, auto-reverting to Standard on expiry or restart.",
        "bannerTurbo": "Fast mode is on — L2 actions are approved automatically, while L3 and passwords stay protected.",
        "kpiTotalCalls": "Total requests",
        "kpiTotalCallsSub": "Commands recorded",
        "kpiTokensUsed": "Tokens used",
        "kpiSaved": "Estimated savings",
        "kpiSavedSub": "{pct}% vs 1080p full-screen",
        "kpiLatency": "Average latency",
        "kpiImgSub": "Image tokens sent: {n} tok",
        "kpiInOut": "In {inTok} · Out {outTok}",
        "timelineTitle": "Token timeline",
        "legendUsed": "Used",
        "legendSaved": "Saved",
        "timelineAria": "Token timeline",
        "timelineEmpty": "No command data recorded yet.",
        "timelineTooltipSaved": "{tool} · Saved {n}",
        "timelineTooltipUsed": "{tool} · Used {n}",
        "toolBarsTitle": "Distribution by tool",
        "toolBarsEmpty": "No tool statistics yet.",
        "toolBarsCalls": "({n} calls)",
        "recentTitle": "Recent activity",
        "viewAllLog": "View all logs",
        "recentEmpty": "No activity recorded yet.",
        "colTime": "Time",
        "colKind": "Type",
        "colActionTool": "Action / Tool",
        "colLevel": "Level",
        "colStatus": "Status",
        "colToken": "Tokens",
        "kindPolicy": "Policy",
        "kindTool": "Tool",
        "wormChecking": "Verifying WORM chain",
        "wormValid": "WORM chain valid",
        "wormWarning": "Warning",
        "wormError": "The WORM chain shows an anomaly.",
        "logSearchPlaceholder": "Search by tool, target, level...",
        "logSearchAria": "Search logs",
        "filterGroupAria": "Log filters",
        "filterAll": "All",
        "filterPolicy": "Policy L0–L3",
        "filterBlocked": "Blocked",
        "filterTool": "Tools",
        "exportJson": "Export JSON",
        "resetMetrics": "Reset token counters",
        "colLatency": "Latency",
        "colSaved": "Saved",
        "logEmpty": "No matching records.",
        "detailSource": "Source",
        "detailTarget": "Target",
        "detailDetail": "Details",
        "detailLatency": "Latency",
        "detailTotalTokens": "Total tokens",
        "detailSavedEst": "Estimated savings",
        "toastMetricsReset": "Token counters have been reset.",
        "exportAuditToast": "Exporting audit JSON.",
        "appsPolicyTitle": "Application permission policy",
        "lockedNotice": "Configuration is locked by the system policy. Local changes are temporarily unavailable.",
        "defaultAccessLabel": "Default access",
        "accessAllowOpt": "Allow by default (allow)",
        "accessPromptOpt": "Ask before use (prompt)",
        "accessDenyOpt": "Deny by default (deny)",
        "switchAllowPersistent": "Allow persistent approval",
        "switchAllowUnsigned": "Allow persistent approval for unsigned apps",
        "switchRequireInteractive": "Require interactive on-screen consent",
        "savePolicy": "Save policy",
        "pendingTitle": "Pending requests",
        "pendingCount": "{count} requests",
        "pendingEmpty": "No pending app permission requests.",
        "grantsTitle": "Active grants",
        "grantCount": "{count} grants",
        "revokeAll": "Revoke all sessions",
        "refresh": "Refresh",
        "grantsEmpty": "No app permission grants recorded yet.",
        "rulesTitle": "Application rules",
        "rulesCount": "{count} rules",
        "addRule": "Add rule",
        "tamperBanner": "Application permission data failed the integrity check ({status}). Please review before continuing.",
        "appFallback": "Application",
        "publisherUnsigned": "Not digitally signed",
        "persistTipDefault": "Remember permission for this app.",
        "persistTipOff": "Cannot remember: allowPersistentApproval policy is off.",
        "persistTipUnsigned": "Cannot remember: app is unsigned and has no AUMID (allowUnsignedPersistent is off).",
        "btnDeny": "Deny",
        "btnAllowSession": "Allow this session",
        "btnRemember": "Remember",
        "btnRevoke": "Revoke",
        "btnDelete": "Delete",
        "labelPublisher": "Publisher",
        "labelPath": "Path",
        "labelAction": "Action",
        "labelRequestedAt": "Requested at",
        "labelAumid": "AUMID",
        "rulesEmpty": "No application rules yet. Select Add rule to create one.",
        "colAppPublisherPath": "Application / Publisher / Path",
        "colScope": "Scope",
        "colDecision": "Decision",
        "colGrantedBy": "Granted by",
        "colAction": "Action",
        "colRuleId": "Rule ID",
        "colMatch": "Match criteria",
        "colAccess": "Access",
        "colLaunch": "Launch",
        "accessAllow": "Allow",
        "accessDeny": "Deny",
        "accessPrompt": "Ask",
        "launchDefault": "Default",
        "launchBlock": "Block",
        "confirmRevokeAll": "Revoke all temporary grants for the current session?",
        "confirmDeleteRule": "Delete this application rule?",
        "toastConsentDenied": "Request denied.",
        "toastConsentRemembered": "Permission remembered for this app.",
        "toastConsentSession": "Allowed for this session.",
        "toastRevokeOne": "Revoked permission ({count} records).",
        "toastRevokeAll": "Revoked {count} session grants.",
        "toastPolicySaved": "Application permission policy saved.",
        "toastRuleNeedMatch": "Enter at least one match criterion for the rule.",
        "toastRuleAdded": "Application rule added.",
        "toastRuleDeleted": "Application rule deleted.",
        "ruleModalTitle": "Add application rule",
        "closeAria": "Close",
        "ruleModalDesc": "Fill in at least one match criterion. Rules apply to permission requests and app launch actions.",
        "ruleIdLabel": "Rule ID (optional)",
        "ruleIdPh": "e.g. office_word",
        "ruleExeLabel": "Executable",
        "ruleExePh": "e.g. WINWORD.EXE",
        "rulePublisherLabel": "Publisher",
        "rulePublisherPh": "Signed publisher name",
        "ruleProductLabel": "Product name",
        "ruleProductPh": "Product name",
        "ruleAumidLabel": "AUMID",
        "ruleAumidPh": "Application User Model ID",
        "ruleShaLabel": "SHA-256",
        "ruleShaPh": "Full SHA-256 hash",
        "ruleAccessLabel": "Access",
        "ruleLaunchLabel": "Launch permission",
        "cancelBtn": "Cancel",
        "saveRule": "Save rule",
        "ruleLaunchDefaultOpt": "Default",
        "ruleLaunchAllowOpt": "Allow",
        "ruleLaunchBlockOpt": "Block",
        "skillsTitle": "Record & compile automations",
        "mineSkills": "Auto-compile",
        "importPackBtn": "Import file (.cuskill.json)",
        "recLabelPh": "Task name (e.g. invoice_submit)",
        "recLabelAria": "Task name to record",
        "recStart": "Start recording",
        "recStop": "Stop recording",
        "recIdle": "Not recording. Enter a task name, press Start recording, run the task twice, then choose Compile.",
        "recActive": "Recording: {label} ({count} steps)",
        "candidatesTitle": "Compilable candidates",
        "candidatesCount": "{count} candidates",
        "candidatesEmpty": "No matching pair of traces yet. Record or run the task at least twice to infer parameters.",
        "candidateBadge": "{traces} traces · {steps} steps",
        "skillIdAria": "Skill ID",
        "compileBtn": "Compile",
        "savedSkillsTitle": "Saved automations",
        "skillsCount": "{count} skills",
        "skillsEmpty": "No compiled or imported automations yet.",
        "colSkillId": "Skill ID",
        "colDescription": "Description",
        "colParams": "Parameters",
        "colSteps": "Steps",
        "colSecurity": "Security",
        "colRuns": "Runs",
        "colActions": "Actions",
        "exportFile": "Export file",
        "hmacValid": "HMAC valid",
        "hmacInvalid": "Invalid signature",
        "confirmDeleteSkill": "Delete automation '{id}' from the local library?",
        "toastTraceSaved": "Trace saved ({count} steps).",
        "toastRecordingStarted": "Recording actions.",
        "toastCompiled": "Compiled automation '{id}'.",
        "toastMined": "Compiled {count} new automations.",
        "toastSkillDeleted": "Deleted automation '{id}'.",
        "toastSkillImported": "Imported and locally signed automation '{id}'.",
        "importModalTitle": "Import automation file (.cuskill.json)",
        "importModalDesc": "Every external automation pack is statically scanned against Strict L3 and its L2 level is recomputed locally before being re-signed with this machine key. L2 steps require approval at runtime; L3 steps are denied.",
        "importFileAria": "Choose automation file",
        "importSkillIdPh": "Override skill ID (optional)",
        "importOverwrite": "Overwrite if ID exists",
        "importTextareaPh": "Choose a .cuskill.json file or paste JSON content here...",
        "previewImport": "Scan safely & Preview",
        "confirmImport": "Confirm L2 & Sign locally",
        "importConflictWarn": "This automation ID already exists locally. Enable Overwrite or choose a new ID.",
        "importNoParams": "none",
        "importMeta": "Target: {target} · Parameters: {slots} · Runtime L2 approval required: {approval}",
        "importApprovalYes": "Yes (L2)",
        "importApprovalNo": "No (L1)",
        "colStepIndex": "#",
        "colStepLevel": "Level",
        "colStepAction": "Action",
        "colStepPostcondition": "Postcondition",
        "importJsonInvalid": "Invalid JSON: {msg}",
        "importRejected": "Rejected ({status}): {detail}",
        "importUnsafe": "Pack is not safe",
        "importScanError": "Could not scan pack: {msg}",
        "importFailed": "Import failed",
        "startWithWindows": "Start with Windows",
        "autoStartTitle": "Start automatically with Windows",
        "autoStartDesc": "Open the Control Center and system tray each time you sign in to Windows.",
        "autoStartAria": "Start automatically with Windows",
        "registryKey": "Registry key",
        "launchCommand": "Launch command",
        "autostartUnsupported": "Start with Windows is only supported on Windows.",
        "autostartReadError": "Could not read the auto-start configuration.",
        "autostartOn": "Auto-start with Windows is enabled.",
        "autostartOff": "Auto-start with Windows is disabled.",
        "toastAutostartOn": "Enabled start with Windows.",
        "toastAutostartOff": "Disabled start with Windows.",
        "inputGapTitle": "Yield to user input",
        "inputGapDesc": "Pause automated actions while you are using the mouse or keyboard, then resume after user input stops.",
        "inputGapEnable": "Enable yield to user input",
        "igActivateQuiet": "Activation quiet wait (ms)",
        "igActivateMax": "Activation max wait (ms)",
        "igInputQuiet": "Input quiet wait (ms)",
        "igInputMax": "Input max wait (ms)",
        "saveConfig": "Save configuration",
        "toastInputGapSaved": "Saved yield-to-user-input settings.",
        "displayTitle": "Display",
        "languageTitle": "Language",
        "languageDesc": "Choose the interface language for the Control Center and system tray.",
        "languageAria": "Language",
        "themeTitle": "Theme",
        "themeDesc": "Choose Dark or Light for the control center.",
        "themeAria": "Theme",
        "themeDark": "Dark",
        "themeLight": "Light",
        "statusEdgeTitle": "Status Edge Indicator",
        "statusEdgeDesc": "Controlled from the CmTray system tray under Status Edge Indicator.",
        "diagnosticsTitle": "Diagnostics & connection",
        "refreshDiagnostics": "Refresh",
        "toastDiagRefreshed": "Diagnostics refreshed.",
        "diagEngineFile": "Engine file",
        "diagGuardFile": "CmGuard file",
        "diagEngine": "Engine",
        "diagEmergencyBrake": "Emergency brake",
        "diagWormChain": "WORM chain",
        "diagPip": "PiP",
        "diagChromeHost": "Chrome MV3 host",
        "diagVlm": "Local Grounding VLM",
        "diagVersion": "Version",
        "diagCompMasterLocal": "Local CompMaster",
        "diagStateDir": "State directory",
        "badgeReady": "Ready",
        "badgeMissingFile": "Missing file",
        "badgeRunning": "Running",
        "badgeWaiting": "Waiting",
        "badgeActive": "Active",
        "badgeNormal": "Normal",
        "badgeValid": "Valid",
        "badgeEnabled": "Enabled",
        "badgeDisabled": "Disabled",
        "badgeUnsupported": "Unsupported",
        "badgeRegistered": "Registered",
        "badgeUnregistered": "Not registered",
        "badgeConfigured": "Configured",
        "badgeNotConfigured": "Not configured",
        "diagIpcLocal": "Local IPC connection",
        "diagHotkeysTray": "Win+Alt+K and system tray",
        "diagRecords": "{count} records",
        "diagManifestReady": "Manifest created",
        "diagManifestMissing": "No manifest yet",
        "diagWindowsOnly": "Windows only",
        "diagLoopbackOnly": "Loopback only",
        "diagRemoteAllowed": "Remote allowed",
        "diagRemoteOff": "Remote off",
        "diagDefaultLoopback": "Loopback-only by default",
        "diagNotEnabled": "Not enabled",
        "diagPipWindows": "{count} allowed windows",
        "diagPipNoSession": "No PiP session",
        "diagPipStatusOn": "On",
        "diagPipStatusOff": "Off",
        "diagPipChecking": "Checking",
        "statusEngine": "Engine",
        "statusGuard": "CmGuard",
        "statusClients": "Connected clients",
        "statusClientsNone": "No active MCP clients",
        "statusAppPolicy": "App policy",
        "statusPolicyAllow": "Allow",
        "statusPolicyAsk": "Ask",
        "statusPolicyDeny": "Deny",
        "statusPolicyGrants": "{n} active grant(s)",
        "statusPolicyPending": "{n} pending",
        "statusAutostart": "Auto-start",
        "statusPip": "PiP",
        "statusEngineRunning": "Running",
        "statusWaiting": "Waiting",
        "statusReady": "Ready",
        "statusOn": "On",
        "statusOff": "Off",
        "statusChecking": "Checking",
        "footEngineRunning": "Running",
        "footEngineIdle": "Waiting",
        "footGuardReady": "Ready",
        "paletteAria": "Command palette",
        "palettePlaceholder": "Search views or quick actions...",
        "paletteInputAria": "Search commands",
        "paletteEmpty": "No matching commands.",
        "paletteHintNav": "Navigation",
        "paletteHintDisplay": "Display",
        "paletteHintMode": "Mode",
        "paletteHintSystem": "System",
        "paletteHintData": "Data",
        "paletteHintLanguage": "Language",
        "paletteGoOverview": "Go to Overview",
        "paletteGoActivity": "Go to Activity & Audit",
        "paletteGoApps": "Go to App Permissions",
        "paletteGoSkills": "Go to Automations",
        "paletteGoSettings": "Go to System Settings",
        "paletteToggleTheme": "Switch Dark / Light theme",
        "paletteModeStandard": "Set Standard mode",
        "paletteModeFast": "Set Fast mode",
        "paletteModeExtended": "Set Extended mode",
        "paletteKillToggle": "Emergency Pause / Resume",
        "paletteExportAudit": "Export audit JSON",
        "paletteRefresh": "Refresh data",
        "paletteLangEn": "Switch language to English",
        "paletteLangVi": "Switch language to Tiếng Việt",
        "paletteLangZh": "Switch language to 中文",
        "toastRefreshed": "Data refreshed.",
        "unresModalTitle": "Enable Extended mode?",
        "unresModalText": "The AI will perform actions without asking for confirmation and may reach sensitive items. The Win+Alt+K emergency pause brake and the Emergency Pause button always stay active.",
        "unresDurationLabel": "Auto-revert to Standard after",
        "unres15": "15 minutes",
        "unres30": "30 minutes",
        "unres60": "60 minutes",
        "unresNever": "Do not auto-revert",
        "unresRevertReboot": "Auto-revert to Standard on system restart",
        "unresConfirm": "Enable Extended mode",
        "guardModalTitle": "Resume operation?",
        "guardModalText": "CmGuard has triggered an emergency pause. Confirm the current environment is safe before unlocking and resuming.",
        "guardConfirm": "Confirm resume",
        "toastModeTurbo": "Fast mode enabled.",
        "toastModeStrict": "Switched back to Standard mode.",
        "toastModeUnresTimed": "Extended mode enabled, auto-reverting in {minutes} minutes.",
        "toastModeUnres": "Extended mode enabled.",
        "toastResumed": "Resumed operation.",
        "toastKilled": "Emergency pause activated.",
        "confirmResetMetrics": "Reset all recorded token counters?",
        "apiActionFailed": "Action failed: {msg}",
        "networkError": "Could not reach the local server.",
        "errorLabel": "Error",
        "mcpAppsTitle": "MCP Applications",
        "mcpAppsDesc": "Install or remove CompMaster with one click for each local MCP harness.",
        "mcpFilterDetected": "Detected on device",
        "mcpFilterAll": "All ({count})",
        "mcpFilterAria": "Filter MCP applications",
        "colApplication": "Application",
        "colFormat": "Format",
        "mcpBadgeConfigured": "Configured",
        "mcpBadgeDetected": "Detected",
        "mcpBadgeNotFound": "Not Found",
        "btnInstall": "Install",
        "btnRemove": "Remove",
        "mcpClientsEmpty": "No MCP application data available yet.",
        "toastClientInstalled": "Installed CompMaster for {client}.",
        "toastClientRemoved": "Removed CompMaster from {client}.",
        "mcpCategoryCli": "CLI",
        "mcpCategoryIde": "IDE",
        "mcpCategoryAgent": "Agent",
        "mcpCategoryDesktop": "Desktop",
        "btnSyncSkills": "Sync Skills",
        "toastSkillsSynced": "Skills synced.",
        "skillStatusSynced": "Skill synced",
        "skillStatusOutdated": "Skill outdated",
        "skillStatusMissing": "Skill missing",
        "skillStatusModified": "Skill modified",
        "softwareUpdatesTitle": "Software Updates",
        "softwareUpdatesDesc": "Check GitHub Releases for a signed, SHA-256 verified update. Git checkouts stay read-only.",
        "updCurrentVersion": "Current version",
        "updLatestVersion": "Latest version",
        "updStatusLabel": "Status",
        "updInstallKindLabel": "Install kind",
        "updLastCheckedLabel": "Last checked",
        "updNever": "Never",
        "updNotChecked": "Not checked",
        "updUpToDate": "Up to date",
        "updAvailable": "Update available",
        "updCheckFailed": "Check failed",
        "updNoRelease": "No release found",
        "installKindGit": "Git Repository",
        "installKindZip": "Release Zip",
        "autoCheckLabel": "Auto-check every 24h",
        "autoApplyLabel": "Auto-install updates",
        "autoCheckDesc": "Periodically query GitHub Releases in the background.",
        "autoApplyDesc": "Download, verify SHA-256, and stage updates automatically. Blocked on Git checkouts and system-locked profiles.",
        "checkNow": "Check Now",
        "updateNow": "Update Now",
        "openGitHubReleases": "Open GitHub Releases",
        "updateModalTitle": "Install this update?",
        "updateModalText": "CompMaster will gracefully shut down the engine, back up the current installation, copy the verified payload, and restart the Control Center and tray. The app will briefly disconnect.",
        "updateModalConfirm": "Confirm update",
        "toastUpdateChecked": "Update check completed.",
        "toastUpdateConfigSaved": "Update preferences saved.",
        "toastUpdateApplying": "Update is being applied. The Control Center will reconnect shortly."
    },
    "vi": {
        "pageTitle": "CompMaster — Bảng điều khiển cục bộ",
        "localControlCenter": "Bảng điều khiển cục bộ",
        "navMain": "Điều hướng chính",
        "navItems": "Các mục",
        "openNav": "Mở điều hướng",
        "navOverview": "Tổng quan",
        "navActivity": "Nhật ký & Kiểm toán",
        "navApps": "Quyền ứng dụng",
        "navSkills": "Kịch bản tự động",
        "navSettings": "Cài đặt hệ thống",
        "versionLabel": "Phiên bản",
        "footUpdateAvailable": "Có bản cập nhật",
        "modeGroup": "Chế độ bảo vệ",
        "modeStandard": "Tiêu chuẩn",
        "modeFast": "Nhanh",
        "modeExtended": "Mở rộng",
        "emergencyPause": "Tạm dừng khẩn cấp",
        "resumeOperation": "Tiếp tục hoạt động",
        "openPaletteAria": "Mở bảng lệnh nhanh",
        "toggleThemeAria": "Chuyển giao diện Tối hoặc Sáng",
        "countdownPrefix": "Tự trở về sau {time}",
        "bannerKilled": "Hệ thống đang tạm dừng khẩn cấp — Toàn bộ thao tác tự động đã được khóa.",
        "bannerUnrestricted": "Chế độ Mở rộng đang bật — Toàn quyền tạm thời, tự trở về Tiêu chuẩn khi hết hạn hoặc khởi động lại.",
        "bannerTurbo": "Chế độ Nhanh đang bật — Tự động duyệt thao tác L2, vẫn giữ bảo vệ L3 và mật khẩu.",
        "kpiTotalCalls": "Tổng yêu cầu",
        "kpiTotalCallsSub": "Lệnh đã được ghi nhận",
        "kpiTokensUsed": "Token đã dùng",
        "kpiSaved": "Tiết kiệm ước tính",
        "kpiSavedSub": "{pct}% so với 1080p full-screen",
        "kpiLatency": "Độ trễ trung bình",
        "kpiImgSub": "Ảnh gửi model: {n} tok",
        "kpiInOut": "Vào {inTok} · Ra {outTok}",
        "timelineTitle": "Dòng thời gian token",
        "legendUsed": "Đã dùng",
        "legendSaved": "Tiết kiệm",
        "timelineAria": "Dòng thời gian token",
        "timelineEmpty": "Chưa có dữ liệu lệnh nào được ghi nhận.",
        "timelineTooltipSaved": "{tool} · Tiết kiệm {n}",
        "timelineTooltipUsed": "{tool} · Đã dùng {n}",
        "toolBarsTitle": "Phân bổ theo công cụ",
        "toolBarsEmpty": "Chưa có thống kê công cụ.",
        "toolBarsCalls": "({n} lần)",
        "recentTitle": "Hoạt động gần đây",
        "viewAllLog": "Xem toàn bộ nhật ký",
        "recentEmpty": "Chưa có hoạt động nào được ghi nhận.",
        "colTime": "Thời gian",
        "colKind": "Loại",
        "colActionTool": "Hành động / Công cụ",
        "colLevel": "Cấp",
        "colStatus": "Trạng thái",
        "colToken": "Token",
        "kindPolicy": "Bảo mật",
        "kindTool": "Công cụ",
        "wormChecking": "Đang kiểm tra chuỗi WORM",
        "wormValid": "Chuỗi WORM hợp lệ",
        "wormWarning": "Cảnh báo",
        "wormError": "Chuỗi WORM có dấu hiệu bất thường.",
        "logSearchPlaceholder": "Tìm theo công cụ, mục tiêu, cấp...",
        "logSearchAria": "Tìm trong nhật ký",
        "filterGroupAria": "Bộ lọc nhật ký",
        "filterAll": "Tất cả",
        "filterPolicy": "Bảo mật L0–L3",
        "filterBlocked": "Bị chặn",
        "filterTool": "Công cụ",
        "exportJson": "Xuất JSON",
        "resetMetrics": "Xóa bộ đếm token",
        "colLatency": "Độ trễ",
        "colSaved": "Tiết kiệm",
        "logEmpty": "Không có bản ghi phù hợp.",
        "detailSource": "Nguồn",
        "detailTarget": "Mục tiêu",
        "detailDetail": "Chi tiết",
        "detailLatency": "Độ trễ",
        "detailTotalTokens": "Tổng token",
        "detailSavedEst": "Tiết kiệm ước tính",
        "toastMetricsReset": "Đã xóa bộ đếm token.",
        "exportAuditToast": "Đang xuất tệp JSON kiểm toán.",
        "appsPolicyTitle": "Chính sách quyền ứng dụng",
        "lockedNotice": "Cấu hình đang bị khóa bởi chính sách hệ thống. Các thay đổi cục bộ tạm thời không khả dụng.",
        "defaultAccessLabel": "Quyền mặc định",
        "accessAllowOpt": "Cho phép mặc định (allow)",
        "accessPromptOpt": "Hỏi trước khi dùng (prompt)",
        "accessDenyOpt": "Từ chối mặc định (deny)",
        "switchAllowPersistent": "Cho phép ghi nhớ lâu dài",
        "switchAllowUnsigned": "Cho phép ghi nhớ ứng dụng chưa ký",
        "switchRequireInteractive": "Bắt buộc duyệt trực tiếp trên giao diện",
        "savePolicy": "Lưu chính sách",
        "pendingTitle": "Yêu cầu chờ duyệt",
        "pendingCount": "{count} yêu cầu",
        "pendingEmpty": "Không có yêu cầu quyền ứng dụng nào đang chờ duyệt.",
        "grantsTitle": "Quyền đang hoạt động",
        "grantCount": "{count} quyền",
        "revokeAll": "Thu hồi tất cả phiên",
        "refresh": "Làm mới",
        "grantsEmpty": "Chưa có quyền ứng dụng nào được ghi nhận.",
        "rulesTitle": "Quy tắc ứng dụng",
        "rulesCount": "{count} quy tắc",
        "addRule": "Thêm quy tắc",
        "tamperBanner": "Dữ liệu quyền ứng dụng không vượt qua kiểm tra toàn vẹn ({status}). Hãy xem lại trước khi tiếp tục.",
        "appFallback": "Ứng dụng",
        "publisherUnsigned": "Chưa ký số",
        "persistTipDefault": "Ghi nhớ quyền cho ứng dụng này.",
        "persistTipOff": "Không thể ghi nhớ: chính sách allowPersistentApproval đang tắt.",
        "persistTipUnsigned": "Không thể ghi nhớ: ứng dụng chưa ký và không có AUMID (allowUnsignedPersistent đang tắt).",
        "btnDeny": "Từ chối",
        "btnAllowSession": "Cho phép phiên này",
        "btnRemember": "Ghi nhớ",
        "btnRevoke": "Thu hồi",
        "btnDelete": "Xóa",
        "labelPublisher": "Nhà phát hành",
        "labelPath": "Đường dẫn",
        "labelAction": "Hành động",
        "labelRequestedAt": "Yêu cầu lúc",
        "labelAumid": "AUMID",
        "rulesEmpty": "Chưa có quy tắc ứng dụng nào. Chọn Thêm quy tắc để tạo quy tắc mới.",
        "colAppPublisherPath": "Ứng dụng / Nhà phát hành / Đường dẫn",
        "colScope": "Phạm vi",
        "colDecision": "Quyết định",
        "colGrantedBy": "Nguồn duyệt",
        "colAction": "Thao tác",
        "colRuleId": "Mã",
        "colMatch": "Tiêu chí khớp",
        "colAccess": "Quyền",
        "colLaunch": "Khởi chạy",
        "accessAllow": "Cho phép",
        "accessDeny": "Từ chối",
        "accessPrompt": "Hỏi trước",
        "launchDefault": "Mặc định",
        "launchBlock": "Chặn",
        "confirmRevokeAll": "Thu hồi toàn bộ quyền tạm thời của phiên hiện tại?",
        "confirmDeleteRule": "Xóa quy tắc ứng dụng này?",
        "toastConsentDenied": "Đã từ chối yêu cầu.",
        "toastConsentRemembered": "Đã ghi nhớ quyền cho ứng dụng.",
        "toastConsentSession": "Đã cho phép cho phiên này.",
        "toastRevokeOne": "Đã thu hồi quyền ({count} bản ghi).",
        "toastRevokeAll": "Đã thu hồi {count} quyền phiên.",
        "toastPolicySaved": "Đã lưu chính sách quyền ứng dụng.",
        "toastRuleNeedMatch": "Cần nhập ít nhất một tiêu chí khớp cho quy tắc.",
        "toastRuleAdded": "Đã thêm quy tắc ứng dụng.",
        "toastRuleDeleted": "Đã xóa quy tắc ứng dụng.",
        "ruleModalTitle": "Thêm quy tắc ứng dụng",
        "closeAria": "Đóng",
        "ruleModalDesc": "Điền ít nhất một tiêu chí khớp. Quy tắc áp dụng cho các yêu cầu quyền và hành động khởi chạy ứng dụng.",
        "ruleIdLabel": "Mã quy tắc (không bắt buộc)",
        "ruleIdPh": "ví dụ: office_word",
        "ruleExeLabel": "Tệp thực thi",
        "ruleExePh": "ví dụ: WINWORD.EXE",
        "rulePublisherLabel": "Nhà phát hành",
        "rulePublisherPh": "Tên nhà phát hành đã ký",
        "ruleProductLabel": "Tên sản phẩm",
        "ruleProductPh": "Tên sản phẩm",
        "ruleAumidLabel": "AUMID",
        "ruleAumidPh": "Application User Model ID",
        "ruleShaLabel": "SHA-256",
        "ruleShaPh": "Băm SHA-256 đầy đủ",
        "ruleAccessLabel": "Quyền truy cập",
        "ruleLaunchLabel": "Quyền khởi chạy",
        "cancelBtn": "Hủy",
        "saveRule": "Lưu quy tắc",
        "ruleLaunchDefaultOpt": "Mặc định",
        "ruleLaunchAllowOpt": "Cho phép",
        "ruleLaunchBlockOpt": "Chặn",
        "skillsTitle": "Ghi & tổng hợp kịch bản",
        "mineSkills": "Tự động tổng hợp",
        "importPackBtn": "Nhập tệp (.cuskill.json)",
        "recLabelPh": "Tên tác vụ (ví dụ: invoice_submit)",
        "recLabelAria": "Tên tác vụ cần ghi",
        "recStart": "Bắt đầu ghi",
        "recStop": "Dừng ghi",
        "recIdle": "Chưa ghi. Nhập tên tác vụ, bấm Bắt đầu ghi, chạy tác vụ hai lần rồi chọn Biên dịch.",
        "recActive": "Đang ghi: {label} ({count} bước)",
        "candidatesTitle": "Ứng viên có thể biên dịch",
        "candidatesCount": "{count} ứng viên",
        "candidatesEmpty": "Chưa có nhóm từ hai bản ghi tương thích. Hãy ghi nhận hoặc chạy tác vụ ít nhất hai lần để tự suy luận tham số.",
        "candidateBadge": "{traces} bản ghi · {steps} bước",
        "skillIdAria": "Mã kịch bản",
        "compileBtn": "Biên dịch",
        "savedSkillsTitle": "Kịch bản đã lưu",
        "skillsCount": "{count} kịch bản",
        "skillsEmpty": "Chưa có kịch bản nào được biên dịch hoặc nhập.",
        "colSkillId": "Mã kịch bản",
        "colDescription": "Mô tả",
        "colParams": "Tham số",
        "colSteps": "Bước",
        "colSecurity": "Bảo mật",
        "colRuns": "Lượt chạy",
        "colActions": "Thao tác",
        "exportFile": "Xuất tệp",
        "hmacValid": "HMAC hợp lệ",
        "hmacInvalid": "Sai chữ ký",
        "confirmDeleteSkill": "Xóa kịch bản '{id}' khỏi thư viện cục bộ?",
        "toastTraceSaved": "Đã lưu bản ghi ({count} bước).",
        "toastRecordingStarted": "Đang ghi nhận thao tác.",
        "toastCompiled": "Đã biên dịch kịch bản '{id}'.",
        "toastMined": "Đã tổng hợp: {count} kịch bản mới.",
        "toastSkillDeleted": "Đã xóa kịch bản '{id}'.",
        "toastSkillImported": "Đã nhập và ký cục bộ kịch bản '{id}'.",
        "importModalTitle": "Nhập tệp kịch bản (.cuskill.json)",
        "importModalDesc": "Mọi gói kịch bản bên ngoài đều được quét tĩnh theo chuẩn Strict L3 và tự tính lại cấp L2 cục bộ trước khi ký lại bằng session.key của máy này. Các bước L2 sẽ yêu cầu duyệt khi chạy, các bước L3 bị từ chối.",
        "importFileAria": "Chọn tệp kịch bản",
        "importSkillIdPh": "Đổi mã kịch bản (không bắt buộc)",
        "importOverwrite": "Ghi đè nếu trùng mã",
        "importTextareaPh": "Chọn tệp .cuskill.json hoặc dán nội dung JSON vào đây...",
        "previewImport": "Quét an toàn & Xem trước",
        "confirmImport": "Xác nhận L2 & Ký cục bộ",
        "importConflictWarn": "Mã kịch bản này đã tồn tại cục bộ. Bật Ghi đè hoặc đổi mã kịch bản mới.",
        "importNoParams": "không có",
        "importMeta": "Đích: {target} · Tham số: {slots} · Yêu cầu duyệt L2 khi chạy: {approval}",
        "importApprovalYes": "Có (L2)",
        "importApprovalNo": "Không (L1)",
        "colStepIndex": "#",
        "colStepLevel": "Cấp",
        "colStepAction": "Hành động",
        "colStepPostcondition": "Điều kiện sau",
        "importJsonInvalid": "JSON không hợp lệ: {msg}",
        "importRejected": "Bị từ chối ({status}): {detail}",
        "importUnsafe": "Gói không an toàn",
        "importScanError": "Không quét được gói: {msg}",
        "importFailed": "Nhập thất bại",
        "startWithWindows": "Khởi động cùng Windows",
        "autoStartTitle": "Tự khởi động cùng Windows",
        "autoStartDesc": "Mở bảng điều khiển và khay hệ thống mỗi khi đăng nhập Windows.",
        "autoStartAria": "Tự khởi động cùng Windows",
        "registryKey": "Khóa đăng ký",
        "launchCommand": "Lệnh khởi chạy",
        "autostartUnsupported": "Tự khởi động cùng Windows chỉ hỗ trợ trên Windows.",
        "autostartReadError": "Không đọc được cấu hình khởi động cùng Windows.",
        "autostartOn": "Đang bật tự khởi động cùng Windows.",
        "autostartOff": "Đang tắt tự khởi động cùng Windows.",
        "toastAutostartOn": "Đã bật khởi động cùng Windows.",
        "toastAutostartOff": "Đã tắt khởi động cùng Windows.",
        "inputGapTitle": "Tạm nhường thao tác người dùng",
        "inputGapDesc": "Tạm dừng thao tác tự động khi bạn đang dùng chuột hoặc bàn phím, rồi tiếp tục sau khi người dùng ngừng thao tác.",
        "inputGapEnable": "Bật tạm nhường thao tác người dùng",
        "igActivateQuiet": "Chờ yên lặng khi kích hoạt (ms)",
        "igActivateMax": "Chờ tối đa khi kích hoạt (ms)",
        "igInputQuiet": "Chờ yên lặng khi nhập liệu (ms)",
        "igInputMax": "Chờ tối đa khi nhập liệu (ms)",
        "saveConfig": "Lưu cấu hình",
        "toastInputGapSaved": "Đã lưu cấu hình tạm nhường thao tác người dùng.",
        "displayTitle": "Hiển thị",
        "languageTitle": "Ngôn ngữ",
        "languageDesc": "Chọn ngôn ngữ hiển thị cho bảng điều khiển và khay hệ thống.",
        "languageAria": "Ngôn ngữ",
        "themeTitle": "Giao diện",
        "themeDesc": "Chọn tông màu Tối hoặc Sáng cho bảng điều khiển.",
        "themeAria": "Giao diện",
        "themeDark": "Tối",
        "themeLight": "Sáng",
        "statusEdgeTitle": "Viền báo trạng thái",
        "statusEdgeDesc": "Điều khiển từ khay hệ thống (CmTray) trong mục Viền báo trạng thái.",
        "diagnosticsTitle": "Chẩn đoán & Kết nối",
        "refreshDiagnostics": "Làm mới",
        "toastDiagRefreshed": "Đã làm mới chẩn đoán.",
        "diagEngineFile": "Tệp Engine",
        "diagGuardFile": "Tệp CmGuard",
        "diagEngine": "Engine",
        "diagEmergencyBrake": "Phanh khẩn cấp",
        "diagWormChain": "Chuỗi WORM",
        "diagPip": "PiP",
        "diagChromeHost": "Chrome MV3 host",
        "diagVlm": "Local Grounding VLM",
        "diagVersion": "Phiên bản",
        "diagCompMasterLocal": "CompMaster cục bộ",
        "diagStateDir": "Thư mục trạng thái",
        "badgeReady": "Sẵn sàng",
        "badgeMissingFile": "Thiếu tệp",
        "badgeRunning": "Đang chạy",
        "badgeWaiting": "Chờ lệnh",
        "badgeActive": "Đang kích hoạt",
        "badgeNormal": "Bình thường",
        "badgeValid": "Hợp lệ",
        "badgeEnabled": "Đang bật",
        "badgeDisabled": "Đang tắt",
        "badgeUnsupported": "Không hỗ trợ",
        "badgeRegistered": "Đã đăng ký",
        "badgeUnregistered": "Chưa đăng ký",
        "badgeConfigured": "Đã cấu hình",
        "badgeNotConfigured": "Chưa cấu hình",
        "diagIpcLocal": "Kết nối IPC cục bộ",
        "diagHotkeysTray": "Win+Alt+K và khay hệ thống",
        "diagRecords": "{count} bản ghi",
        "diagManifestReady": "Manifest đã tạo",
        "diagManifestMissing": "Chưa có manifest",
        "diagWindowsOnly": "Chỉ hỗ trợ trên Windows",
        "diagLoopbackOnly": "Chỉ loopback",
        "diagRemoteAllowed": "Cho phép remote",
        "diagRemoteOff": "Tắt remote",
        "diagDefaultLoopback": "Mặc định chỉ loopback",
        "diagNotEnabled": "Chưa bật",
        "diagPipWindows": "{count} cửa sổ được phép",
        "diagPipNoSession": "Không có phiên PiP",
        "diagPipStatusOn": "Đang bật",
        "diagPipStatusOff": "Đang tắt",
        "diagPipChecking": "Đang kiểm tra",
        "statusEngine": "Engine",
        "statusGuard": "CmGuard",
        "statusClients": "Client kết nối",
        "statusClientsNone": "Chưa có client MCP nào kết nối",
        "statusAppPolicy": "Quyền ứng dụng",
        "statusPolicyAllow": "Cho phép",
        "statusPolicyAsk": "Hỏi trước",
        "statusPolicyDeny": "Chặn mặc định",
        "statusPolicyGrants": "{n} quyền đang hiệu lực",
        "statusPolicyPending": "{n} chờ duyệt",
        "statusAutostart": "Tự khởi động",
        "statusPip": "PiP",
        "statusEngineRunning": "Đang chạy",
        "statusWaiting": "Chờ lệnh",
        "statusReady": "Sẵn sàng",
        "statusOn": "Đang bật",
        "statusOff": "Đang tắt",
        "statusChecking": "Đang kiểm tra",
        "footEngineRunning": "Đang chạy",
        "footEngineIdle": "Chờ lệnh",
        "footGuardReady": "Sẵn sàng",
        "paletteAria": "Bảng lệnh nhanh",
        "palettePlaceholder": "Tìm mục hoặc thao tác nhanh...",
        "paletteInputAria": "Tìm lệnh nhanh",
        "paletteEmpty": "Không có lệnh phù hợp.",
        "paletteHintNav": "Điều hướng",
        "paletteHintDisplay": "Hiển thị",
        "paletteHintMode": "Chế độ",
        "paletteHintSystem": "Hệ thống",
        "paletteHintData": "Dữ liệu",
        "paletteHintLanguage": "Ngôn ngữ",
        "paletteGoOverview": "Đi đến Tổng quan",
        "paletteGoActivity": "Đi đến Nhật ký & Kiểm toán",
        "paletteGoApps": "Đi đến Quyền ứng dụng",
        "paletteGoSkills": "Đi đến Kịch bản tự động",
        "paletteGoSettings": "Đi đến Cài đặt hệ thống",
        "paletteToggleTheme": "Chuyển giao diện Tối / Sáng",
        "paletteModeStandard": "Đặt chế độ Tiêu chuẩn",
        "paletteModeFast": "Đặt chế độ Nhanh",
        "paletteModeExtended": "Đặt chế độ Mở rộng",
        "paletteKillToggle": "Tạm dừng khẩn cấp / Tiếp tục hoạt động",
        "paletteExportAudit": "Xuất JSON kiểm toán",
        "paletteRefresh": "Làm mới dữ liệu",
        "paletteLangEn": "Chuyển ngôn ngữ sang English",
        "paletteLangVi": "Chuyển ngôn ngữ sang Tiếng Việt",
        "paletteLangZh": "Chuyển ngôn ngữ sang 中文",
        "toastRefreshed": "Đã làm mới dữ liệu.",
        "unresModalTitle": "Bật chế độ Mở rộng?",
        "unresModalText": "AI sẽ thực hiện thao tác mà không hỏi xác nhận và có thể truy cập các mục nhạy cảm. Phanh tạm dừng khẩn cấp Win+Alt+K và nút Tạm dừng khẩn cấp vẫn luôn hoạt động.",
        "unresDurationLabel": "Thời gian tự động trở về Tiêu chuẩn",
        "unres15": "15 phút",
        "unres30": "30 phút",
        "unres60": "60 phút",
        "unresNever": "Không tự động trở về",
        "unresRevertReboot": "Tự động trở về Tiêu chuẩn khi khởi động lại máy",
        "unresConfirm": "Bật chế độ Mở rộng",
        "guardModalTitle": "Tiếp tục hoạt động?",
        "guardModalText": "CmGuard đã kích hoạt tạm dừng khẩn cấp. Hãy xác nhận môi trường hiện tại đã an toàn trước khi mở khóa và tiếp tục hoạt động.",
        "guardConfirm": "Xác nhận tiếp tục",
        "toastModeTurbo": "Đã bật chế độ Nhanh.",
        "toastModeStrict": "Đã chuyển về chế độ Tiêu chuẩn.",
        "toastModeUnresTimed": "Đã bật chế độ Mở rộng, tự trở về sau {minutes} phút.",
        "toastModeUnres": "Đã bật chế độ Mở rộng.",
        "toastResumed": "Đã tiếp tục hoạt động.",
        "toastKilled": "Đã kích hoạt tạm dừng khẩn cấp.",
        "confirmResetMetrics": "Xóa toàn bộ bộ đếm token đã ghi nhận?",
        "apiActionFailed": "Không thực hiện được: {msg}",
        "networkError": "Không kết nối được máy chủ cục bộ.",
        "errorLabel": "LỖI",
        "mcpAppsTitle": "Ứng dụng MCP",
        "mcpAppsDesc": "Cài hoặc gỡ CompMaster chỉ với một lần bấm cho từng ứng dụng MCP trên máy.",
        "mcpFilterDetected": "Đã phát hiện trên máy",
        "mcpFilterAll": "Tất cả ({count})",
        "mcpFilterAria": "Lọc ứng dụng MCP",
        "colApplication": "Ứng dụng",
        "colFormat": "Định dạng",
        "mcpBadgeConfigured": "Đã cấu hình",
        "mcpBadgeDetected": "Đã phát hiện",
        "mcpBadgeNotFound": "Không tìm thấy",
        "btnInstall": "Cài đặt",
        "btnRemove": "Gỡ bỏ",
        "mcpClientsEmpty": "Chưa có dữ liệu ứng dụng MCP.",
        "toastClientInstalled": "Đã cài CompMaster cho {client}.",
        "toastClientRemoved": "Đã gỡ CompMaster khỏi {client}.",
        "mcpCategoryCli": "CLI",
        "mcpCategoryIde": "IDE",
        "mcpCategoryAgent": "Agent",
        "mcpCategoryDesktop": "Desktop",
        "btnSyncSkills": "Đồng bộ kỹ năng",
        "toastSkillsSynced": "Đã đồng bộ kỹ năng.",
        "skillStatusSynced": "Kỹ năng đã đồng bộ",
        "skillStatusOutdated": "Kỹ năng đã cũ",
        "skillStatusMissing": "Thiếu kỹ năng",
        "skillStatusModified": "Kỹ năng đã chỉnh sửa",
        "softwareUpdatesTitle": "Cập nhật phần mềm",
        "softwareUpdatesDesc": "Kiểm tra GitHub Releases cho bản cập nhật đã ký và xác minh SHA-256. Bản kéo từ Git luôn được bảo vệ chỉ đọc.",
        "updCurrentVersion": "Phiên bản hiện tại",
        "updLatestVersion": "Phiên bản mới nhất",
        "updStatusLabel": "Trạng thái",
        "updInstallKindLabel": "Kiểu cài đặt",
        "updLastCheckedLabel": "Lần kiểm tra gần nhất",
        "updNever": "Chưa bao giờ",
        "updNotChecked": "Chưa kiểm tra",
        "updUpToDate": "Đã cập nhật",
        "updAvailable": "Có bản cập nhật",
        "updCheckFailed": "Kiểm tra thất bại",
        "updNoRelease": "Không tìm thấy bản phát hành",
        "installKindGit": "Kho Git",
        "installKindZip": "Gói phát hành",
        "autoCheckLabel": "Tự kiểm tra mỗi 24 giờ",
        "autoApplyLabel": "Tự động cập nhật",
        "autoCheckDesc": "Định kỳ kiểm tra GitHub Releases trong nền.",
        "autoApplyDesc": "Tự động tải, xác minh SHA-256 và chuẩn bị bản cập nhật. Bị chặn với bản Git và hồ sơ bị khóa hệ thống.",
        "checkNow": "Kiểm tra ngay",
        "updateNow": "Cập nhật ngay",
        "openGitHubReleases": "Mở GitHub Releases",
        "updateModalTitle": "Cài đặt bản cập nhật này?",
        "updateModalText": "CompMaster sẽ tạm dừng engine một cách an toàn, sao lưu bản cài hiện tại, sao chép gói đã xác minh rồi khởi động lại Control Center và khay hệ thống. Ứng dụng sẽ tạm ngắt kết nối trong giây lát.",
        "updateModalConfirm": "Xác nhận cập nhật",
        "toastUpdateChecked": "Đã kiểm tra bản cập nhật.",
        "toastUpdateConfigSaved": "Đã lưu tùy chọn cập nhật.",
        "toastUpdateApplying": "Bản cập nhật đang được áp dụng. Control Center sẽ kết nối lại ngay."
    },
    "zh": {
        "pageTitle": "CompMaster — 本地控制中心",
        "localControlCenter": "本地控制中心",
        "navMain": "主导航",
        "navItems": "栏目",
        "openNav": "打开导航",
        "navOverview": "概览",
        "navActivity": "日志与审计",
        "navApps": "应用权限",
        "navSkills": "自动化脚本",
        "navSettings": "系统设置",
        "versionLabel": "版本",
        "footUpdateAvailable": "有可用更新",
        "modeGroup": "保护模式",
        "modeStandard": "标准",
        "modeFast": "快速",
        "modeExtended": "扩展",
        "emergencyPause": "紧急暂停",
        "resumeOperation": "恢复运行",
        "openPaletteAria": "打开命令面板",
        "toggleThemeAria": "切换深色或浅色主题",
        "countdownPrefix": "将在 {time} 后自动恢复",
        "bannerKilled": "系统已紧急暂停 — 所有自动化操作均已锁定。",
        "bannerUnrestricted": "扩展模式已开启 — 临时完全权限，到期或重启后自动恢复为标准模式。",
        "bannerTurbo": "快速模式已开启 — 自动批准 L2 操作，仍保持 L3 和密码保护。",
        "kpiTotalCalls": "请求总数",
        "kpiTotalCallsSub": "已记录的命令",
        "kpiTokensUsed": "已用 Token",
        "kpiSaved": "预计节省",
        "kpiSavedSub": "{pct}%（对比 1080p 全屏）",
        "kpiLatency": "平均延迟",
        "kpiImgSub": "发送给模型的图像 Token：{n}",
        "kpiInOut": "输入 {inTok} · 输出 {outTok}",
        "timelineTitle": "Token 时间线",
        "legendUsed": "已使用",
        "legendSaved": "已节省",
        "timelineAria": "Token 时间线",
        "timelineEmpty": "尚未记录任何命令数据。",
        "timelineTooltipSaved": "{tool} · 节省 {n}",
        "timelineTooltipUsed": "{tool} · 已用 {n}",
        "toolBarsTitle": "按工具分布",
        "toolBarsEmpty": "尚无工具统计。",
        "toolBarsCalls": "（{n} 次）",
        "recentTitle": "最近活动",
        "viewAllLog": "查看全部日志",
        "recentEmpty": "尚未记录任何活动。",
        "colTime": "时间",
        "colKind": "类型",
        "colActionTool": "操作 / 工具",
        "colLevel": "级别",
        "colStatus": "状态",
        "colToken": "Token",
        "kindPolicy": "策略",
        "kindTool": "工具",
        "wormChecking": "正在校验 WORM 链",
        "wormValid": "WORM 链有效",
        "wormWarning": "警告",
        "wormError": "WORM 链存在异常。",
        "logSearchPlaceholder": "按工具、目标、级别搜索...",
        "logSearchAria": "搜索日志",
        "filterGroupAria": "日志筛选",
        "filterAll": "全部",
        "filterPolicy": "策略 L0–L3",
        "filterBlocked": "已阻止",
        "filterTool": "工具",
        "exportJson": "导出 JSON",
        "resetMetrics": "重置 Token 计数",
        "colLatency": "延迟",
        "colSaved": "节省",
        "logEmpty": "没有匹配的记录。",
        "detailSource": "来源",
        "detailTarget": "目标",
        "detailDetail": "详情",
        "detailLatency": "延迟",
        "detailTotalTokens": "总 Token",
        "detailSavedEst": "预计节省",
        "toastMetricsReset": "Token 计数已重置。",
        "exportAuditToast": "正在导出审计 JSON。",
        "appsPolicyTitle": "应用权限策略",
        "lockedNotice": "配置已被系统策略锁定。本地更改暂时不可用。",
        "defaultAccessLabel": "默认权限",
        "accessAllowOpt": "默认允许 (allow)",
        "accessPromptOpt": "使用前询问 (prompt)",
        "accessDenyOpt": "默认拒绝 (deny)",
        "switchAllowPersistent": "允许持久授权",
        "switchAllowUnsigned": "允许未签名应用的持久授权",
        "switchRequireInteractive": "要求在界面上交互确认",
        "savePolicy": "保存策略",
        "pendingTitle": "待审批请求",
        "pendingCount": "{count} 个请求",
        "pendingEmpty": "没有待审批的应用权限请求。",
        "grantsTitle": "生效中的授权",
        "grantCount": "{count} 项授权",
        "revokeAll": "撤销所有会话",
        "refresh": "刷新",
        "grantsEmpty": "尚未记录任何应用权限授权。",
        "rulesTitle": "应用规则",
        "rulesCount": "{count} 条规则",
        "addRule": "添加规则",
        "tamperBanner": "应用权限数据未通过完整性校验（{status}）。请先检查再继续。",
        "appFallback": "应用",
        "publisherUnsigned": "未签名",
        "persistTipDefault": "记住此应用的权限。",
        "persistTipOff": "无法记住：allowPersistentApproval 策略已关闭。",
        "persistTipUnsigned": "无法记住：应用未签名且没有 AUMID（allowUnsignedPersistent 已关闭）。",
        "btnDeny": "拒绝",
        "btnAllowSession": "允许本次会话",
        "btnRemember": "记住",
        "btnRevoke": "撤销",
        "btnDelete": "删除",
        "labelPublisher": "发布者",
        "labelPath": "路径",
        "labelAction": "动作",
        "labelRequestedAt": "请求时间",
        "labelAumid": "AUMID",
        "rulesEmpty": "尚无应用规则。选择“添加规则”以创建一条。",
        "colAppPublisherPath": "应用 / 发布者 / 路径",
        "colScope": "范围",
        "colDecision": "决定",
        "colGrantedBy": "授权来源",
        "colAction": "操作",
        "colRuleId": "规则 ID",
        "colMatch": "匹配条件",
        "colAccess": "权限",
        "colLaunch": "启动",
        "accessAllow": "允许",
        "accessDeny": "拒绝",
        "accessPrompt": "询问",
        "launchDefault": "默认",
        "launchBlock": "阻止",
        "confirmRevokeAll": "撤销当前会话的所有临时授权？",
        "confirmDeleteRule": "删除此应用规则？",
        "toastConsentDenied": "已拒绝请求。",
        "toastConsentRemembered": "已记住此应用的权限。",
        "toastConsentSession": "已允许本次会话。",
        "toastRevokeOne": "已撤销权限（{count} 条记录）。",
        "toastRevokeAll": "已撤销 {count} 项会话授权。",
        "toastPolicySaved": "应用权限策略已保存。",
        "toastRuleNeedMatch": "请至少输入一个匹配条件。",
        "toastRuleAdded": "已添加应用规则。",
        "toastRuleDeleted": "已删除应用规则。",
        "ruleModalTitle": "添加应用规则",
        "closeAria": "关闭",
        "ruleModalDesc": "请至少填写一个匹配条件。规则适用于权限请求和应用启动操作。",
        "ruleIdLabel": "规则 ID（可选）",
        "ruleIdPh": "例如：office_word",
        "ruleExeLabel": "可执行文件",
        "ruleExePh": "例如：WINWORD.EXE",
        "rulePublisherLabel": "发布者",
        "rulePublisherPh": "已签名发布者名称",
        "ruleProductLabel": "产品名称",
        "ruleProductPh": "产品名称",
        "ruleAumidLabel": "AUMID",
        "ruleAumidPh": "Application User Model ID",
        "ruleShaLabel": "SHA-256",
        "ruleShaPh": "完整 SHA-256 哈希",
        "ruleAccessLabel": "访问权限",
        "ruleLaunchLabel": "启动权限",
        "cancelBtn": "取消",
        "saveRule": "保存规则",
        "ruleLaunchDefaultOpt": "默认",
        "ruleLaunchAllowOpt": "允许",
        "ruleLaunchBlockOpt": "阻止",
        "skillsTitle": "录制与编译自动化",
        "mineSkills": "自动汇总",
        "importPackBtn": "导入文件 (.cuskill.json)",
        "recLabelPh": "任务名称（例如：invoice_submit）",
        "recLabelAria": "要录制的任务名称",
        "recStart": "开始录制",
        "recStop": "停止录制",
        "recIdle": "未录制。输入任务名称，点击开始录制，运行任务两次后选择编译。",
        "recActive": "正在录制：{label}（{count} 步）",
        "candidatesTitle": "可编译候选",
        "candidatesCount": "{count} 个候选",
        "candidatesEmpty": "尚无匹配的两次记录。请至少记录或运行任务两次以推断参数。",
        "candidateBadge": "{traces} 条记录 · {steps} 步",
        "skillIdAria": "技能 ID",
        "compileBtn": "编译",
        "savedSkillsTitle": "已保存的自动化",
        "skillsCount": "{count} 个技能",
        "skillsEmpty": "尚未编译或导入任何自动化。",
        "colSkillId": "技能 ID",
        "colDescription": "描述",
        "colParams": "参数",
        "colSteps": "步骤",
        "colSecurity": "安全",
        "colRuns": "运行次数",
        "colActions": "操作",
        "exportFile": "导出文件",
        "hmacValid": "HMAC 有效",
        "hmacInvalid": "签名无效",
        "confirmDeleteSkill": "从本地库中删除自动化 '{id}'？",
        "toastTraceSaved": "已保存记录（{count} 步）。",
        "toastRecordingStarted": "正在记录操作。",
        "toastCompiled": "已编译自动化 '{id}'。",
        "toastMined": "已汇总 {count} 个新自动化。",
        "toastSkillDeleted": "已删除自动化 '{id}'。",
        "toastSkillImported": "已导入并在本地签名自动化 '{id}'。",
        "importModalTitle": "导入自动化文件 (.cuskill.json)",
        "importModalDesc": "每个外部自动化包都会按 Strict L3 进行静态扫描，并在使用本机会话密钥重新签名前在本地重新计算 L2 级别。L2 步骤运行时需要审批；L3 步骤会被拒绝。",
        "importFileAria": "选择自动化文件",
        "importSkillIdPh": "覆盖技能 ID（可选）",
        "importOverwrite": "若 ID 相同则覆盖",
        "importTextareaPh": "选择 .cuskill.json 文件或在此粘贴 JSON 内容...",
        "previewImport": "安全扫描并预览",
        "confirmImport": "确认 L2 并在本地签名",
        "importConflictWarn": "此自动化 ID 已存在于本地。请启用覆盖或选择新的 ID。",
        "importNoParams": "无",
        "importMeta": "目标：{target} · 参数：{slots} · 运行时需要 L2 审批：{approval}",
        "importApprovalYes": "是 (L2)",
        "importApprovalNo": "否 (L1)",
        "colStepIndex": "#",
        "colStepLevel": "级别",
        "colStepAction": "动作",
        "colStepPostcondition": "后置条件",
        "importJsonInvalid": "JSON 无效：{msg}",
        "importRejected": "被拒绝（{status}）：{detail}",
        "importUnsafe": "包不安全",
        "importScanError": "无法扫描包：{msg}",
        "importFailed": "导入失败",
        "startWithWindows": "随 Windows 启动",
        "autoStartTitle": "随 Windows 自动启动",
        "autoStartDesc": "每次登录 Windows 时打开控制中心和系统托盘。",
        "autoStartAria": "随 Windows 自动启动",
        "registryKey": "注册表项",
        "launchCommand": "启动命令",
        "autostartUnsupported": "随 Windows 启动仅支持 Windows。",
        "autostartReadError": "无法读取自动启动配置。",
        "autostartOn": "已启用随 Windows 自动启动。",
        "autostartOff": "已停用随 Windows 自动启动。",
        "toastAutostartOn": "已启用随 Windows 启动。",
        "toastAutostartOff": "已停用随 Windows 启动。",
        "inputGapTitle": "让位于用户输入",
        "inputGapDesc": "当您使用鼠标或键盘时暂停自动化操作，并在用户输入停止后继续。",
        "inputGapEnable": "启用让位于用户输入",
        "igActivateQuiet": "激活前静默等待 (ms)",
        "igActivateMax": "激活最大等待 (ms)",
        "igInputQuiet": "输入前静默等待 (ms)",
        "igInputMax": "输入最大等待 (ms)",
        "saveConfig": "保存配置",
        "toastInputGapSaved": "已保存让位于用户输入设置。",
        "displayTitle": "显示",
        "languageTitle": "语言",
        "languageDesc": "选择控制中心和系统托盘的界面语言。",
        "languageAria": "语言",
        "themeTitle": "主题",
        "themeDesc": "为控制中心选择深色或浅色主题。",
        "themeAria": "主题",
        "themeDark": "深色",
        "themeLight": "浅色",
        "statusEdgeTitle": "状态边框提示",
        "statusEdgeDesc": "在 CmTray 系统托盘的“状态边框提示”中控制。",
        "diagnosticsTitle": "诊断与连接",
        "refreshDiagnostics": "刷新",
        "toastDiagRefreshed": "诊断已刷新。",
        "diagEngineFile": "引擎文件",
        "diagGuardFile": "CmGuard 文件",
        "diagEngine": "引擎",
        "diagEmergencyBrake": "紧急制动",
        "diagWormChain": "WORM 链",
        "diagPip": "PiP",
        "diagChromeHost": "Chrome MV3 主机",
        "diagVlm": "本地 Grounding VLM",
        "diagVersion": "版本",
        "diagCompMasterLocal": "本地 CompMaster",
        "diagStateDir": "状态目录",
        "badgeReady": "就绪",
        "badgeMissingFile": "缺少文件",
        "badgeRunning": "运行中",
        "badgeWaiting": "等待命令",
        "badgeActive": "已激活",
        "badgeNormal": "正常",
        "badgeValid": "有效",
        "badgeEnabled": "已启用",
        "badgeDisabled": "已停用",
        "badgeUnsupported": "不支持",
        "badgeRegistered": "已注册",
        "badgeUnregistered": "未注册",
        "badgeConfigured": "已配置",
        "badgeNotConfigured": "未配置",
        "diagIpcLocal": "本地 IPC 连接",
        "diagHotkeysTray": "Win+Alt+K 与系统托盘",
        "diagRecords": "{count} 条记录",
        "diagManifestReady": "清单已创建",
        "diagManifestMissing": "尚无清单",
        "diagWindowsOnly": "仅支持 Windows",
        "diagLoopbackOnly": "仅本机回环",
        "diagRemoteAllowed": "允许远程",
        "diagRemoteOff": "远程已关闭",
        "diagDefaultLoopback": "默认仅本机回环",
        "diagNotEnabled": "未启用",
        "diagPipWindows": "{count} 个允许的窗口",
        "diagPipNoSession": "没有 PiP 会话",
        "diagPipStatusOn": "已开启",
        "diagPipStatusOff": "已关闭",
        "diagPipChecking": "检查中",
        "statusEngine": "引擎",
        "statusGuard": "CmGuard",
        "statusClients": "已连接客户端",
        "statusClientsNone": "当前无已连接的 MCP 客户端",
        "statusAppPolicy": "应用策略",
        "statusPolicyAllow": "允许",
        "statusPolicyAsk": "询问",
        "statusPolicyDeny": "拒绝",
        "statusPolicyGrants": "{n} 项有效授权",
        "statusPolicyPending": "{n} 项待处理",
        "statusAutostart": "自动启动",
        "statusPip": "PiP",
        "statusEngineRunning": "运行中",
        "statusWaiting": "等待命令",
        "statusReady": "就绪",
        "statusOn": "已开启",
        "statusOff": "已关闭",
        "statusChecking": "检查中",
        "footEngineRunning": "运行中",
        "footEngineIdle": "等待命令",
        "footGuardReady": "就绪",
        "paletteAria": "命令面板",
        "palettePlaceholder": "搜索视图或快捷操作...",
        "paletteInputAria": "搜索命令",
        "paletteEmpty": "没有匹配的命令。",
        "paletteHintNav": "导航",
        "paletteHintDisplay": "显示",
        "paletteHintMode": "模式",
        "paletteHintSystem": "系统",
        "paletteHintData": "数据",
        "paletteHintLanguage": "语言",
        "paletteGoOverview": "前往概览",
        "paletteGoActivity": "前往日志与审计",
        "paletteGoApps": "前往应用权限",
        "paletteGoSkills": "前往自动化脚本",
        "paletteGoSettings": "前往系统设置",
        "paletteToggleTheme": "切换深色 / 浅色主题",
        "paletteModeStandard": "设为标准模式",
        "paletteModeFast": "设为快速模式",
        "paletteModeExtended": "设为扩展模式",
        "paletteKillToggle": "紧急暂停 / 恢复运行",
        "paletteExportAudit": "导出审计 JSON",
        "paletteRefresh": "刷新数据",
        "paletteLangEn": "切换语言为 English",
        "paletteLangVi": "切换语言为 Tiếng Việt",
        "paletteLangZh": "切换语言为 中文",
        "toastRefreshed": "数据已刷新。",
        "unresModalTitle": "启用扩展模式？",
        "unresModalText": "AI 将在不询问确认的情况下执行操作，并可能访问敏感项目。Win+Alt+K 紧急暂停制动器和紧急暂停按钮始终有效。",
        "unresDurationLabel": "自动恢复为标准模式的时间",
        "unres15": "15 分钟",
        "unres30": "30 分钟",
        "unres60": "60 分钟",
        "unresNever": "不自动恢复",
        "unresRevertReboot": "系统重启时自动恢复为标准模式",
        "unresConfirm": "启用扩展模式",
        "guardModalTitle": "恢复运行？",
        "guardModalText": "CmGuard 已触发紧急暂停。请确认当前环境安全后再解锁并继续运行。",
        "guardConfirm": "确认恢复",
        "toastModeTurbo": "已启用快速模式。",
        "toastModeStrict": "已切换回标准模式。",
        "toastModeUnresTimed": "已启用扩展模式，将在 {minutes} 分钟后自动恢复。",
        "toastModeUnres": "已启用扩展模式。",
        "toastResumed": "已恢复运行。",
        "toastKilled": "已激活紧急暂停。",
        "confirmResetMetrics": "重置所有已记录的 Token 计数？",
        "apiActionFailed": "操作失败：{msg}",
        "networkError": "无法连接本地服务器。",
        "errorLabel": "错误",
        "mcpAppsTitle": "MCP 应用",
        "mcpAppsDesc": "一键为每个本地 MCP 应用安装或移除 CompMaster。",
        "mcpFilterDetected": "此设备已检测",
        "mcpFilterAll": "全部（{count}）",
        "mcpFilterAria": "筛选 MCP 应用",
        "colApplication": "应用",
        "colFormat": "格式",
        "mcpBadgeConfigured": "已配置",
        "mcpBadgeDetected": "已检测",
        "mcpBadgeNotFound": "未找到",
        "btnInstall": "安装",
        "btnRemove": "移除",
        "mcpClientsEmpty": "尚无 MCP 应用数据。",
        "toastClientInstalled": "已为 {client} 安装 CompMaster。",
        "toastClientRemoved": "已从 {client} 移除 CompMaster。",
        "mcpCategoryCli": "CLI",
        "mcpCategoryIde": "IDE",
        "mcpCategoryAgent": "Agent",
        "mcpCategoryDesktop": "Desktop",
        "btnSyncSkills": "同步技能",
        "toastSkillsSynced": "技能已同步。",
        "skillStatusSynced": "技能已同步",
        "skillStatusOutdated": "技能已过期",
        "skillStatusMissing": "技能缺失",
        "skillStatusModified": "技能已修改",
        "softwareUpdatesTitle": "软件更新",
        "softwareUpdatesDesc": "在 GitHub Releases 检查经过签名和 SHA-256 验证的更新。Git 检出始终保持只读。",
        "updCurrentVersion": "当前版本",
        "updLatestVersion": "最新版本",
        "updStatusLabel": "状态",
        "updInstallKindLabel": "安装类型",
        "updLastCheckedLabel": "上次检查",
        "updNever": "从未",
        "updNotChecked": "尚未检查",
        "updUpToDate": "已是最新",
        "updAvailable": "有可用更新",
        "updCheckFailed": "检查失败",
        "updNoRelease": "未找到发布版本",
        "installKindGit": "Git 仓库",
        "installKindZip": "发布压缩包",
        "autoCheckLabel": "每 24 小时自动检查",
        "autoApplyLabel": "自动安装更新",
        "autoCheckDesc": "定期在后台查询 GitHub Releases。",
        "autoApplyDesc": "自动下载、验证 SHA-256 并暂存更新。Git 检出和系统锁定配置会被阻止。",
        "checkNow": "立即检查",
        "updateNow": "立即更新",
        "openGitHubReleases": "打开 GitHub Releases",
        "updateModalTitle": "安装此更新？",
        "updateModalText": "CompMaster 将优雅关闭引擎、备份当前安装、复制经过验证的负载，并重启控制中心和托盘。应用会短暂断开连接。",
        "updateModalConfirm": "确认更新",
        "toastUpdateChecked": "更新检查已完成。",
        "toastUpdateConfigSaved": "更新偏好已保存。",
        "toastUpdateApplying": "正在应用更新。控制中心将很快重新连接。"
    }
}

_LOCKED_I18N: Dict[str, Dict[str, str]] = {
    "en": {
        "title": "CompMaster — Local Control Center",
        "brandSub": "Local Control Center",
        "heading": "Open a session from the system tray",
        "intro": "To protect the control center from unauthorized access by local processes, a session can only be opened in one of two ways:",
        "step1": "Open the CmTray icon in the Windows system tray and choose Open Control Center.",
        "step2": "Run python -m cm_mcp dashboard in a command prompt.",
        "hint": "This page does not contain a session token and does not ask for a password here.",
        "themeToggle": "Switch Dark / Light",
        "languageLabel": "Language",
        "btnEn": "EN",
        "btnVi": "VI",
        "btnZh": "中文"
    },
    "vi": {
        "title": "CompMaster — Bảng điều khiển cục bộ",
        "brandSub": "Bảng điều khiển cục bộ",
        "heading": "Cần mở phiên qua khay hệ thống",
        "intro": "Để bảo vệ bảng điều khiển khỏi truy cập trái phép từ tiến trình cục bộ, phiên làm việc chỉ được mở qua một trong hai cách:",
        "step1": "Mở biểu tượng CmTray trên khay hệ thống Windows và chọn Mở bảng điều khiển.",
        "step2": "Chạy lệnh python -m cm_mcp dashboard trong cửa sổ dòng lệnh.",
        "hint": "Trang này không chứa mã xác thực phiên và không yêu cầu nhập mật khẩu tại đây.",
        "themeToggle": "Chuyển Tối / Sáng",
        "languageLabel": "Ngôn ngữ",
        "btnEn": "EN",
        "btnVi": "VI",
        "btnZh": "中文"
    },
    "zh": {
        "title": "CompMaster — 本地控制中心",
        "brandSub": "本地控制中心",
        "heading": "请通过系统托盘打开会话",
        "intro": "为防止本地进程未经授权访问控制中心，会话只能通过以下两种方式之一打开：",
        "step1": "打开 Windows 系统托盘中的 CmTray 图标并选择“打开控制面板”。",
        "step2": "在命令提示符中运行 python -m cm_mcp dashboard。",
        "hint": "此页面不包含会话令牌，也不会在此要求输入密码。",
        "themeToggle": "切换深色 / 浅色",
        "languageLabel": "语言",
        "btnEn": "EN",
        "btnVi": "VI",
        "btnZh": "中文"
    }
}


def _build_unified_log(metrics: Dict[str, Any], audit_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []

    for ev in metrics.get("recentEvents") or []:
        ts_ms = int(ev.get("tsMs") or 0)
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "tool",
                "level": "",
                "source": str(ev.get("source") or "mcp"),
                "tool": str(ev.get("tool") or ""),
                "target": "",
                "status": str(ev.get("status") or ("OK" if ev.get("ok") else "ERROR")),
                "ok": bool(ev.get("ok", True)),
                "elapsedMs": float(ev.get("elapsedMs") or 0.0),
                "totalTokens": int(ev.get("totalTokens") or 0),
                "savedTokensEst": int(ev.get("savedTokensEst") or 0),
                "imageTokens": int(ev.get("imageTokens") or 0),
                "detail": "",
            }
        )

    for row in audit_rows or []:
        ts_ms = int(round(float(row.get("ts") or 0.0) * 1000))
        lvl = str(row.get("level") or "L0")
        status = str(row.get("status") or "OK")
        is_blocked = any(k in status.upper() for k in ("DENIED", "HALTED", "KILLED", "LOCKED", "ERROR", "VIOLATION"))
        det = row.get("details")
        det_str = json.dumps(det, ensure_ascii=False) if isinstance(det, dict) and det else ""
        if len(det_str) > 120:
            det_str = det_str[:117] + "..."
        items.append(
            {
                "tsMs": ts_ms,
                "kind": "policy",
                "level": lvl,
                "source": str(row.get("actor") or "audit"),
                "tool": str(row.get("action") or ""),
                "target": str(row.get("target") or ""),
                "status": status,
                "ok": not is_blocked,
                "elapsedMs": 0.0,
                "totalTokens": 0,
                "savedTokensEst": 0,
                "imageTokens": 0,
                "detail": det_str,
            }
        )

    items.sort(key=lambda x: x["tsMs"], reverse=True)
    return items[:120]


def _summarize_trace_steps(steps: List[Dict[str, Any]], limit: int = 8) -> List[str]:
    out: List[str] = []
    for st in (steps or [])[:limit]:
        loc = st.get("locator") or {}
        target = str(loc.get("name") or loc.get("automationId") or loc.get("controlType") or "target")
        act = str(st.get("action") or "invoke")
        val = st.get("val")
        if val is not None and val != "":
            out.append(f"{act}({target}={str(val)[:28]})")
        else:
            out.append(f"{act}({target})")
    if len(steps or []) > limit:
        out.append(f"+{len(steps) - limit} bước")
    return out


def collect_skill_studio_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    rec = TraceRecorder(sd)
    store = SkillStore(sd)

    active_raw = rec._read_active()
    active_info: Optional[Dict[str, Any]] = None
    if isinstance(active_raw, dict):
        act_steps = active_raw.get("steps") or []
        active_info = {
            "traceId": str(active_raw.get("traceId") or ""),
            "label": str(active_raw.get("label") or ""),
            "explicit": bool(active_raw.get("explicit", False)),
            "stepCount": len(act_steps),
            "targetWindow": active_raw.get("targetWindow") or {},
            "startedAt": float(active_raw.get("startedAt") or 0.0),
            "updatedAt": float(active_raw.get("updatedAt") or 0.0),
            "stepsPreview": _summarize_trace_steps(act_steps),
        }

    all_traces = rec.list_traces(include_active=True)
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    trace_summaries: List[Dict[str, Any]] = []
    for tr in all_traces:
        sig = extract_structural_signature(tr)
        groups[sig].append(tr)
        st_list = tr.get("steps") or []
        trace_summaries.append(
            {
                "traceId": str(tr.get("traceId") or ""),
                "label": str(tr.get("label") or ""),
                "explicit": bool(tr.get("explicit", False)),
                "signature": sig,
                "stepCount": len(st_list),
                "targetWindow": tr.get("targetWindow") or {},
                "updatedAt": float(tr.get("updatedAt") or 0.0),
                "stepsPreview": _summarize_trace_steps(st_list),
            }
        )
    trace_summaries.sort(key=lambda x: x["updatedAt"], reverse=True)

    candidates: List[Dict[str, Any]] = []
    for sig, grp in sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True):
        if len(grp) < 2:
            continue
        rep = grp[-1]
        label_slug = "".join(ch if (ch.isalnum() or ch in "_-") else "_" for ch in str(rep.get("label") or "").strip())
        label_slug = label_slug.strip("_-")[:32]
        suggested_id = label_slug if (label_slug and label_slug[0].isalnum()) else f"skill_{sig[:8]}"
        candidates.append(
            {
                "signature": sig,
                "suggestedSkillId": suggested_id,
                "traceCount": len(grp),
                "traceIds": [str(t.get("traceId") or "") for t in grp if t.get("traceId")],
                "stepCount": len(rep.get("steps") or []),
                "targetWindow": rep.get("targetWindow") or {},
                "stepsPreview": _summarize_trace_steps(rep.get("steps") or []),
            }
        )

    skills = store.list_skills()
    return {
        "ok": True,
        "tsMs": int(time.time() * 1000),
        "activeTrace": active_info,
        "recordingActive": bool(active_info and active_info.get("explicit")),
        "traces": trace_summaries[:30],
        "candidates": candidates,
        "skills": skills,
    }


def collect_app_consent_state(state_dir: Path, *, use_ipc: Optional[bool] = None) -> Dict[str, Any]:
    sd = Path(state_dir)
    if use_ipc is None:
        use_ipc = lifecycle._ping_daemon(sd, timeout_s=0.25) is not None
    ipc_fn = (
        (lambda s, cmd, payload: cm._try_ipc(s, cmd, payload, timeout_s=0.6))
        if use_ipc
        else None
    )
    raw = app_consent.list_apps_state(sd, ipc_caller=ipc_fn)
    if not isinstance(raw, dict):
        raw = {}
    app_rules = raw.get("appRules")
    grants = raw.get("grants")
    pending = raw.get("pending")
    return {
        "ok": bool(raw.get("ok", False)),
        "status": str(raw.get("status") or "UNKNOWN"),
        "consentTampered": bool(raw.get("consentTampered")),
        "appRules": app_rules if isinstance(app_rules, dict) else {},
        "grants": grants if isinstance(grants, list) else [],
        "pending": pending if isinstance(pending, list) else [],
        "systemLocked": bool(get_system_profile_path().exists()),
    }


def _collect_pip_diagnostics(state_dir: Path) -> Dict[str, Any]:
    path = Path(state_dir) / "pip_session.json"
    empty = {"active": False, "mode": None, "allowedWindowCount": 0}
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return dict(empty)
    if not isinstance(data, dict):
        return dict(empty)
    allowed = data.get("allowedWindows")
    return {
        "active": bool(data.get("active", False)),
        "mode": str(data.get("mode") or "") or None,
        "allowedWindowCount": len(allowed) if isinstance(allowed, list) else 0,
    }


def _collect_worm_status(state_dir: Path) -> Dict[str, Any]:
    try:
        db_path = Path(state_dir) / "audit_worm.sqlite"
        if not db_path.exists():
            return {"ok": True, "count": 0}
        res = WormAuditLog(state_dir).verify_chain()
        if not isinstance(res, dict):
            return {"ok": False, "count": 0}
        try:
            count = int(res.get("entries") or 0)
        except (TypeError, ValueError):
            count = 0
        out: Dict[str, Any] = {"ok": bool(res.get("ok")), "count": count}
        if not out["ok"] and res.get("error"):
            out["error"] = str(res.get("error"))
        return out
    except Exception as exc:
        return {"ok": False, "count": 0, "error": str(exc)}


def _sanitize_doctor_summary(raw: Any) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    bins = data.get("binaries") if isinstance(data.get("binaries"), dict) else {}
    chrome = data.get("chromeNativeHost") if isinstance(data.get("chromeNativeHost"), dict) else {}
    grounding = data.get("groundingVlm") if isinstance(data.get("groundingVlm"), dict) else {}
    raw_clients = data.get("clients")
    if isinstance(raw_clients, dict):
        clients_raw = raw_clients
    elif isinstance(raw_clients, list):
        clients_raw = {
            str(item.get("name")): item
            for item in raw_clients
            if isinstance(item, dict) and item.get("name")
        }
    else:
        clients_raw = {}
    merged_names = sorted({*clients_raw.keys(), *ALL_CLIENT_NAMES})
    clients: List[Dict[str, Any]] = []
    for name in merged_names:
        info = clients_raw.get(name) if isinstance(clients_raw.get(name), dict) else {}
        meta = CLIENT_DISPLAY_META.get(name, {})
        detected_raw = info.get("detected")
        detected = detected_raw if isinstance(detected_raw, bool) else bool(info.get("configExists"))
        configured_raw = info.get("configured")
        configured = configured_raw if isinstance(configured_raw, bool) else False
        skill_sync_info = info.get("skillSync") if isinstance(info.get("skillSync"), dict) else {}
        if skill_sync_info:
            skill_supported = bool(skill_sync_info.get("supported", False))
            skill_status = str(skill_sync_info.get("status") or "unsupported")
        elif "skillSupported" in info or "skillStatus" in info:
            skill_supported = bool(info.get("skillSupported", False))
            skill_status = str(info.get("skillStatus") or "unsupported")
        else:
            skill_supported = False
            skill_status = "unsupported"
        clients.append(
            {
                "name": str(name),
                "displayName": str(info.get("displayName") or meta.get("displayName") or name),
                "format": str(info.get("format") or meta.get("format") or "json"),
                "category": str(info.get("category") or meta.get("category") or "cli"),
                "detected": detected,
                "configured": configured,
                "configExists": bool(info.get("configExists")),
                "skillSupported": skill_supported,
                "skillStatus": skill_status,
            }
        )
    return {
        "ok": bool(data.get("ok")),
        "binaries": {
            "cmEngineExists": bool(bins.get("cmEngineExists")),
            "cmGuardExists": bool(bins.get("cmGuardExists")),
            "cmTrayExists": bool(bins.get("cmTrayExists")),
        },
        "daemonRunning": bool(data.get("daemonRunning")),
        "killSwitchActive": bool(data.get("killSwitchActive")),
        "chromeNativeHost": {
            "supported": bool(chrome.get("supported", False)),
            "registered": bool(chrome.get("registered", False)),
            "manifestExists": bool(chrome.get("manifestExists", False)),
        },
        "groundingVlm": {
            "configured": bool(grounding.get("configured", False)),
            "model": grounding.get("model"),
            "endpointHost": grounding.get("endpointHost"),
            "loopbackOnly": bool(grounding.get("loopbackOnly", True)),
            "allowRemote": bool(grounding.get("allowRemote", False)),
        },
        "clients": clients,
    }


def _summarize_skill_status(doctor_summary: Dict[str, Any]) -> Tuple[bool, str]:
    clients = doctor_summary.get("clients")
    if not isinstance(clients, list):
        return False, "unsupported"
    supported = [
        c for c in clients
        if isinstance(c, dict) and bool(c.get("skillSupported"))
    ]
    if not supported:
        return False, "unsupported"
    preferred = next((c for c in supported if c.get("configured")), None) or supported[0]
    return True, str(preferred.get("skillStatus") or "unsupported")


def _summarize_binary_integrity(raw: Any) -> Dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    low = data.get("lowIntegrityBinaries")
    low_list = [str(p) for p in low] if isinstance(low, list) else []
    return {
        "supported": bool(data.get("supported", False)),
        "ok": bool(data.get("ok", True)),
        "lowIntegrityBinaries": low_list,
        "remediation": str(data.get("remediation") or ""),
    }


def collect_system_diagnostics(state_dir: Path) -> Dict[str, Any]:
    """Read-only system diagnostics with no secrets, tokens or private keys exposed."""
    sd = Path(state_dir)
    try:
        autostart_info = get_autostart_status(ROOT_DIR)
    except Exception as exc:
        autostart_info = {
            "ok": False,
            "supported": False,
            "enabled": False,
            "command": None,
            "detail": str(exc),
        }
    try:
        doctor_raw = run_doctor()
    except Exception:
        doctor_raw = {}
    doctor_summary = _sanitize_doctor_summary(doctor_raw)
    skill_supported, skill_status = _summarize_skill_status(doctor_summary)
    return {
        "ok": True,
        "version": __version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "systemLocked": bool(get_system_profile_path().exists()),
        "autostart": autostart_info,
        "doctor": doctor_summary,
        "skillSupported": skill_supported,
        "skillStatus": skill_status,
        "binaryIntegrity": _summarize_binary_integrity(
            doctor_raw.get("binaryIntegrity") if isinstance(doctor_raw, dict) else None
        ),
        "pip": _collect_pip_diagnostics(sd),
        "wormStatus": _collect_worm_status(sd),
        "uiSettings": _ui_settings_payload(sd),
        "updates": _safe_update_status(sd),
    }


def collect_control_center_state(state_dir: Path) -> Dict[str, Any]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    ping_res = lifecycle._ping_daemon(sd, timeout_s=0.35)
    profile = load_policy_profile(sd)
    try:
        autostart_enabled = bool(get_autostart_status(ROOT_DIR).get("enabled"))
    except Exception:
        autostart_enabled = False
    kf = sd / "KILL_SWITCH"
    kill_info: Any = None
    if kf.exists():
        raw_k = kf.read_text(encoding="utf-8-sig").strip()
        try:
            kill_info = json.loads(raw_k)
        except Exception:
            kill_info = {"source": "legacy", "raw": raw_k}

    guard_pid_f = sd / "guard.pid"
    legacy_guard_pid_f = sd / "watchdog.pid"
    dm_pid_f = sd / "daemon.pid"
    guard_pid = None
    dm_pid = None
    try:
        if guard_pid_f.exists():
            guard_pid = int(guard_pid_f.read_text(encoding="utf-8-sig").strip())
        elif legacy_guard_pid_f.exists():
            guard_pid = int(legacy_guard_pid_f.read_text(encoding="utf-8-sig").strip())
    except (OSError, ValueError) as exc:
        log_exception(logger, "Failed to read guard pid file", exc)
    try:
        if dm_pid_f.exists():
            dm_pid = int(dm_pid_f.read_text(encoding="utf-8-sig").strip())
    except (OSError, ValueError) as exc:
        log_exception(logger, "Failed to read daemon pid file", exc)

    live_leases = lifecycle.list_live_client_leases(sd, prune_dead=True)
    metrics = summarize_metrics(sd, limit=80)
    try:
        audit_recent = WormAuditLog(sd).list_recent(limit=60)
    except Exception:
        audit_recent = []

    try:
        st_studio = collect_skill_studio_state(sd)
        skill_summary = {
            "recordingActive": bool(st_studio.get("recordingActive")),
            "activeTraceLabel": str((st_studio.get("activeTrace") or {}).get("label") or ""),
            "activeTraceSteps": int((st_studio.get("activeTrace") or {}).get("stepCount") or 0),
            "readyCandidatesCount": len(st_studio.get("candidates") or []),
            "skillCount": len(st_studio.get("skills") or []),
        }
    except Exception:
        skill_summary = {
            "recordingActive": False,
            "activeTraceLabel": "",
            "activeTraceSteps": 0,
            "readyCandidatesCount": 0,
            "skillCount": 0,
        }

    try:
        apps_state = collect_app_consent_state(sd, use_ipc=ping_res is not None)
        app_rules = apps_state.get("appRules") if isinstance(apps_state.get("appRules"), dict) else {}
        grants_list = apps_state.get("grants") if isinstance(apps_state.get("grants"), list) else []
        pending_list = apps_state.get("pending") if isinstance(apps_state.get("pending"), list) else []
        app_consent_summary = {
            "defaultAppAccess": str((app_rules or {}).get("defaultAppAccess") or "allow"),
            "pendingCount": len(pending_list),
            "activeGrantsCount": len(grants_list),
            "consentTampered": bool(apps_state.get("consentTampered")),
            "pendingRequestIds": [
                str(p.get("requestId") or "")
                for p in pending_list
                if isinstance(p, dict) and p.get("requestId")
            ],
            "systemLocked": bool(get_system_profile_path().exists()),
        }
    except Exception:
        app_consent_summary = {
            "defaultAppAccess": str(((profile or {}).get("appRules") or {}).get("defaultAppAccess") or "allow"),
            "pendingCount": 0,
            "activeGrantsCount": 0,
            "consentTampered": False,
            "pendingRequestIds": [],
            "systemLocked": bool(get_system_profile_path().exists()),
        }

    return {
        "ok": True,
        "version": __version__,
        "tsMs": int(time.time() * 1000),
        "stateDir": str(sd),
        "daemonRunning": ping_res is not None,
        "daemonInfo": ping_res,
        "guardPid": guard_pid,
        "daemonPid": dm_pid,
        "activeClients": len(live_leases),
        "clients": live_leases,
        "policyProfile": profile,
        "killSwitchActive": kf.exists(),
        "killSwitch": kill_info,
        "pausedForHuman": get_paused_for_human(sd),
        "metrics": metrics,
        "auditRecent": audit_recent,
        "unifiedLog": _build_unified_log(metrics, audit_recent),
        "skillSummary": skill_summary,
        "appConsentSummary": app_consent_summary,
        "autostartEnabled": autostart_enabled,
        "uiSettings": _ui_settings_payload(sd),
        "updates": _safe_update_status(sd),
    }


def _render_control_center_html(csrf_token: str) -> str:
    html = r'''<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CompMaster — Local Control Center</title>
<script>
(function () {
  try {
    var t = localStorage.getItem('cm_cc_theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    var l = localStorage.getItem('cm_cc_lang');
    if (l === 'vi' || l === 'zh' || l === 'en') document.documentElement.setAttribute('lang', l);
  } catch (e) {}
})();
</script>
<style>
  :root, [data-theme="dark"] {
    --bg:#09090b; --surface:#111113; --elevated:#18181b; --border:#27272a; --border-subtle:#1f1f23;
    --text:#fafafa; --text-secondary:#a1a1aa; --muted:#71717a; --accent:#fafafa; --accent-fg:#09090b;
    --ok:#10b981; --ok-soft:rgba(16,185,129,0.14); --ok-fg:#34d399;
    --warn:#f59e0b; --warn-soft:rgba(245,158,11,0.14); --warn-fg:#fbbf24;
    --danger:#f43f5e; --danger-soft:rgba(244,63,94,0.14); --danger-fg:#fb7185;
    --hover:#1c1c20; --overlay:rgba(0,0,0,0.64); --shadow:0 12px 32px rgba(0,0,0,0.4);
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  [data-theme="light"] {
    --bg:#fafafa; --surface:#ffffff; --elevated:#f4f4f5; --border:#e4e4e7; --border-subtle:#f1f1f4;
    --text:#09090b; --text-secondary:#52525b; --muted:#71717a; --accent:#18181b; --accent-fg:#fafafa;
    --ok:#10b981; --ok-soft:rgba(16,185,129,0.12); --ok-fg:#047857;
    --warn:#f59e0b; --warn-soft:rgba(245,158,11,0.14); --warn-fg:#b45309;
    --danger:#f43f5e; --danger-soft:rgba(244,63,94,0.10); --danger-fg:#be123c;
    --hover:#f4f4f5; --overlay:rgba(9,9,11,0.40); --shadow:0 12px 32px rgba(9,9,11,0.10);
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  * { box-sizing:border-box; }
  html, body { height:100%; }
  body {
    margin:0; background:var(--bg); color:var(--text); font-family:var(--font); font-size:13px; line-height:1.5;
    -webkit-font-smoothing:antialiased;
  }
  h1, h2, h3 { letter-spacing:-0.02em; }
  button, input, select, textarea { font-family:inherit; }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  .ico { width:16px; height:16px; flex:none; display:inline-block; vertical-align:middle; }
  .mono { font-family:var(--mono); font-variant-numeric:tabular-nums; }
  .break { word-break:break-all; }
  .muted-text { color:var(--muted); font-size:12px; }
  .mt-12 { margin-top:12px; }
  .mb-16 { margin-bottom:16px; }

  .sidebar {
    position:fixed; top:0; left:0; bottom:0; width:236px; z-index:40; display:flex; flex-direction:column;
    background:var(--surface); border-right:1px solid var(--border);
    transition:transform 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .sidebar-head {
    height:56px; padding:0 16px; display:flex; align-items:center; justify-content:space-between;
    border-bottom:1px solid var(--border-subtle); flex:none;
  }
  .brand { display:flex; align-items:center; gap:12px; min-width:0; }
  .brand-mark { display:flex; align-items:center; justify-content:center; color:var(--text); flex:none; }
  .brand-name { font-size:14px; font-weight:600; letter-spacing:-0.02em; line-height:1.2; }
  .brand-sub { font-size:11px; color:var(--muted); margin-top:4px; line-height:1.2; }
  .nav { padding:12px 8px; display:flex; flex-direction:column; gap:4px; flex:1; overflow-y:auto; }
  .nav-item {
    display:flex; align-items:center; gap:12px; width:100%; padding:8px 12px; border-radius:8px;
    border:none; background:transparent; color:var(--text-secondary); font-size:13px; font-weight:500;
    cursor:pointer; text-align:left; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .nav-item:hover { background:var(--hover); color:var(--text); }
  .nav-item.active { background:var(--elevated); color:var(--text); }
  .nav-ico { width:16px; height:16px; flex:none; }
  .nav-label { flex:1; min-width:0; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .nav-badge {
    display:none; align-items:center; justify-content:center; min-width:20px; height:20px; padding:0 4px;
    box-sizing:border-box;
    border-radius:999px; font-size:11px; font-weight:600; background:var(--elevated); color:var(--text-secondary);
    border:1px solid var(--border); font-variant-numeric:tabular-nums;
  }
  .nav-badge.show { display:inline-flex; }
  .nav-badge.alert { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.3); }
  .nav-rec-dot {
    display:none; width:8px; height:8px; border-radius:50%; background:var(--danger); flex:none;
    animation:pulse 1.4s ease-in-out infinite;
  }
  .nav-rec-dot.show { display:inline-block; }
  .sidebar-foot {
    padding:12px 16px; border-top:1px solid var(--border-subtle); display:flex; flex-direction:column; gap:8px; flex:none;
    font-size:11px; color:var(--muted);
  }
  .foot-row { display:flex; align-items:center; gap:8px; min-width:0; }
  .foot-dot { width:8px; height:8px; border-radius:50%; background:var(--muted); flex:none; }
  .foot-dot.ok { background:var(--ok); }
  .foot-dot.warn { background:var(--warn); }
  .foot-dot.off { background:var(--border); }
  .foot-val { margin-left:auto; color:var(--text-secondary); font-family:var(--mono); font-size:11px; white-space:nowrap; }
  .foot-version { padding-top:4px; border-top:1px solid var(--border-subtle); display:flex; justify-content:space-between; gap:8px; }
  .icon-btn {
    display:inline-flex; align-items:center; justify-content:center; width:32px; height:32px; padding:0; flex:none;
    border:1px solid var(--border); border-radius:8px; background:var(--surface); color:var(--text-secondary);
    cursor:pointer; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .icon-btn:hover { background:var(--hover); color:var(--text); }
  .mobile-only { display:none; }

  .scrim {
    display:none; position:fixed; inset:0; background:var(--overlay); z-index:35;
  }
  .scrim.open { display:block; }
  .main { margin-left:236px; min-width:0; min-height:100vh; }
  .topbar {
    position:sticky; top:0; z-index:30; height:56px; padding:0 24px; display:flex; align-items:center;
    justify-content:space-between; gap:16px; background:var(--bg); border-bottom:1px solid var(--border);
  }
  .topbar-left { display:flex; align-items:center; gap:12px; min-width:0; }
  .view-title { font-size:14px; font-weight:600; letter-spacing:-0.02em; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .topbar-right { display:flex; align-items:center; gap:8px; flex:none; }
  .seg {
    display:inline-flex; align-items:center; gap:4px; padding:4px; border:1px solid var(--border);
    border-radius:8px; background:var(--surface);
  }
  .seg button {
    display:inline-flex; align-items:center; justify-content:center; height:28px; padding:0 12px; border:none;
    border-radius:6px; background:transparent; color:var(--text-secondary); font-size:12px; font-weight:500;
    cursor:pointer; white-space:nowrap; transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .seg button:hover { color:var(--text); }
  .seg button.active { background:var(--accent); color:var(--accent-fg); }
  .countdown {
    display:none; align-items:center; height:32px; padding:0 12px; border-radius:999px; font-size:12px;
    color:var(--danger-fg); background:var(--danger-soft); border:1px solid rgba(244,63,94,0.25);
    font-family:var(--mono); font-variant-numeric:tabular-nums; white-space:nowrap;
  }
  .countdown.show { display:inline-flex; }
  .btn {
    display:inline-flex; align-items:center; justify-content:center; gap:8px; height:32px; padding:0 12px;
    border-radius:8px; border:1px solid var(--border); background:var(--surface); color:var(--text);
    font-size:12px; font-weight:500; white-space:nowrap; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .btn:hover { background:var(--hover); }
  .btn:disabled { opacity:0.45; cursor:not-allowed; }
  .btn:disabled:hover { background:var(--surface); }
  .btn-primary { background:var(--accent); color:var(--accent-fg); border-color:transparent; }
  .btn-primary:hover { background:var(--accent); opacity:0.9; }
  .btn-primary:disabled:hover { background:var(--accent); }
  .btn-danger { background:var(--danger); color:#ffffff; border-color:transparent; }
  .btn-danger:hover { background:var(--danger); opacity:0.9; }
  .btn-ok { background:var(--ok); color:#ffffff; border-color:transparent; }
  .btn-ok:hover { background:var(--ok); opacity:0.9; }
  .btn-ghost { border-color:transparent; background:transparent; color:var(--text-secondary); }
  .btn-ghost:hover { background:var(--hover); color:var(--text); }
  .btn-danger-ghost { border-color:transparent; background:transparent; color:var(--danger-fg); }
  .btn-danger-ghost:hover { background:var(--danger-soft); color:var(--danger-fg); }
  .btn-sm { height:28px; padding:0 8px; font-size:11px; gap:4px; }
  .kbd-hint {
    display:inline-flex; align-items:center; height:20px; padding:0 4px; border-radius:4px; border:1px solid var(--border);
    font-size:10px; color:var(--muted); font-family:var(--mono);
  }

  .banner {
    display:none; padding:12px 24px; align-items:flex-start; gap:12px; font-size:13px;
    border-bottom:1px solid var(--border);
  }
  .banner.show { display:flex; }
  .banner .ico { margin-top:4px; }
  .banner.warn-turbo { background:var(--warn-soft); color:var(--warn-fg); border-bottom-color:rgba(245,158,11,0.25); }
  .banner.warn-unrestricted { background:var(--danger-soft); color:var(--danger-fg); border-bottom-color:rgba(244,63,94,0.25); }
  .banner.warn-killed { background:var(--danger-soft); color:var(--danger-fg); border-bottom-color:rgba(244,63,94,0.25); }

  .page { max-width:1280px; margin:0 auto; padding:24px; }
  .view { display:none; }
  .view.active { display:block; }
  .card {
    background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:20px;
  }
  .card-head {
    display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:16px;
  }
  .card-title {
    margin:0; font-size:13px; font-weight:600; letter-spacing:-0.02em; display:flex; align-items:center;
    gap:8px; flex-wrap:wrap;
  }
  .card-desc { margin:0 0 16px; color:var(--text-secondary); font-size:12px; }
  .count-label { color:var(--muted); font-size:12px; font-weight:400; }

  .status-strip { display:grid; grid-template-columns:repeat(5, minmax(0, 1fr)); gap:12px; margin-bottom:24px; }
  .status-tile {
    position:relative; display:flex; align-items:center; gap:12px; padding:12px; border:1px solid var(--border);
    border-radius:8px; background:var(--surface); min-width:0; transition:border-color 0.14s ease;
  }
  .status-tile.has-popover { cursor:default; }
  .status-tile.has-popover:hover, .status-tile.has-popover:focus-within { border-color:var(--muted); }
  .status-popover {
    position:absolute; left:0; top:calc(100% + 6px); min-width:240px; max-width:320px; z-index:40;
    padding:10px 12px; border:1px solid var(--border); border-radius:8px; background:var(--elevated);
    box-shadow:var(--shadow); opacity:0; visibility:hidden; transform:translateY(-4px); pointer-events:none;
    transition:opacity 0.14s ease, transform 0.14s ease, visibility 0.14s ease;
  }
  .status-tile.has-popover:hover .status-popover,
  .status-tile.has-popover:focus-within .status-popover {
    opacity:1; visibility:visible; transform:translateY(0); pointer-events:auto;
  }
  .status-pop-title { font-size:11px; font-weight:600; color:var(--muted); margin-bottom:6px; letter-spacing:0.02em; }
  .status-pop-row { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:4px 0; font-size:12px; }
  .status-pop-row + .status-pop-row { border-top:1px solid var(--border-subtle); }
  .status-pop-name { display:flex; align-items:center; gap:7px; min-width:0; color:var(--text); font-weight:500; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .status-pop-meta { color:var(--muted); font-size:11px; font-family:var(--mono); flex:none; }
  .status-pop-empty { font-size:12px; color:var(--muted); padding:2px 0; }
  .status-dot { width:8px; height:8px; border-radius:50%; background:var(--muted); flex:none; }
  .status-dot.ok { background:var(--ok); }
  .status-dot.warn { background:var(--warn); }
  .status-dot.danger { background:var(--danger); }
  .status-dot.off { background:var(--border); }
  .status-body { min-width:0; }
  .status-label { font-size:11px; color:var(--muted); line-height:1.3; }
  .status-value { font-size:12px; font-weight:500; margin-top:4px; line-height:1.3; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }

  .kpi-grid { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-bottom:24px; }
  .kpi-card { padding:16px; }
  .kpi-label { font-size:12px; color:var(--text-secondary); }
  .kpi-value {
    margin-top:8px; font-size:24px; font-weight:600; letter-spacing:-0.02em; line-height:1.2;
    font-family:var(--mono); font-variant-numeric:tabular-nums;
  }
  .kpi-sub { margin-top:4px; font-size:11px; color:var(--muted); }
  .grid-2 { display:grid; grid-template-columns:minmax(0, 2fr) minmax(0, 1fr); gap:12px; margin-bottom:24px; }

  .toolbar { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .toolbar-right { display:flex; align-items:center; gap:8px; margin-left:auto; flex-wrap:wrap; }
  .chips { display:inline-flex; align-items:center; gap:4px; flex-wrap:wrap; }
  .chip {
    height:28px; padding:0 12px; border-radius:999px; border:1px solid var(--border); background:transparent;
    color:var(--text-secondary); font-size:11px; font-weight:500; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .chip:hover { background:var(--hover); color:var(--text); }
  .chip.active { background:var(--elevated); color:var(--text); border-color:var(--border); }
  .input {
    height:32px; padding:0 8px; border-radius:8px; border:1px solid var(--border); background:var(--bg);
    color:var(--text); font-size:12px; min-width:0; transition:border-color 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .input::placeholder { color:var(--muted); }
  .input:focus { border-color:var(--accent); outline:none; }
  .input:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
  .input:disabled { opacity:0.5; cursor:not-allowed; }
  select.input { padding-right:24px; }
  textarea.input { height:auto; min-height:120px; padding:8px; resize:vertical; font-family:var(--mono); font-size:12px; }
  .search-input { min-width:240px; }

  .table-wrap { overflow-x:auto; border:1px solid var(--border-subtle); border-radius:8px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th {
    text-align:left; padding:8px 12px; font-size:11px; font-weight:500; color:var(--muted);
    border-bottom:1px solid var(--border); white-space:nowrap; background:var(--surface);
  }
  td { padding:8px 12px; border-bottom:1px solid var(--border-subtle); vertical-align:middle; }
  tbody tr:last-child td { border-bottom:none; }
  td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; }
  td.time-cell { white-space:nowrap; color:var(--muted); }
  tr.clickable { cursor:pointer; transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1); }
  tr.clickable:hover, tr.clickable:focus-visible { background:var(--hover); }
  tr.detail-row td { background:var(--bg); padding:12px; }
  .detail-grid { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:12px; }
  .detail-item { min-width:0; }
  .detail-label { font-size:11px; color:var(--muted); margin-bottom:4px; }
  .detail-value { font-size:12px; color:var(--text); word-break:break-word; }

  .badge {
    display:inline-flex; align-items:center; gap:4px; padding:4px 8px; border-radius:999px; font-size:11px;
    font-weight:500; border:1px solid transparent; white-space:nowrap; line-height:1.4;
  }
  .badge-neutral { background:var(--elevated); color:var(--text-secondary); border-color:var(--border); }
  .badge-ok { background:var(--ok-soft); color:var(--ok-fg); border-color:rgba(16,185,129,0.25); }
  .badge-warn { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.25); }
  .badge-danger { background:var(--danger-soft); color:var(--danger-fg); border-color:rgba(244,63,94,0.25); }

  .canvas-box { min-height:200px; }
  .empty-state { padding:32px 12px; text-align:center; color:var(--muted); font-size:12px; }
  .tl-grid { stroke:var(--border-subtle); stroke-width:1; stroke-dasharray:2 4; }
  .tl-axis { fill:var(--muted); font-size:10px; font-family:var(--mono); }
  .tl-used { fill:var(--text); opacity:0.82; }
  .tl-saved { fill:var(--muted); opacity:0.35; }
  .tl-legend { display:flex; align-items:center; gap:12px; font-size:11px; color:var(--muted); }
  .tl-legend-item { display:inline-flex; align-items:center; gap:4px; }
  .tl-swatch { width:8px; height:8px; border-radius:2px; display:inline-block; }
  .tl-swatch.used { background:var(--text); opacity:0.82; }
  .tl-swatch.saved { background:var(--muted); opacity:0.35; }
  .bar-row { margin-bottom:12px; }
  .bar-row:last-child { margin-bottom:0; }
  .bar-head { display:flex; justify-content:space-between; align-items:center; gap:8px; font-size:12px; margin-bottom:4px; }
  .bar-name { font-weight:500; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .bar-track { height:4px; background:var(--border-subtle); border-radius:999px; overflow:hidden; }
  .bar-fill { height:100%; background:var(--text); opacity:0.82; border-radius:999px; }

  .callout {
    display:flex; align-items:flex-start; gap:8px; padding:12px; border-radius:8px; font-size:12px;
    border:1px solid var(--border); background:var(--elevated); color:var(--text-secondary); margin-bottom:16px;
  }
  .callout.danger { background:var(--danger-soft); color:var(--danger-fg); border-color:rgba(244,63,94,0.25); }
  .callout.warn { background:var(--warn-soft); color:var(--warn-fg); border-color:rgba(245,158,11,0.25); }
  .callout.info { background:var(--elevated); color:var(--text-secondary); border-color:var(--border); }
  .callout .ico { margin-top:4px; }

  .form-grid { display:grid; grid-template-columns:repeat(2, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }
  .form-grid-4 { display:grid; grid-template-columns:repeat(4, minmax(0, 1fr)); gap:12px; margin-top:16px; margin-bottom:16px; }
  .field { display:flex; flex-direction:column; gap:4px; min-width:0; }
  .field-label { font-size:12px; color:var(--text-secondary); }
  .field .input { width:100%; }
  .switch-list { display:flex; flex-direction:column; gap:12px; margin-bottom:16px; }
  .switch { position:relative; display:inline-flex; align-items:center; gap:12px; cursor:pointer; font-size:12px; color:var(--text); }
  .switch input { position:absolute; opacity:0; width:0; height:0; }
  .switch-track {
    position:relative; width:36px; height:20px; border-radius:999px; background:var(--border); flex:none;
    transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .switch-track::after {
    content:""; position:absolute; top:2px; left:2px; width:16px; height:16px; border-radius:50%;
    background:var(--surface); transition:transform 0.15s cubic-bezier(0.4, 0, 0.2, 1), background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .switch input:checked + .switch-track { background:var(--accent); }
  .switch input:checked + .switch-track::after { transform:translateX(16px); background:var(--accent-fg); }
  .switch input:focus-visible + .switch-track { outline:2px solid var(--accent); outline-offset:2px; }
  .switch input:disabled + .switch-track { opacity:0.45; }
  .form-actions { display:flex; justify-content:flex-end; gap:8px; margin-top:16px; }

  .setting-row { display:flex; align-items:center; justify-content:space-between; gap:16px; padding:12px 0; border-bottom:1px solid var(--border-subtle); }
  .setting-row:last-child { border-bottom:none; }
  .setting-title { font-size:12px; font-weight:500; }
  .setting-desc { font-size:11px; color:var(--muted); margin-top:4px; }
  .kv { display:flex; align-items:flex-start; gap:12px; padding:8px 0; border-top:1px solid var(--border-subtle); }
  .kv-label { width:140px; flex:none; font-size:11px; color:var(--muted); }
  .kv-val { font-size:12px; min-width:0; flex:1; }
  .diag-grid { display:grid; grid-template-columns:repeat(3, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }
  .diag-item { border:1px solid var(--border-subtle); border-radius:8px; padding:12px; min-width:0; }
  .diag-label { font-size:11px; color:var(--muted); margin-bottom:8px; }
  .diag-value { font-size:12px; font-weight:500; margin-bottom:4px; }
  .diag-sub { font-size:11px; color:var(--muted); word-break:break-word; }

  .cand-card { border:1px solid var(--border-subtle); border-radius:8px; padding:12px; margin-bottom:12px; }
  .cand-card:last-child { margin-bottom:0; }
  .cand-row { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; flex-wrap:wrap; }
  .cand-info { min-width:0; flex:1; }
  .cand-title { display:flex; align-items:center; gap:8px; flex-wrap:wrap; font-size:12px; }
  .cand-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .step-chips { display:flex; flex-wrap:wrap; gap:4px; margin-top:8px; }
  .step-chip {
    font-size:11px; background:var(--bg); border:1px solid var(--border-subtle); color:var(--text-secondary);
    padding:4px 8px; border-radius:6px; font-family:var(--mono);
  }

  .modal-backdrop {
    display:none; position:fixed; inset:0; z-index:80; background:var(--overlay); backdrop-filter:blur(4px);
    align-items:flex-start; justify-content:center; padding:12vh 16px 24px; overflow-y:auto;
  }
  .modal-backdrop.open { display:flex; }
  .modal {
    width:100%; max-width:440px; background:var(--surface); border:1px solid var(--border); border-radius:12px;
    padding:20px; box-shadow:var(--shadow);
  }
  .modal-lg { max-width:720px; }
  .modal-title { margin:0 0 8px; font-size:15px; font-weight:600; }
  .modal-text { margin:0 0 16px; color:var(--text-secondary); font-size:12px; line-height:1.6; }
  .modal-actions { display:flex; justify-content:flex-end; gap:8px; margin-top:20px; flex-wrap:wrap; }
  .modal-close-row { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; margin-bottom:8px; }
  .modal-close-row .modal-title { margin:0; }
  .file-input { font-size:12px; color:var(--text-secondary); }
  .preview-box {
    margin-top:12px; border:1px solid var(--border-subtle); border-radius:8px; padding:12px;
    max-height:320px; overflow-y:auto; background:var(--bg);
  }
  .err-box {
    margin-top:12px; padding:12px; border-radius:8px; font-size:12px; background:var(--danger-soft);
    border:1px solid rgba(244,63,94,0.25); color:var(--danger-fg);
  }

  .palette { width:100%; max-width:520px; background:var(--surface); border:1px solid var(--border); border-radius:12px; box-shadow:var(--shadow); overflow:hidden; }
  .palette-input-wrap { display:flex; align-items:center; gap:12px; padding:12px 16px; border-bottom:1px solid var(--border-subtle); color:var(--muted); }
  .palette-input { flex:1; border:none; background:transparent; color:var(--text); font-size:13px; outline:none; height:24px; }
  .palette-list { max-height:360px; overflow-y:auto; padding:8px; display:flex; flex-direction:column; gap:4px; }
  .palette-item {
    display:flex; align-items:center; justify-content:space-between; gap:12px; width:100%; padding:8px 12px;
    border:none; border-radius:8px; background:transparent; color:var(--text); font-size:12px; cursor:pointer; text-align:left;
    transition:background 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .palette-item:hover, .palette-item.active { background:var(--hover); }
  .palette-item-left { display:flex; align-items:center; gap:12px; min-width:0; }
  .palette-item-label { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .palette-item-hint { font-size:11px; color:var(--muted); flex:none; }
  .palette-empty { padding:24px 12px; text-align:center; color:var(--muted); font-size:12px; }

  .toast {
    position:fixed; right:24px; bottom:24px; z-index:100; max-width:360px; padding:12px 16px; border-radius:8px;
    background:var(--surface); border:1px solid var(--border); color:var(--text); font-size:12px;
    box-shadow:var(--shadow); opacity:0; transform:translateY(8px); pointer-events:none;
    transition:opacity 0.15s cubic-bezier(0.4, 0, 0.2, 1), transform 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .toast.show { opacity:1; transform:translateY(0); }
  .toast.error { border-color:rgba(244,63,94,0.4); color:var(--danger-fg); }

  .skeleton {
    background:var(--elevated); border-radius:4px; color:transparent !important; animation:pulse 1.6s ease-in-out infinite;
    min-height:12px; display:inline-block; width:100%;
  }
  .skeleton-block { height:16px; margin-bottom:8px; border-radius:8px; }
  @keyframes pulse { 0%, 100% { opacity:1; } 50% { opacity:0.45; } }

  [data-theme="dark"] .theme-sun { display:none; }
  [data-theme="light"] .theme-moon { display:none; }

  @media (max-width: 1120px) {
    .kpi-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); }
    .status-strip { grid-template-columns:repeat(3, minmax(0, 1fr)); }
    .diag-grid { grid-template-columns:repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 960px) {
    .sidebar { transform:translateX(-100%); box-shadow:var(--shadow); }
    .sidebar.open { transform:translateX(0); }
    .mobile-only { display:inline-flex; }
    .main { margin-left:0; }
    .topbar { padding:0 16px; }
    .page { padding:16px; }
    .banner { padding:12px 16px; }
    .grid-2 { grid-template-columns:1fr; }
  }
  @media (max-width: 720px) {
    .view-title { display:none; }
    .kbd-hint { display:none; }
    .seg button { padding:0 8px; font-size:11px; }
    .status-strip { grid-template-columns:repeat(2, minmax(0, 1fr)); }
    .form-grid, .form-grid-4 { grid-template-columns:1fr; }
    .detail-grid { grid-template-columns:1fr; }
    .diag-grid { grid-template-columns:1fr; }
    .kv { flex-direction:column; gap:4px; }
    .kv-label { width:auto; }
  }
  @media (max-width: 560px) {
    .kpi-grid { grid-template-columns:1fr; }
    .kill-label { display:none; }
    .topbar { gap:8px; padding:0 12px; }
    .topbar-right { gap:4px; }
    .countdown { padding:0 8px; font-size:11px; }
    #viewTitle { display:none; }
  }
.foot-version-right { display:inline-flex; align-items:center; gap:6px; }
.update-dot {
  display:none; width:7px; height:7px; border-radius:50%; background:var(--ok); flex:none;
  box-shadow:0 0 0 3px var(--ok-soft);
}
.update-dot.show { display:inline-block; }
.foot-update-row { display:none; }
.foot-update-row.show { display:flex; }
.update-pill {
  display:inline-flex; align-items:center; height:20px; padding:0 8px; border-radius:999px;
  font-size:10px; font-weight:500; background:var(--ok-soft); color:var(--ok-fg);
  border:1px solid rgba(16,185,129,0.25); white-space:nowrap;
}
.foot-dot.ok { background:var(--ok); }
</style>
</head>
<body>
<div id="scrim" class="scrim"></div>
<aside id="sidebar" class="sidebar" aria-label="Main navigation" data-i18n-aria-label="navMain">
  <div class="sidebar-head">
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect x="1.5" y="1.5" width="17" height="17" rx="4" stroke="currentColor" stroke-width="1.5"/>
          <path d="M12.5 7A4 4 0 1 0 12.5 13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
        </svg>
      </span>
      <div>
        <div class="brand-name">CompMaster</div>
        <div class="brand-sub" data-i18n="localControlCenter">Local Control Center</div>
      </div>
    </div>
  </div>
  <nav class="nav" aria-label="Sections" data-i18n-aria-label="navItems">
    <button type="button" class="nav-item active" data-view="overview" aria-current="page">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
      <span class="nav-label" data-i18n="navOverview">Overview</span>
    </button>
    <button type="button" class="nav-item" data-view="activity">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
      <span class="nav-label" data-i18n="navActivity">Activity &amp; Audit</span>
    </button>
    <button type="button" class="nav-item" data-view="apps">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
      <span class="nav-label" data-i18n="navApps">App Permissions</span>
      <span id="navAppsBadge" class="nav-badge alert">0</span>
    </button>
    <button type="button" class="nav-item" data-view="skills">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
      <span class="nav-label" data-i18n="navSkills">Automations</span>
      <span id="navRecDot" class="nav-rec-dot" aria-hidden="true"></span>
      <span id="navSkillsBadge" class="nav-badge">0</span>
    </button>
    <button type="button" class="nav-item" data-view="settings">
      <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
      <span class="nav-label" data-i18n="navSettings">System Settings</span>
    </button>
  </nav>
  <div class="sidebar-foot">
    <div class="foot-row">
      <span id="footEngineDot" class="foot-dot off"></span>
      <span>Engine</span>
      <span id="footEngineVal" class="foot-val">...</span>
    </div>
    <div class="foot-row">
      <span id="footGuardDot" class="foot-dot off"></span>
      <span>CmGuard</span>
      <span id="footGuardVal" class="foot-val">...</span>
    </div>
    <div class="foot-version">
      <span data-i18n="versionLabel">Version</span>
      <span class="foot-version-right">
        <span id="footUpdateDot" class="update-dot" aria-hidden="true"></span>
        <span id="footVersion" class="mono">...</span>
      </span>
    </div>
    <div id="footUpdateRow" class="foot-update-row">
      <span class="update-pill" data-i18n="footUpdateAvailable">Update available</span>
    </div>
  </div>
</aside>

<div class="main">
  <header class="topbar">
    <div class="topbar-left">
      <button type="button" id="btnMenu" class="icon-btn mobile-only" aria-label="Open navigation" aria-expanded="false" data-i18n-aria-label="openNav">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
      </button>
      <div id="viewTitle" class="view-title">Overview</div>
    </div>
    <div class="topbar-right">
      <div class="seg seg-mode" role="group" aria-label="Protection mode" data-i18n-aria-label="modeGroup">
        <button type="button" data-mode="strict" aria-pressed="true" data-i18n="modeStandard">Standard</button>
        <button type="button" data-mode="turbo" aria-pressed="false" data-i18n="modeFast">Fast</button>
        <button type="button" data-mode="unrestricted" aria-pressed="false" data-i18n="modeExtended">Extended</button>
      </div>
      <span id="countdownPill" class="countdown"></span>
      <button type="button" id="btnKill" class="btn btn-danger">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>
        <span id="killLabel" class="kill-label" data-i18n="emergencyPause">Emergency Pause</span>
      </button>
      <button type="button" id="btnPalette" class="btn btn-ghost" aria-label="Open command palette" data-i18n-aria-label="openPaletteAria">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z"/></svg>
        <span class="kbd-hint">Ctrl K</span>
      </button>
      <button type="button" id="btnTheme" class="icon-btn" aria-label="Switch between Dark and Light theme" data-i18n-aria-label="toggleThemeAria">
        <svg class="ico theme-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>
        <svg class="ico theme-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
      </button>
    </div>
  </header>

  <div id="modeBanner" class="banner" role="status">
    <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
    <span id="modeBannerText"></span>
  </div>

  <main class="page">
    <section id="view-overview" class="view active" data-view="overview">
      <div id="statusStrip" class="status-strip"></div>
      <div class="kpi-grid">
        <div class="card kpi-card">
          <div class="kpi-label" data-i18n="kpiTotalCalls">Total requests</div>
          <div id="kpiCalls" class="kpi-value skeleton">0</div>
          <div class="kpi-sub" data-i18n="kpiTotalCallsSub">Commands recorded</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label" data-i18n="kpiTokensUsed">Tokens used</div>
          <div id="kpiUsed" class="kpi-value skeleton">0</div>
          <div id="kpiInOut" class="kpi-sub">In 0 · Out 0</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label" data-i18n="kpiSaved">Estimated savings</div>
          <div id="kpiSaved" class="kpi-value skeleton">0</div>
          <div id="kpiSavedPct" class="kpi-sub">0% vs 1080p full-screen</div>
        </div>
        <div class="card kpi-card">
          <div class="kpi-label" data-i18n="kpiLatency">Average latency</div>
          <div id="kpiLatency" class="kpi-value skeleton">0 ms</div>
          <div id="kpiImg" class="kpi-sub">Image tokens sent: 0 tok</div>
        </div>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="card-head">
            <h2 class="card-title" data-i18n="timelineTitle">Token timeline</h2>
            <div class="tl-legend">
              <span class="tl-legend-item"><span class="tl-swatch used"></span><span data-i18n="legendUsed">Used</span></span>
              <span class="tl-legend-item"><span class="tl-swatch saved"></span><span data-i18n="legendSaved">Saved</span></span>
            </div>
          </div>
          <div id="timelineBox" class="canvas-box"><div class="skeleton skeleton-block" style="height:200px;"></div></div>
        </div>
        <div class="card">
          <div class="card-head"><h2 class="card-title" data-i18n="toolBarsTitle">Distribution by tool</h2></div>
          <div id="toolBars"><div class="skeleton skeleton-block" style="height:160px;"></div></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2 class="card-title" data-i18n="recentTitle">Recent activity</h2>
          <button type="button" id="btnViewAllLog" class="btn btn-sm btn-ghost" data-i18n="viewAllLog">View all logs</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-i18n="colTime">Time</th><th data-i18n="colKind">Type</th><th data-i18n="colActionTool">Action / Tool</th><th data-i18n="colLevel">Level</th><th data-i18n="colStatus">Status</th><th class="num" data-i18n="colToken">Tokens</th>
              </tr>
            </thead>
            <tbody id="recentBody"><tr><td colspan="6"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-activity" class="view" data-view="activity">
      <div class="card">
        <div class="card-head">
          <h2 class="card-title" data-i18n="navActivity">Activity &amp; Audit</h2>
          <span id="wormBadge" class="badge badge-neutral" data-i18n="wormChecking">Verifying WORM chain</span>
        </div>
        <div class="toolbar mb-16">
          <input id="logSearch" class="input search-input" type="search" placeholder="Search by tool, target, level..." aria-label="Search logs" data-i18n-placeholder="logSearchPlaceholder" data-i18n-aria-label="logSearchAria" />
          <div class="chips" role="group" aria-label="Log filters" data-i18n-aria-label="filterGroupAria">
            <button type="button" class="chip active" data-filter="all" data-i18n="filterAll">All</button>
            <button type="button" class="chip" data-filter="policy" data-i18n="filterPolicy">Policy L0–L3</button>
            <button type="button" class="chip" data-filter="blocked" data-i18n="filterBlocked">Blocked</button>
            <button type="button" class="chip" data-filter="tool" data-i18n="filterTool">Tools</button>
          </div>
          <div class="toolbar-right">
            <button type="button" id="btnExportAudit" class="btn btn-sm" data-i18n="exportJson">Export JSON</button>
            <button type="button" id="btnResetMetrics" class="btn btn-sm" data-i18n="resetMetrics">Reset token counters</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-i18n="colTime">Time</th><th data-i18n="colKind">Type</th><th data-i18n="colActionTool">Action / Tool</th><th data-i18n="colLevel">Level</th><th data-i18n="colStatus">Status</th>
                <th class="num" data-i18n="colLatency">Latency</th><th class="num" data-i18n="colToken">Tokens</th><th class="num" data-i18n="colSaved">Saved</th>
              </tr>
            </thead>
            <tbody id="logBody"><tr><td colspan="8"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-apps" class="view" data-view="apps">
      <div id="appsTamperBanner" class="callout danger" style="display:none;"></div>
      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title" data-i18n="appsPolicyTitle">Application permission policy</h2></div>
        <div id="appsLockedNotice" class="callout warn" style="display:none;">
          <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <span data-i18n="lockedNotice">Configuration is locked by the system policy. Local changes are temporarily unavailable.</span>
        </div>
        <div class="form-grid">
          <label class="field">
            <span class="field-label" data-i18n="defaultAccessLabel">Default access</span>
            <select id="appDefaultAccess" class="input">
              <option value="allow" data-i18n="accessAllowOpt">Allow by default (allow)</option>
              <option value="prompt" data-i18n="accessPromptOpt">Ask before use (prompt)</option>
              <option value="deny" data-i18n="accessDenyOpt">Deny by default (deny)</option>
            </select>
          </label>
        </div>
        <div class="switch-list">
          <label class="switch">
            <input type="checkbox" id="chkAllowPersistent" />
            <span class="switch-track"></span>
            <span data-i18n="switchAllowPersistent">Allow persistent approval</span>
          </label>
          <label class="switch">
            <input type="checkbox" id="chkAllowUnsigned" />
            <span class="switch-track"></span>
            <span data-i18n="switchAllowUnsigned">Allow persistent approval for unsigned apps</span>
          </label>
          <label class="switch">
            <input type="checkbox" id="chkRequireInteractive" />
            <span class="switch-track"></span>
            <span data-i18n="switchRequireInteractive">Require interactive on-screen consent</span>
          </label>
        </div>
        <div class="form-actions">
          <button type="button" id="btnSaveAppPolicy" class="btn btn-primary" data-i18n="savePolicy">Save policy</button>
        </div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title"><span data-i18n="pendingTitle">Pending requests</span> <span id="appsPendingCount" class="count-label">0</span></h2>
        </div>
        <div id="appsPendingBox"></div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title"><span data-i18n="grantsTitle">Active grants</span> <span id="appsGrantCount" class="count-label">0</span></h2>
          <div class="toolbar">
            <button type="button" id="btnRevokeAll" class="btn btn-sm" data-i18n="revokeAll">Revoke all sessions</button>
            <button type="button" id="btnRefreshApps" class="btn btn-sm" data-i18n="refresh">Refresh</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-i18n="colAppPublisherPath">Application / Publisher / Path</th><th data-i18n="colScope">Scope</th><th data-i18n="colDecision">Decision</th><th data-i18n="colGrantedBy">Granted by</th><th data-i18n="colTime">Time</th><th data-i18n="colAction">Action</th>
              </tr>
            </thead>
            <tbody id="appsGrantsBody"><tr><td colspan="6"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title"><span data-i18n="rulesTitle">Application rules</span> <span id="appsRulesCount" class="count-label">0</span></h2>
          <button type="button" id="btnAddRule" class="btn btn-sm btn-primary" data-i18n="addRule">Add rule</button>
        </div>
        <div id="appsRulesBox"></div>
      </div>
    </section>

    <section id="view-skills" class="view" data-view="skills">
      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title" data-i18n="skillsTitle">Record &amp; compile automations</h2>
          <div class="toolbar">
            <button type="button" id="btnMineSkills" class="btn btn-sm" data-i18n="mineSkills">Auto-compile</button>
            <button type="button" id="btnOpenImport" class="btn btn-sm" data-i18n="importPackBtn">Import file (.cuskill.json)</button>
          </div>
        </div>
        <div class="toolbar">
          <input id="recLabelInput" class="input search-input" type="text" placeholder="Task name (e.g. invoice_submit)" aria-label="Task name to record" data-i18n-placeholder="recLabelPh" data-i18n-aria-label="recLabelAria" />
          <button type="button" id="btnRecToggle" class="btn btn-primary" data-i18n="recStart">Start recording</button>
          <span id="recStatusTxt" class="muted-text"></span>
        </div>
        <div id="activeTraceBox" class="mt-12"></div>
      </div>
      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title"><span data-i18n="candidatesTitle">Compilable candidates</span> <span id="candCountLbl" class="count-label">0</span></h2>
        </div>
        <div id="candidatesBox"><div class="skeleton skeleton-block" style="height:64px;"></div></div>
      </div>
      <div class="card">
        <div class="card-head">
          <h2 class="card-title"><span data-i18n="savedSkillsTitle">Saved automations</span> <span id="skillCountLbl" class="count-label">0</span></h2>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-i18n="colSkillId">Skill ID</th><th data-i18n="colDescription">Description</th><th data-i18n="colParams">Parameters</th><th class="num" data-i18n="colSteps">Steps</th><th data-i18n="colSecurity">Security</th><th class="num" data-i18n="colRuns">Runs</th><th data-i18n="colActions">Actions</th>
              </tr>
            </thead>
            <tbody id="skillsBody"><tr><td colspan="7"><div class="skeleton skeleton-block"></div></td></tr></tbody>
          </table>
        </div>
      </div>
    </section>

    <section id="view-settings" class="view" data-view="settings">
      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title" data-i18n="startWithWindows">Start with Windows</h2></div>
        <div class="setting-row">
          <div>
            <div class="setting-title" data-i18n="autoStartTitle">Start automatically with Windows</div>
            <div class="setting-desc" data-i18n="autoStartDesc">Open the Control Center and system tray each time you sign in to Windows.</div>
          </div>
          <label class="switch">
            <input type="checkbox" id="chkAutostart" aria-label="Start automatically with Windows" data-i18n-aria-label="autoStartAria" />
            <span class="switch-track"></span>
          </label>
        </div>
        <div class="mt-12">
          <div class="kv">
            <span class="kv-label" data-i18n="registryKey">Registry key</span>
            <span id="autostartRegPath" class="kv-val mono break">HKCU\Software\Microsoft\Windows\CurrentVersion\Run</span>
          </div>
          <div class="kv">
            <span class="kv-label" data-i18n="launchCommand">Launch command</span>
            <span id="autostartCommand" class="kv-val mono break">—</span>
          </div>
        </div>
        <div id="autostartNotice" class="muted-text mt-12"></div>
      </div>

      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title" data-i18n="inputGapTitle">Yield to user input</h2></div>
        <p class="card-desc" data-i18n="inputGapDesc">Pause automated actions while you are using the mouse or keyboard, then resume after user input stops.</p>
        <div id="inputGapLockedNotice" class="callout warn" style="display:none;">
          <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          <span data-i18n="lockedNotice">Configuration is locked by the system policy. Local changes are temporarily unavailable.</span>
        </div>
        <label class="switch">
          <input type="checkbox" id="igEnabled" />
          <span class="switch-track"></span>
          <span data-i18n="inputGapEnable">Enable yield to user input</span>
        </label>
        <div class="form-grid-4">
          <label class="field">
            <span class="field-label" data-i18n="igActivateQuiet">Activation quiet wait (ms)</span>
            <input type="number" id="igActivateQuietMs" class="input mono" min="50" max="10000" step="50" />
          </label>
          <label class="field">
            <span class="field-label" data-i18n="igActivateMax">Activation max wait (ms)</span>
            <input type="number" id="igActivateMaxWaitMs" class="input mono" min="50" max="15000" step="50" />
          </label>
          <label class="field">
            <span class="field-label" data-i18n="igInputQuiet">Input quiet wait (ms)</span>
            <input type="number" id="igInputQuietMs" class="input mono" min="50" max="10000" step="50" />
          </label>
          <label class="field">
            <span class="field-label" data-i18n="igInputMax">Input max wait (ms)</span>
            <input type="number" id="igInputMaxWaitMs" class="input mono" min="50" max="15000" step="50" />
          </label>
        </div>
        <div class="form-actions">
          <button type="button" id="btnSaveInputGap" class="btn btn-primary" data-i18n="saveConfig">Save configuration</button>
        </div>
      </div>

      <div class="card mb-16">
        <div class="card-head"><h2 class="card-title" data-i18n="displayTitle">Display</h2></div>
        <div class="setting-row">
          <div>
            <div class="setting-title" data-i18n="languageTitle">Language</div>
            <div class="setting-desc" data-i18n="languageDesc">Choose the interface language for the Control Center and system tray.</div>
          </div>
          <div class="seg" role="group" aria-label="Language" data-i18n-aria-label="languageAria">
            <button type="button" id="langEn" data-lang-choice="en" aria-pressed="true">English</button>
            <button type="button" id="langVi" data-lang-choice="vi" aria-pressed="false">Tiếng Việt</button>
            <button type="button" id="langZh" data-lang-choice="zh" aria-pressed="false">中文</button>
          </div>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-title" data-i18n="themeTitle">Theme</div>
            <div class="setting-desc" data-i18n="themeDesc">Choose Dark or Light for the control center.</div>
          </div>
          <div class="seg" role="group" aria-label="Theme" data-i18n-aria-label="themeAria">
            <button type="button" id="themeDark" data-theme-choice="dark" aria-pressed="true" data-i18n="themeDark">Dark</button>
            <button type="button" id="themeLight" data-theme-choice="light" aria-pressed="false" data-i18n="themeLight">Light</button>
          </div>
        </div>
        <div class="setting-row">
          <div>
            <div class="setting-title" data-i18n="statusEdgeTitle">Status Edge Indicator</div>
            <div class="setting-desc" data-i18n="statusEdgeDesc">Controlled from the CmTray system tray under Status Edge Indicator.</div>
          </div>
        </div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title" data-i18n="mcpAppsTitle">MCP Applications</h2>
          <div class="toolbar">
            <div class="seg" id="mcpFilterSeg" role="group" aria-label="Filter MCP applications" data-i18n-aria-label="mcpFilterAria">
              <button type="button" id="btnMcpFilterDetected" data-mcp-filter="detected" aria-pressed="true">Detected on device</button>
              <button type="button" id="btnMcpFilterAll" data-mcp-filter="all" aria-pressed="false">All (16)</button>
            </div>
            <button type="button" id="btnSyncSkills" class="btn btn-sm" data-i18n="btnSyncSkills" title="Sync Skills">Sync Skills</button>
          </div>
        </div>
        <p class="card-desc" data-i18n="mcpAppsDesc">Install or remove CompMaster with one click for each local MCP harness.</p>
        <div id="mcpClientsBox"><div class="skeleton skeleton-block" style="height:120px;"></div></div>
      </div>

      <div class="card mb-16">
        <div class="card-head">
          <h2 class="card-title" data-i18n="softwareUpdatesTitle">Software Updates</h2>
          <div class="toolbar">
            <button type="button" id="btnCheckUpdates" class="btn btn-sm" data-i18n="checkNow">Check Now</button>
            <button type="button" id="btnUpdateNow" class="btn btn-sm btn-primary" data-i18n="updateNow">Update Now</button>
            <a id="btnOpenReleases" class="btn btn-sm" target="_blank" rel="noopener noreferrer" href="https://github.com/NgShawn7/CompMaster/releases" data-i18n="openGitHubReleases" style="display:none;">Open GitHub Releases</a>
          </div>
        </div>
        <p class="card-desc" data-i18n="softwareUpdatesDesc">Check GitHub Releases for a signed, SHA-256 verified update. Git checkouts stay read-only.</p>
        <div class="kv">
          <span class="kv-label" data-i18n="updCurrentVersion">Current version</span>
          <span id="updCurrentVersion" class="kv-val mono">—</span>
        </div>
        <div class="kv">
          <span class="kv-label" data-i18n="updLatestVersion">Latest version</span>
          <span id="updLatestVersion" class="kv-val mono">—</span>
        </div>
        <div class="kv">
          <span class="kv-label" data-i18n="updStatusLabel">Status</span>
          <span id="updStatus" class="kv-val">—</span>
        </div>
        <div class="kv">
          <span class="kv-label" data-i18n="updInstallKindLabel">Install kind</span>
          <span id="updInstallKind" class="kv-val">—</span>
        </div>
        <div class="kv">
          <span class="kv-label" data-i18n="updLastCheckedLabel">Last checked</span>
          <span id="updLastChecked" class="kv-val mono">—</span>
        </div>
        <div class="switch-list mt-12">
          <label class="switch">
            <input type="checkbox" id="chkAutoCheck" />
            <span class="switch-track"></span>
            <span><span data-i18n="autoCheckLabel">Auto-check every 24h</span><span class="muted-text"> · <span data-i18n="autoCheckDesc">Periodically query GitHub Releases in the background.</span></span></span>
          </label>
          <label class="switch">
            <input type="checkbox" id="chkAutoApply" />
            <span class="switch-track"></span>
            <span><span data-i18n="autoApplyLabel">Auto-install updates</span><span class="muted-text"> · <span data-i18n="autoApplyDesc">Download, verify SHA-256, and stage updates automatically. Blocked on Git checkouts and system-locked profiles.</span></span></span>
          </label>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title" data-i18n="diagnosticsTitle">Diagnostics &amp; connection</h2>
          <button type="button" id="btnRefreshSystem" class="btn btn-sm" data-i18n="refreshDiagnostics">Refresh</button>
        </div>
        <div id="diagBox"><div class="skeleton skeleton-block" style="height:120px;"></div></div>
      </div>
    </section>
  </main>
</div>

<div id="unresModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="unresModalTitle">
    <h3 id="unresModalTitle" class="modal-title" data-i18n="unresModalTitle">Enable Extended mode?</h3>
    <p class="modal-text" data-i18n="unresModalText">The AI will perform actions without asking for confirmation and may reach sensitive items. The Win+Alt+K emergency pause brake and the Emergency Pause button always stay active.</p>
    <div class="field mb-16">
      <label class="field-label" for="unresDuration" data-i18n="unresDurationLabel">Auto-revert to Standard after</label>
      <select id="unresDuration" class="input">
        <option value="15" data-i18n="unres15">15 minutes</option>
        <option value="30" selected data-i18n="unres30">30 minutes</option>
        <option value="60" data-i18n="unres60">60 minutes</option>
        <option value="0" data-i18n="unresNever">Do not auto-revert</option>
      </select>
    </div>
    <label class="switch">
      <input type="checkbox" id="chkRevertReboot" checked />
      <span class="switch-track"></span>
      <span data-i18n="unresRevertReboot">Auto-revert to Standard on system restart</span>
    </label>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="unresModal" data-i18n="cancelBtn">Cancel</button>
      <button type="button" id="btnConfirmUnres" class="btn btn-danger" data-i18n="unresConfirm">Enable Extended mode</button>
    </div>
  </div>
</div>

<div id="guardModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="guardModalTitle">
    <h3 id="guardModalTitle" class="modal-title" data-i18n="guardModalTitle">Resume operation?</h3>
    <p class="modal-text" data-i18n="guardModalText">CmGuard has triggered an emergency pause. Confirm the current environment is safe before unlocking and resuming.</p>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="guardModal" data-i18n="cancelBtn">Cancel</button>
      <button type="button" id="btnConfirmGuard" class="btn btn-primary" data-i18n="guardConfirm">Confirm resume</button>
    </div>
  </div>
</div>

<div id="ruleModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal modal-lg" role="dialog" aria-modal="true" aria-labelledby="ruleModalTitle">
    <div class="modal-close-row">
      <h3 id="ruleModalTitle" class="modal-title" data-i18n="ruleModalTitle">Add application rule</h3>
      <button type="button" class="icon-btn" data-close="ruleModal" aria-label="Close" data-i18n-aria-label="closeAria">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <p class="modal-text" data-i18n="ruleModalDesc">Fill in at least one match criterion. Rules apply to permission requests and app launch actions.</p>
    <div class="form-grid">
      <label class="field">
        <span class="field-label" data-i18n="ruleIdLabel">Rule ID (optional)</span>
        <input type="text" id="ruleId" class="input" placeholder="e.g. office_word" data-i18n-placeholder="ruleIdPh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleExeLabel">Executable</span>
        <input type="text" id="ruleExe" class="input" placeholder="e.g. WINWORD.EXE" data-i18n-placeholder="ruleExePh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="rulePublisherLabel">Publisher</span>
        <input type="text" id="rulePublisher" class="input" placeholder="Signed publisher name" data-i18n-placeholder="rulePublisherPh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleProductLabel">Product name</span>
        <input type="text" id="ruleProduct" class="input" placeholder="Product name" data-i18n-placeholder="ruleProductPh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleAumidLabel">AUMID</span>
        <input type="text" id="ruleAumid" class="input" placeholder="Application User Model ID" data-i18n-placeholder="ruleAumidPh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleShaLabel">SHA-256</span>
        <input type="text" id="ruleSha256" class="input mono" placeholder="Full SHA-256 hash" data-i18n-placeholder="ruleShaPh" />
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleAccessLabel">Access</span>
        <select id="ruleAccess" class="input">
          <option value="allow" data-i18n="accessAllow">Allow</option>
          <option value="prompt" selected data-i18n="accessPrompt">Ask</option>
          <option value="deny" data-i18n="accessDeny">Deny</option>
        </select>
      </label>
      <label class="field">
        <span class="field-label" data-i18n="ruleLaunchLabel">Launch permission</span>
        <select id="ruleLaunch" class="input">
          <option value="default" selected data-i18n="ruleLaunchDefaultOpt">Default</option>
          <option value="allow" data-i18n="ruleLaunchAllowOpt">Allow</option>
          <option value="block" data-i18n="ruleLaunchBlockOpt">Block</option>
        </select>
      </label>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="ruleModal" data-i18n="cancelBtn">Cancel</button>
      <button type="button" id="btnSaveRule" class="btn btn-primary" data-i18n="saveRule">Save rule</button>
    </div>
  </div>
</div>

<div id="importModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal modal-lg" role="dialog" aria-modal="true" aria-labelledby="importModalTitle">
    <div class="modal-close-row">
      <h3 id="importModalTitle" class="modal-title" data-i18n="importModalTitle">Import automation file (.cuskill.json)</h3>
      <button type="button" class="icon-btn" data-close="importModal" aria-label="Close" data-i18n-aria-label="closeAria">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>
    <p class="modal-text" data-i18n="importModalDesc">Every external automation pack is statically scanned against Strict L3 and its L2 level is recomputed locally before being re-signed with this machine key. L2 steps require approval at runtime; L3 steps are denied.</p>
    <div class="toolbar mb-16">
      <input type="file" id="packFileInp" class="file-input" accept=".json,.cuskill.json" aria-label="Choose automation file" data-i18n-aria-label="importFileAria" />
      <input type="text" id="importSkillIdInp" class="input" placeholder="Override skill ID (optional)" data-i18n-placeholder="importSkillIdPh" />
      <label class="switch">
        <input type="checkbox" id="chkOverwriteSkill" />
        <span class="switch-track"></span>
        <span data-i18n="importOverwrite">Overwrite if ID exists</span>
      </label>
    </div>
    <textarea id="packJsonInp" class="input" placeholder="Choose a .cuskill.json file or paste JSON content here..." data-i18n-placeholder="importTextareaPh"></textarea>
    <div id="importErrorBox" class="err-box" style="display:none;"></div>
    <div id="importPreviewBox" class="preview-box" style="display:none;"></div>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="importModal" data-i18n="cancelBtn">Cancel</button>
      <button type="button" id="btnPreviewImport" class="btn btn-primary" data-i18n="previewImport">Scan safely &amp; Preview</button>
      <button type="button" id="btnConfirmImport" class="btn btn-ok" disabled data-i18n="confirmImport">Confirm L2 &amp; Sign locally</button>
    </div>
  </div>
</div>

<div id="updateModal" class="modal-backdrop" aria-hidden="true">
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="updateModalTitle">
    <h3 id="updateModalTitle" class="modal-title" data-i18n="updateModalTitle">Install this update?</h3>
    <p class="modal-text" data-i18n="updateModalText">CompMaster will gracefully shut down the engine, back up the current installation, copy the verified payload, and restart the Control Center and tray. The app will briefly disconnect.</p>
    <div class="modal-actions">
      <button type="button" class="btn" data-close="updateModal" data-i18n="cancelBtn">Cancel</button>
      <button type="button" id="btnConfirmUpdate" class="btn btn-primary" data-i18n="updateModalConfirm">Confirm update</button>
    </div>
  </div>
</div>

<div id="paletteModal" class="modal-backdrop" aria-hidden="true">
  <div class="palette" role="dialog" aria-modal="true" aria-label="Command palette" data-i18n-aria-label="paletteAria">
    <div class="palette-input-wrap">
      <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <input id="paletteInput" class="palette-input" type="text" placeholder="Search views or quick actions..." aria-label="Search commands" data-i18n-placeholder="palettePlaceholder" data-i18n-aria-label="paletteInputAria" />
    </div>
    <div id="paletteList" class="palette-list"></div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
window.__CM_CSRF__ = __CSRF_JSON__;
var I18N = __I18N_JSON__;
(function () {
  'use strict';

  var LOCALES = { en: 'en-US', vi: 'vi-VN', zh: 'zh-CN' };
  var ICON_PLAY = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
  var ICON_PAUSE = '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>';
  var ICONS = {
    overview: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
    activity: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
    apps: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
    skills: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    settings: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>',
    sun: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.93" y1="19.07" x2="6.34" y2="17.66"/><line x1="17.66" y1="6.34" x2="19.07" y2="4.93"/></svg>',
    download: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    refresh: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>',
    power: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>'
  };
  var VIEW_DEFS = {
    overview: { titleKey: 'navOverview', hash: '#overview' },
    activity: { titleKey: 'navActivity', hash: '#activity' },
    apps: { titleKey: 'navApps', hash: '#apps' },
    skills: { titleKey: 'navSkills', hash: '#skills' },
    settings: { titleKey: 'navSettings', hash: '#settings' }
  };

  var lastState = null;
  var lastSkillState = null;
  var lastAppsState = null;
  var lastSystemState = null;
  var activeView = 'overview';
  var activeFilter = 'all';
  var expandedLogKey = null;
  var pendingImport = null;
  var appPolicyDirty = false;
  var inputGapDirty = false;
  var candInputVals = {};
  var paletteItems = [];
  var paletteIndex = 0;
  var toastTimer = null;
  var currentLang = 'en';
  var langInitDone = false;
  var mcpClientFilter = 'detected';

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }
  function normalizeLangClient(raw) {
    var s = String(raw == null ? '' : raw).trim().toLowerCase();
    if (s.indexOf('zh') === 0) return 'zh';
    if (s.indexOf('vi') === 0) return 'vi';
    if (s.indexOf('en') === 0) return 'en';
    return 'en';
  }
  function getStoredLang() {
    try {
      var v = localStorage.getItem('cm_cc_lang');
      if (v === 'en' || v === 'vi' || v === 'zh') return v;
    } catch (e) {}
    return null;
  }
  function t(key, vars) {
    var table = I18N[currentLang] || I18N.en;
    var val = Object.prototype.hasOwnProperty.call(table, key) ? table[key] : (I18N.en[key] || key);
    if (vars) {
      Object.keys(vars).forEach(function (k) {
        val = val.replace(new RegExp('\\{' + k + '\\}', 'g'), String(vars[k]));
      });
    }
    return val;
  }
  function locale() { return LOCALES[currentLang] || 'en-US'; }
  function fmtNum(n) { return Number(n || 0).toLocaleString(locale()); }
  function fmtTime(ms) {
    if (!ms) return '-';
    try { return new Date(Number(ms)).toLocaleTimeString(locale(), { hour12: false }); } catch (e) { return '-'; }
  }
  function fmtDateTime(ms) {
    if (!ms) return t('updNever');
    try { return new Date(Number(ms)).toLocaleString(locale(), { hour12: false }); } catch (e) { return '-'; }
  }
  function fmtCountdown(sec) {
    if (sec == null || sec < 0) return '';
    var m = Math.floor(sec / 60), s = Math.floor(sec % 60);
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }
  function showToast(msg, isError) {
    var node = $('toast');
    if (!node) return;
    node.textContent = String(msg || '');
    node.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { node.className = 'toast'; }, 2800);
  }

  function applyTheme(theme) {
    var th = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', th);
    try { localStorage.setItem('cm_cc_theme', th); } catch (e) {}
    var bd = $('themeDark'), bl = $('themeLight');
    if (bd && bl) {
      bd.classList.toggle('active', th === 'dark');
      bl.classList.toggle('active', th === 'light');
      bd.setAttribute('aria-pressed', th === 'dark' ? 'true' : 'false');
      bl.setAttribute('aria-pressed', th === 'light' ? 'true' : 'false');
    }
  }
  function toggleTheme() {
    applyTheme(document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light');
  }

  function applyLanguage(lang, opts) {
    opts = opts || {};
    currentLang = normalizeLangClient(lang);
    try { localStorage.setItem('cm_cc_lang', currentLang); } catch (e) {}
    document.documentElement.setAttribute('lang', currentLang);
    document.title = t('pageTitle');
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute('data-i18n');
      if (key) nodes[i].textContent = t(key);
    }
    var phs = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < phs.length; j++) {
      var pk = phs[j].getAttribute('data-i18n-placeholder');
      if (pk) phs[j].setAttribute('placeholder', t(pk));
    }
    var arias = document.querySelectorAll('[data-i18n-aria-label]');
    for (var a = 0; a < arias.length; a++) {
      var ak = arias[a].getAttribute('data-i18n-aria-label');
      if (ak) arias[a].setAttribute('aria-label', t(ak));
    }
    var titles = document.querySelectorAll('[data-i18n-title]');
    for (var ti = 0; ti < titles.length; ti++) {
      var tk = titles[ti].getAttribute('data-i18n-title');
      if (tk) titles[ti].setAttribute('title', t(tk));
    }
    var langBtns = document.querySelectorAll('[data-lang-choice]');
    for (var lb = 0; lb < langBtns.length; lb++) {
      var on = String(langBtns[lb].getAttribute('data-lang-choice') || '') === currentLang;
      langBtns[lb].classList.toggle('active', on);
      langBtns[lb].setAttribute('aria-pressed', on ? 'true' : 'false');
    }
    updateViewTitle();
    if (!opts.skipRerender) {
      if (lastState) renderState(lastState);
      if (lastAppsState) renderApps(lastAppsState);
      if (lastSkillState) renderSkillStudio(lastSkillState);
      if (lastSystemState) renderSystem();
      renderInputGapSettings();
      var pal = $('paletteModal');
      if (pal && pal.classList.contains('open')) renderPalette();
    }
  }
  async function syncLanguageToServer(lang) {
    if (lastState && lastState.uiSettings) lastState.uiSettings.language = lang;
    if (lastSystemState && lastSystemState.uiSettings) lastSystemState.uiSettings.language = lang;
    try {
      await fetch('/api/settings/ui', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify({ language: lang })
      });
    } catch (e) {}
  }
  function setLanguage(lang) {
    var norm = normalizeLangClient(lang);
    applyLanguage(norm);
    syncLanguageToServer(norm);
  }
  function updateViewTitle() {
    var vt = $('viewTitle');
    if (!vt) return;
    var def = VIEW_DEFS[activeView] || VIEW_DEFS.overview;
    vt.textContent = t(def.titleKey);
  }

  function openModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.add('open');
    m.setAttribute('aria-hidden', 'false');
  }
  function closeModal(id) {
    var m = $(id);
    if (!m) return;
    m.classList.remove('open');
    m.setAttribute('aria-hidden', 'true');
  }
  function closeAllModals() {
    var nodes = document.querySelectorAll('.modal-backdrop.open');
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].classList.remove('open');
      nodes[i].setAttribute('aria-hidden', 'true');
    }
  }
  function openSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.add('open');
    if (sc) sc.classList.add('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'true');
  }
  function closeSidebar() {
    var sb = $('sidebar'), sc = $('scrim');
    if (sb) sb.classList.remove('open');
    if (sc) sc.classList.remove('open');
    var b = $('btnMenu');
    if (b) b.setAttribute('aria-expanded', 'false');
  }

  async function apiPost(path, body, opts) {
    opts = opts || {};
    var data = { ok: false };
    try {
      var res = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify(body || {})
      });
      var parsed = null;
      try { parsed = await res.json(); } catch (e) { parsed = null; }
      data = parsed && typeof parsed === 'object' ? parsed : {};
      if (!res.ok || data.ok === false) {
        var msg = data.detail || data.error || data.status || ('HTTP ' + res.status);
        showToast(t('apiActionFailed', { msg: msg }), true);
      }
    } catch (e) {
      data = { ok: false, error: 'NETWORK_ERROR' };
      showToast(t('networkError'), true);
    }
    if (opts.refreshState !== false) await fetchState();
    return data;
  }

  async function fetchState() {
    try {
      var res = await fetch('/api/state', { cache: 'no-store' });
      if (res.ok) renderState(await res.json());
    } catch (e) {}
  }
  async function fetchApps() {
    try {
      var res = await fetch('/api/apps', { cache: 'no-store' });
      if (res.ok) renderApps(await res.json());
    } catch (e) {}
  }
  async function fetchSkills() {
    try {
      var res = await fetch('/api/skills', { cache: 'no-store' });
      if (res.ok) renderSkillStudio(await res.json());
    } catch (e) {}
  }
  async function fetchSystem() {
    try {
      var res = await fetch('/api/system', { cache: 'no-store' });
      if (res.ok) {
        lastSystemState = await res.json();
        renderSystem();
        renderStatusStrip();
        renderInputGapSettings();
      }
    } catch (e) {}
  }

  function normalizeView(raw) {
    var v = String(raw || '');
    if (v.charAt(0) === '#') v = v.slice(1);
    v = v.toLowerCase();
    if (v === 'monitor' || v === 'overview' || !v) return 'overview';
    if (v === 'activity' || v === 'apps' || v === 'skills' || v === 'settings') return v;
    return 'overview';
  }
  function setView(view, opts) {
    opts = opts || {};
    var v = normalizeView(view);
    activeView = v;
    var sections = document.querySelectorAll('.view');
    for (var i = 0; i < sections.length; i++) sections[i].classList.toggle('active', sections[i].dataset.view === v);
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var j = 0; j < navs.length; j++) {
      var on = navs[j].dataset.view === v;
      navs[j].classList.toggle('active', on);
      if (on) navs[j].setAttribute('aria-current', 'page'); else navs[j].removeAttribute('aria-current');
    }
    $('viewTitle').textContent = t(VIEW_DEFS[v].titleKey);
    if (!opts.skipHash) {
      var target = VIEW_DEFS[v].hash;
      if (window.location.hash !== target) {
        try { history.replaceState(null, '', target); } catch (e) { window.location.hash = target; }
      }
    }
    closeSidebar();
    if (v === 'apps') fetchApps();
    if (v === 'skills') fetchSkills();
    if (v === 'settings') { fetchSystem(); renderInputGapSettings(); }
  }

  function renderTimeline(events) {
    var box = $('timelineBox');
    var slice = (events || []).slice(-40);
    if (!slice.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('timelineEmpty')) + '</div>';
      return;
    }
    var w = 760, h = 200, pl = 48, pr = 12, pt = 12, pb = 24;
    var pw = w - pl - pr, ph = h - pt - pb;
    var maxV = 100;
    for (var k = 0; k < slice.length; k++) {
      var ev0 = slice[k] || {};
      var tot0 = Math.max(0, Number(ev0.totalTokens) || 0);
      var sav0 = Math.max(0, Number(ev0.savedTokensEst) || 0);
      if (tot0 + sav0 > maxV) maxV = tot0 + sav0;
    }
    var slot = pw / slice.length;
    var bw = Math.max(4, Math.min(20, slot * 0.68));
    var svg = '<svg viewBox="0 0 760 200" role="img" aria-label="' + esc(t('timelineAria')) + '" style="width:100%;height:auto;display:block;">';
    var fracs = [0, 0.25, 0.5, 0.75, 1];
    for (var f = 0; f < fracs.length; f++) {
      var y = pt + ph * (1 - fracs[f]);
      svg += '<line class="tl-grid" x1="' + pl + '" y1="' + y.toFixed(1) + '" x2="' + (w - pr) + '" y2="' + y.toFixed(1) + '"></line>';
      svg += '<text class="tl-axis" x="' + (pl - 8) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end">' + esc(fmtNum(Math.round(maxV * fracs[f]))) + '</text>';
    }
    for (var i = 0; i < slice.length; i++) {
      var ev = slice[i] || {};
      var tot = Math.max(0, Number(ev.totalTokens) || 0);
      var sav = Math.max(0, Number(ev.savedTokensEst) || 0);
      var x = pl + i * slot + (slot - bw) / 2;
      var ht = (tot / maxV) * ph;
      var hs = (sav / maxV) * ph;
      var yt = pt + ph - ht;
      var ys = yt - hs;
      svg += '<rect class="tl-saved" x="' + x.toFixed(1) + '" y="' + ys.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(0, hs).toFixed(1) + '" rx="2"><title>' + esc(t('timelineTooltipSaved', { tool: ev.tool || '', n: fmtNum(sav) })) + '</title></rect>';
      svg += '<rect class="tl-used" x="' + x.toFixed(1) + '" y="' + yt.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, ht).toFixed(1) + '" rx="2"><title>' + esc(t('timelineTooltipUsed', { tool: ev.tool || '', n: fmtNum(tot) })) + '</title></rect>';
    }
    svg += '</svg>';
    box.innerHTML = svg;
  }

  function renderToolBars(byTool) {
    var box = $('toolBars');
    var entries = Object.keys(byTool || {}).map(function (name) {
      var d = byTool[name] || {};
      return { name: name, tok: Math.max(0, Number(d.totalTokens) || 0), calls: Math.max(0, Number(d.calls) || 0) };
    }).sort(function (a, b) { return b.tok - a.tok; });
    if (!entries.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('toolBarsEmpty')) + '</div>';
      return;
    }
    var maxT = 1;
    for (var i = 0; i < entries.length; i++) if (entries[i].tok > maxT) maxT = entries[i].tok;
    box.innerHTML = entries.slice(0, 8).map(function (e) {
      var pct = Math.max(4, Math.min(100, Math.round((e.tok / maxT) * 100)));
      return '<div class="bar-row"><div class="bar-head"><span class="bar-name">' + esc(e.name) + ' <span class="muted-text">' + esc(t('toolBarsCalls', { n: fmtNum(e.calls) })) + '</span></span><span class="mono muted-text">' + esc(fmtNum(e.tok)) + ' tok</span></div><div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div></div>';
    }).join('');
  }

  function levelBadge(level) {
    var lv = String(level || '');
    if (!lv) return '-';
    var cls = lv === 'L3' ? 'badge-danger' : (lv === 'L2' ? 'badge-warn' : 'badge-neutral');
    return '<span class="badge ' + cls + '">' + esc(lv) + '</span>';
  }
  function statusBadge(ok, status) {
    return '<span class="badge ' + (ok ? 'badge-ok' : 'badge-danger') + '">' + esc(status || (ok ? 'OK' : t('errorLabel'))) + '</span>';
  }
  function kindLabel(kind) {
    return kind === 'policy' ? t('kindPolicy') : t('kindTool');
  }

  function renderRecent() {
    var tbody = $('recentBody');
    if (!lastState) return;
    var rows = (lastState.unifiedLog || []).slice(0, 8);
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6"><div class="empty-state">' + esc(t('recentEmpty')) + '</div></td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(function (r) {
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      return '<tr>' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '</tr>';
    }).join('');
  }

  function logRowKey(r, idx) {
    return String(r.tsMs || 0) + '|' + String(r.kind || '') + '|' + String(r.tool || '') + '|' + String(idx);
  }
  function renderLogDetail(r) {
    var elapsed = r.elapsedMs ? Number(r.elapsedMs).toFixed(1) + ' ms' : '-';
    return '<div class="detail-grid">' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailSource')) + '</div><div class="detail-value mono">' + esc(r.source || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailTarget')) + '</div><div class="detail-value mono break">' + esc(r.target || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailDetail')) + '</div><div class="detail-value break">' + esc(r.detail || '-') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailLatency')) + '</div><div class="detail-value mono">' + esc(elapsed) + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailTotalTokens')) + '</div><div class="detail-value mono">' + esc(r.totalTokens ? fmtNum(r.totalTokens) : '0') + '</div></div>' +
      '<div class="detail-item"><div class="detail-label">' + esc(t('detailSavedEst')) + '</div><div class="detail-value mono">' + esc(r.savedTokensEst ? fmtNum(r.savedTokensEst) : '0') + '</div></div>' +
      '</div>';
  }
  function renderActivityTable() {
    if (!lastState) return;
    var input = $('logSearch');
    var q = (input ? input.value : '').trim().toLowerCase();
    var rows = (lastState.unifiedLog || []).filter(function (item) {
      if (activeFilter === 'policy' && item.kind !== 'policy') return false;
      if (activeFilter === 'tool' && item.kind === 'policy') return false;
      if (activeFilter === 'blocked' && item.ok) return false;
      if (q) {
        var hay = [item.tool, item.target, item.level, item.status, item.detail, item.source].join(' ').toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
    var tbody = $('logBody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8"><div class="empty-state">' + esc(t('logEmpty')) + '</div></td></tr>';
      return;
    }
    var html = '';
    rows.slice(0, 100).forEach(function (r, idx) {
      var key = logRowKey(r, idx);
      var expanded = expandedLogKey === key;
      var targetTxt = r.target ? ' <span class="muted-text">' + esc(r.target) + '</span>' : '';
      html += '<tr class="clickable" tabindex="0" data-log-key="' + esc(key) + '" aria-expanded="' + (expanded ? 'true' : 'false') + '">' +
        '<td class="time-cell mono">' + esc(fmtTime(r.tsMs)) + '</td>' +
        '<td>' + esc(kindLabel(r.kind)) + '</td>' +
        '<td><strong>' + esc(r.tool || '-') + '</strong>' + targetTxt + '</td>' +
        '<td>' + levelBadge(r.level) + '</td>' +
        '<td>' + statusBadge(!!r.ok, r.status) + '</td>' +
        '<td class="num mono">' + (r.elapsedMs ? esc(Number(r.elapsedMs).toFixed(1)) + ' ms' : '-') + '</td>' +
        '<td class="num mono">' + (r.totalTokens ? esc(fmtNum(r.totalTokens)) : '-') + '</td>' +
        '<td class="num mono">' + (r.savedTokensEst ? '+' + esc(fmtNum(r.savedTokensEst)) : '-') + '</td>' +
        '</tr>';
      if (expanded) html += '<tr class="detail-row"><td colspan="8">' + renderLogDetail(r) + '</td></tr>';
    });
    tbody.innerHTML = html;
    var trs = tbody.querySelectorAll('tr[data-log-key]');
    for (var i = 0; i < trs.length; i++) {
      (function (tr) {
        var activate = function () {
          var k = tr.getAttribute('data-log-key') || '';
          expandedLogKey = (expandedLogKey === k) ? null : k;
          renderActivityTable();
        };
        tr.addEventListener('click', activate);
        tr.addEventListener('keydown', function (ev) {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); activate(); }
        });
      })(trs[i]);
    }
  }

  function isSystemLocked() {
    if (lastSystemState && typeof lastSystemState.systemLocked === 'boolean') return lastSystemState.systemLocked;
    if (lastState && lastState.appConsentSummary && typeof lastState.appConsentSummary.systemLocked === 'boolean') return lastState.appConsentSummary.systemLocked;
    return false;
  }

  function buildClientsPopoverHtml(clients) {
    var list = Array.isArray(clients) ? clients : [];
    var rows = list.length
      ? list.map(function (item) {
          var c = item || {};
          var label = String(c.displayName || c.clientInfoName || c.client || '').trim() || ('PID ' + String(c.pid || '?'));
          var metaParts = [];
          if (c.pid) metaParts.push('PID ' + c.pid);
          if (c.transport) metaParts.push(String(c.transport));
          return '<div class="status-pop-row"><span class="status-pop-name"><span class="status-dot ok"></span>' + esc(label) + '</span><span class="status-pop-meta">' + esc(metaParts.join(' · ')) + '</span></div>';
        }).join('')
      : '<div class="status-pop-empty">' + esc(t('statusClientsNone')) + '</div>';
    return '<div class="status-popover" role="tooltip"><div class="status-pop-title">' + esc(t('statusClients')) + '</div>' + rows + '</div>';
  }

  function buildAppPolicyTile(s) {
    var summary = (s && s.appConsentSummary) ? s.appConsentSummary : {};
    var defAccess = String(summary.defaultAppAccess || 'allow').toLowerCase();
    var policyLabel = defAccess === 'deny' ? t('statusPolicyDeny') : (defAccess === 'prompt' ? t('statusPolicyAsk') : t('statusPolicyAllow'));
    var pending = Number(summary.pendingCount || 0);
    var grants = Number(summary.activeGrantsCount || 0);
    var dot = summary.consentTampered ? 'danger' : (pending > 0 ? 'warn' : (defAccess === 'allow' ? 'ok' : 'warn'));
    var val = pending > 0 ? (policyLabel + ' · ' + t('statusPolicyPending', { n: pending })) : policyLabel;
    var pop = '<div class="status-popover" role="tooltip"><div class="status-pop-title">' + esc(t('statusAppPolicy')) + '</div>'
      + '<div class="status-pop-row"><span class="status-pop-name">' + esc(policyLabel) + '</span><span class="status-pop-meta">' + esc(t('statusPolicyGrants', { n: grants })) + '</span></div>'
      + '<div class="status-pop-row"><span class="status-pop-empty">' + esc(t('statusPolicyPending', { n: pending })) + '</span></div>'
      + '</div>';
    return { label: t('statusAppPolicy'), value: val, dot: dot, popover: pop };
  }

  function renderStatusStrip() {
    var box = $('statusStrip');
    if (!box) return;
    if (!lastState) {
      box.innerHTML = '<div class="status-tile"><span class="skeleton skeleton-block" style="height:16px;"></span></div>'.repeat(5);
      return;
    }
    var s = lastState;
    var pip = lastSystemState && lastSystemState.pip ? lastSystemState.pip : null;
    var pipTxt = pip ? (pip.active ? (t('statusOn') + (pip.mode ? ' · ' + pip.mode : '')) : t('statusOff')) : t('statusChecking');
    var pipDot = pip ? (pip.active ? 'ok' : 'off') : 'off';
    var engineVal = s.daemonRunning ? (t('statusEngineRunning') + (s.daemonPid ? ' · PID ' + s.daemonPid : '')) : t('statusWaiting');
    var activeCount = Number(s.activeClients || (Array.isArray(s.clients) ? s.clients.length : 0));
    var tiles = [
      { label: t('statusEngine'), value: engineVal, dot: s.daemonRunning ? 'ok' : 'off' },
      { label: t('statusGuard'), value: s.guardPid ? ('PID ' + s.guardPid) : t('statusReady'), dot: s.guardPid ? 'ok' : 'off' },
      { label: t('statusClients'), value: String(activeCount), dot: activeCount > 0 ? 'ok' : 'off', popover: buildClientsPopoverHtml(s.clients) },
      buildAppPolicyTile(s),
      { label: t('statusPip'), value: pipTxt, dot: pipDot }
    ];
    box.innerHTML = tiles.map(function (tile) {
      var cls = tile.popover ? 'status-tile has-popover' : 'status-tile';
      var tab = tile.popover ? ' tabindex="0"' : '';
      return '<div class="' + cls + '"' + tab + '><span class="status-dot ' + tile.dot + '"></span><div class="status-body"><div class="status-label">' + esc(tile.label) + '</div><div class="status-value">' + esc(tile.value) + '</div></div>' + (tile.popover || '') + '</div>';
    }).join('');
  }

  function renderState(s) {
    lastState = s;
    if (!langInitDone && s.uiSettings && s.uiSettings.language) {
      langInitDone = true;
      var stored = getStoredLang();
      var srvLang = normalizeLangClient(s.uiSettings.language);
      if (!stored && srvLang !== currentLang) {
        setTimeout(function () { applyLanguage(srvLang); }, 0);
      }
    }
    var prof = s.policyProfile || { mode: 'strict' };
    var mode = prof.mode || 'strict';
    var killed = !!s.killSwitchActive;
    var paused = killed || !!s.pausedForHuman;

    var modeButtons = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var i = 0; i < modeButtons.length; i++) {
      var active = !paused && modeButtons[i].dataset.mode === mode;
      modeButtons[i].classList.toggle('active', active);
      modeButtons[i].setAttribute('aria-pressed', active ? 'true' : 'false');
    }

    var cd = $('countdownPill');
    if (mode === 'unrestricted' && prof.remainingSeconds != null) {
      cd.textContent = t('countdownPrefix', { time: fmtCountdown(prof.remainingSeconds) });
      cd.classList.add('show');
    } else {
      cd.textContent = '';
      cd.classList.remove('show');
    }

    var killBtn = $('btnKill');
    if (paused) {
      killBtn.className = 'btn btn-ok';
      killBtn.innerHTML = ICON_PLAY + '<span id="killLabel" class="kill-label">' + esc(t('resumeOperation')) + '</span>';
      killBtn.setAttribute('aria-label', t('resumeOperation'));
    } else {
      killBtn.className = 'btn btn-danger';
      killBtn.innerHTML = ICON_PAUSE + '<span id="killLabel" class="kill-label">' + esc(t('emergencyPause')) + '</span>';
      killBtn.setAttribute('aria-label', t('emergencyPause'));
    }

    var banner = $('modeBanner');
    var bannerText = $('modeBannerText');
    if (killed) {
      banner.className = 'banner show warn-killed';
      bannerText.textContent = t('bannerKilled');
    } else if (mode === 'unrestricted') {
      banner.className = 'banner show warn-unrestricted';
      bannerText.textContent = t('bannerUnrestricted');
    } else if (mode === 'turbo') {
      banner.className = 'banner show warn-turbo';
      bannerText.textContent = t('bannerTurbo');
    } else {
      banner.className = 'banner';
      bannerText.textContent = '';
    }

    var footEngineDot = $('footEngineDot'), footEngineVal = $('footEngineVal');
    footEngineDot.className = 'foot-dot ' + (s.daemonRunning ? 'ok' : 'off');
    footEngineVal.textContent = s.daemonRunning ? t('footEngineRunning') : t('footEngineIdle');
    var footGuardDot = $('footGuardDot'), footGuardVal = $('footGuardVal');
    footGuardDot.className = 'foot-dot ' + (s.guardPid ? 'ok' : 'off');
    footGuardVal.textContent = s.guardPid ? ('PID ' + s.guardPid) : t('footGuardReady');
    $('footVersion').textContent = 'v' + String(s.version || '');

    renderStatusStrip();

    var m = s.metrics || {};
    var kpiCalls = $('kpiCalls'), kpiUsed = $('kpiUsed'), kpiSaved = $('kpiSaved'), kpiLatency = $('kpiLatency');
    kpiCalls.classList.remove('skeleton');
    kpiUsed.classList.remove('skeleton');
    kpiSaved.classList.remove('skeleton');
    kpiLatency.classList.remove('skeleton');
    kpiCalls.textContent = fmtNum(m.totalCalls);
    kpiUsed.textContent = fmtNum(m.totalTokens);
    $('kpiInOut').textContent = t('kpiInOut', { inTok: fmtNum(m.totalInputTokens), outTok: fmtNum(m.totalOutputTokens) });
    kpiSaved.textContent = fmtNum(m.totalSavedTokensEst);
    $('kpiSavedPct').textContent = t('kpiSavedSub', { pct: (Number(m.savingsPct) || 0).toFixed(1) });
    var sumCalls = 0, sumMs = 0;
    var byTool = m.byTool || {};
    Object.keys(byTool).forEach(function (bk) {
      var bt = byTool[bk] || {};
      var calls = Number(bt.calls) || 0;
      sumCalls += calls;
      sumMs += calls * (Number(bt.avgElapsedMs) || 0);
    });
    var avgMs = sumCalls > 0 ? (sumMs / sumCalls) : 0;
    kpiLatency.textContent = avgMs.toFixed(1) + ' ms';
    $('kpiImg').textContent = t('kpiImgSub', { n: fmtNum(m.totalImageTokens) });

    renderTimeline(m.recentEvents || []);
    renderToolBars(byTool);
    renderRecent();
    renderActivityTable();

    var ss = s.skillSummary || {};
    $('navRecDot').classList.toggle('show', !!ss.recordingActive);
    var skillBadge = $('navSkillsBadge');
    var skillCount = Number(ss.skillCount || 0);
    skillBadge.textContent = String(skillCount);
    skillBadge.classList.add('show');

    var ac = s.appConsentSummary || {};
    var pendingApps = Number(ac.pendingCount || 0);
    var appsBadge = $('navAppsBadge');
    appsBadge.textContent = String(pendingApps);
    appsBadge.classList.toggle('show', pendingApps > 0);

    renderInputGapSettings();
    renderUpdates();
  }

  function verifyBadge(ident) {
    var id = (ident && typeof ident === 'object') ? ident : {};
    if (id.signed === true) {
      var src = String(id.signatureSource || 'embedded').toLowerCase();
      var lbl = src === 'catalog' ? 'Signed · Catalog' : 'Signed · Embedded';
      return '<span class="badge badge-ok">' + esc(lbl) + '</span>';
    }
    return '<span class="badge badge-neutral">' + esc(t('publisherUnsigned')) + '</span>';
  }

  function applyAppsPolicyLock(systemLocked) {
    var ids = ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive', 'btnSaveAppPolicy'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = !!systemLocked;
    });
    var ln = $('appsLockedNotice');
    if (ln) ln.style.display = systemLocked ? 'flex' : 'none';
    var addBtn = $('btnAddRule');
    if (addBtn) addBtn.disabled = !!systemLocked;
    var saveRuleBtn = $('btnSaveRule');
    if (saveRuleBtn) saveRuleBtn.disabled = !!systemLocked;
  }

  function renderApps(st) {
    lastAppsState = st || {};
    var rules = (st && st.appRules && typeof st.appRules === 'object') ? st.appRules : {};
    var allowPersistent = rules.allowPersistentApproval !== false;
    var allowUnsigned = rules.allowUnsignedPersistent === true;
    var requireInteractive = rules.requireInteractiveConsent === true;
    var defAccess = String(rules.defaultAppAccess || 'allow');
    var systemLocked = !!(st && st.systemLocked);
    var statusTxt = String((st && st.status) || 'UNKNOWN');

    var tamper = $('appsTamperBanner');
    if (st && st.consentTampered === true) {
      tamper.textContent = t('tamperBanner', { status: statusTxt });
      tamper.style.display = 'flex';
    } else {
      tamper.textContent = '';
      tamper.style.display = 'none';
    }

    if (!appPolicyDirty) {
      $('appDefaultAccess').value = defAccess;
      $('chkAllowPersistent').checked = allowPersistent;
      $('chkAllowUnsigned').checked = allowUnsigned;
      $('chkRequireInteractive').checked = requireInteractive;
    }
    applyAppsPolicyLock(systemLocked);

    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    $('appsPendingCount').textContent = t('pendingCount', { count: pending.length });
    var pendingBox = $('appsPendingBox');
    if (!pending.length) {
      pendingBox.innerHTML = '<div class="empty-state">' + esc(t('pendingEmpty')) + '</div>';
    } else {
      pendingBox.innerHTML = pending.map(function (p, idx) {
        var item = (p && typeof p === 'object') ? p : {};
        var ident = (item.identity && typeof item.identity === 'object') ? item.identity : {};
        var displayName = String(ident.displayName || ident.processName || t('appFallback'));
        var signed = ident.signed === true;
        var publisher = String(ident.publisher || t('publisherUnsigned'));
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var aumid = String(ident.aumid || '').trim();
        var shaShort = String(ident.sha256 || '').slice(0, 16) || '-';
        var action = String(item.action || '-');
        var requestedAt = String(item.requestedAtUtc || '-');
        var persistentDisabled = !allowPersistent || (!signed && !aumid && !allowUnsigned);
        var persistTip = t('persistTipDefault');
        if (!allowPersistent) {
          persistTip = t('persistTipOff');
        } else if (!signed && !aumid && !allowUnsigned) {
          persistTip = t('persistTipUnsigned');
        }
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(displayName) + '</strong> ' + verifyBadge(ident) +
              '<span class="muted-text">' + esc(publisher) + '</span></div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<button type="button" class="btn btn-sm" data-pending-idx="' + idx + '" data-decision="deny" data-scope="session">' + esc(t('btnDeny')) + '</button>' +
              '<button type="button" class="btn btn-sm btn-primary" data-pending-idx="' + idx + '" data-decision="allow" data-scope="session">' + esc(t('btnAllowSession')) + '</button>' +
              '<button type="button" class="btn btn-sm btn-ok" data-pending-idx="' + idx + '" data-decision="allow" data-scope="persistent" ' + (persistentDisabled ? 'disabled ' : '') + 'title="' + esc(persistTip) + '">' + esc(t('btnRemember')) + '</button>' +
            '</div>' +
          '</div>' +
          '<div class="muted-text mt-12" style="line-height:1.7;">' +
            '<div>' + esc(t('labelPublisher')) + ': <strong>' + esc(publisher) + '</strong> · SHA-256: <span class="mono">' + esc(shaShort) + '</span></div>' +
            '<div>' + esc(t('labelPath')) + ': <span class="mono break">' + esc(exePath) + '</span></div>' +
            '<div>' + esc(t('labelAumid')) + ': <span class="mono break">' + esc(aumid || '-') + '</span></div>' +
            '<div>' + esc(t('labelAction')) + ': ' + esc(action) + ' · ' + esc(t('labelRequestedAt')) + ': <span class="mono">' + esc(requestedAt) + '</span></div>' +
          '</div>' +
        '</div>';
      }).join('');
      var pbtns = pendingBox.querySelectorAll('button[data-pending-idx]');
      for (var i = 0; i < pbtns.length; i++) {
        (function (btn) {
          btn.addEventListener('click', function () {
            submitAppConsent(Number(btn.dataset.pendingIdx), String(btn.dataset.decision || ''), String(btn.dataset.scope || ''));
          });
        })(pbtns[i]);
      }
    }

    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    $('appsGrantCount').textContent = t('grantCount', { count: grants.length });
    var grantsBody = $('appsGrantsBody');
    if (!grants.length) {
      grantsBody.innerHTML = '<tr><td colspan="6"><div class="empty-state">' + esc(t('grantsEmpty')) + '</div></td></tr>';
    } else {
      grantsBody.innerHTML = grants.map(function (g, idx) {
        var grant = (g && typeof g === 'object') ? g : {};
        var ident = (grant.identity && typeof grant.identity === 'object') ? grant.identity : {};
        var displayName = String(ident.displayName || ident.processName || t('appFallback'));
        var publisher = String(ident.publisher || t('publisherUnsigned'));
        var exePath = String(ident.exePath || ident.normalizedExePath || '-');
        var scope = String(grant.scope || '');
        var decision = String(grant.decision || '');
        var grantedBy = String(grant.grantedBy || '-');
        var createdAt = String(grant.createdAtUtc || '-');
        var scopeCls = scope === 'persistent' ? 'badge-warn' : 'badge-neutral';
        var decCls = decision === 'deny' ? 'badge-danger' : 'badge-ok';
        return '<tr>' +
          '<td><strong>' + esc(displayName) + '</strong><div class="muted-text">' + esc(publisher) + '</div><div class="muted-text mono break">' + esc(exePath) + '</div></td>' +
          '<td><span class="badge ' + scopeCls + '">' + esc(scope) + '</span></td>' +
          '<td><span class="badge ' + decCls + '">' + esc(decision) + '</span></td>' +
          '<td>' + esc(grantedBy) + '</td>' +
          '<td class="time-cell mono">' + esc(createdAt) + '</td>' +
          '<td><button type="button" class="btn btn-sm" data-grant-idx="' + idx + '">' + esc(t('btnRevoke')) + '</button></td>' +
        '</tr>';
      }).join('');
      var gbtns = grantsBody.querySelectorAll('button[data-grant-idx]');
      for (var j = 0; j < gbtns.length; j++) {
        (function (btn) {
          btn.addEventListener('click', function () { revokeGrant(Number(btn.dataset.grantIdx)); });
        })(gbtns[j]);
      }
    }

    var ruleList = (Array.isArray(rules.rules)) ? rules.rules : [];
    $('appsRulesCount').textContent = t('rulesCount', { count: ruleList.length });
    var rulesBox = $('appsRulesBox');
    if (!ruleList.length) {
      rulesBox.innerHTML = '<div class="empty-state">' + esc(t('rulesEmpty')) + '</div>';
    } else {
      var rowsHtml = ruleList.map(function (rule, idx) {
        var r = (rule && typeof rule === 'object') ? rule : {};
        var match = (r.match && typeof r.match === 'object') ? r.match : {};
        var parts = [];
        if (match.exe) parts.push('exe: ' + match.exe);
        if (match.publisher) parts.push('publisher: ' + match.publisher);
        if (match.product) parts.push('product: ' + match.product);
        if (match.aumid) parts.push('aumid: ' + match.aumid);
        if (match.sha256) parts.push('sha256: ' + String(match.sha256).slice(0, 16));
        var matchTxt = parts.length ? parts.join(' · ') : '-';
        var access = String(r.access || 'prompt');
        var accessCls = access === 'allow' ? 'badge-ok' : (access === 'deny' ? 'badge-danger' : 'badge-warn');
        var accessLbl = access === 'allow' ? t('accessAllow') : (access === 'deny' ? t('accessDeny') : t('accessPrompt'));
        var launchCls = 'badge-neutral', launchLbl = t('launchDefault');
        if (r.launch === true) { launchCls = 'badge-ok'; launchLbl = t('accessAllow'); }
        else if (r.launch === false) { launchCls = 'badge-danger'; launchLbl = t('launchBlock'); }
        return '<tr>' +
          '<td class="mono">' + esc(r.id || '-') + '</td>' +
          '<td class="mono break">' + esc(matchTxt) + '</td>' +
          '<td><span class="badge ' + accessCls + '">' + esc(accessLbl) + '</span></td>' +
          '<td><span class="badge ' + launchCls + '">' + esc(launchLbl) + '</span></td>' +
          '<td><button type="button" class="btn btn-sm btn-danger-ghost" data-rule-idx="' + idx + '" ' + (systemLocked ? 'disabled' : '') + '>' + esc(t('btnDelete')) + '</button></td>' +
        '</tr>';
      }).join('');
      rulesBox.innerHTML = '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colRuleId')) + '</th><th>' + esc(t('colMatch')) + '</th><th>' + esc(t('colAccess')) + '</th><th>' + esc(t('colLaunch')) + '</th><th>' + esc(t('colAction')) + '</th></tr></thead><tbody>' + rowsHtml + '</tbody></table></div>';
      var rbtns = rulesBox.querySelectorAll('button[data-rule-idx]');
      for (var q = 0; q < rbtns.length; q++) {
        (function (btn) {
          btn.addEventListener('click', function () { deleteRule(Number(btn.dataset.ruleIdx)); });
        })(rbtns[q]);
      }
    }
  }

  async function submitAppConsent(idx, decision, scope) {
    var st = lastAppsState || {};
    var pending = (st && Array.isArray(st.pending)) ? st.pending : [];
    var p = pending[idx];
    if (!p || typeof p !== 'object') return;
    var ident = (p.identity && typeof p.identity === 'object') ? p.identity : {};
    var payload = {
      requestId: String(p.requestId || ''),
      hwnd: String(p.hwnd || ''),
      pid: Number(p.pid || 0),
      exePath: String(ident.exePath || ident.normalizedExePath || ''),
      decision: String(decision || ''),
      scope: String(scope || '')
    };
    var d = await apiPost('/api/apps/consent', payload);
    if (d && d.ok) {
      var lbl = decision === 'deny' ? t('toastConsentDenied') : (scope === 'persistent' ? t('toastConsentRemembered') : t('toastConsentSession'));
      showToast(lbl);
    }
    await fetchApps();
  }

  async function revokeGrant(idx) {
    var st = lastAppsState || {};
    var grants = (st && Array.isArray(st.grants)) ? st.grants : [];
    var g = grants[idx];
    if (!g || typeof g !== 'object') return;
    var ident = (g.identity && typeof g.identity === 'object') ? g.identity : {};
    var payload = {
      grantId: String(g.grantId || ''),
      exe: String(ident.exePath || ident.normalizedExePath || ''),
      aumid: String(ident.aumid || ''),
      publisher: String(ident.publisher || ''),
      allSession: false,
      clearPending: false
    };
    var d = await apiPost('/api/apps/revoke', payload);
    if (d && d.ok) showToast(t('toastRevokeOne', { count: String(Number(d.removedCount || 0)) }));
    await fetchApps();
  }

  async function revokeAllSession() {
    if (!window.confirm(t('confirmRevokeAll'))) return;
    var d = await apiPost('/api/apps/revoke', { allSession: true, clearPending: false });
    if (d && d.ok) showToast(t('toastRevokeAll', { count: String(Number(d.removedCount || 0)) }));
    await fetchApps();
  }

  async function saveAppPolicy() {
    if (isSystemLocked()) return;
    var payload = {
      defaultAppAccess: $('appDefaultAccess').value,
      allowPersistentApproval: $('chkAllowPersistent').checked,
      allowUnsignedPersistent: $('chkAllowUnsigned').checked,
      requireInteractiveConsent: $('chkRequireInteractive').checked
    };
    var d = await apiPost('/api/policy/app-rules', payload);
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast(t('toastPolicySaved'));
    }
    await fetchApps();
  }

  function openRuleModal() {
    if (isSystemLocked()) return;
    ['ruleId', 'ruleExe', 'rulePublisher', 'ruleProduct', 'ruleAumid', 'ruleSha256'].forEach(function (id) { $(id).value = ''; });
    $('ruleAccess').value = 'prompt';
    $('ruleLaunch').value = 'default';
    var saveBtn = $('btnSaveRule');
    if (saveBtn) saveBtn.disabled = isSystemLocked();
    openModal('ruleModal');
  }
  async function saveNewRule() {
    if (isSystemLocked()) return;
    var exe = $('ruleExe').value.trim();
    var publisher = $('rulePublisher').value.trim();
    var product = $('ruleProduct').value.trim();
    var aumid = $('ruleAumid').value.trim();
    var sha256 = $('ruleSha256').value.trim().toLowerCase();
    if (!exe && !publisher && !product && !aumid && !sha256) {
      showToast(t('toastRuleNeedMatch'), true);
      return;
    }
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    var nextRules = rules.map(function (rule) {
      var r = (rule && typeof rule === 'object') ? rule : {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      return {
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      };
    });
    var launchSel = $('ruleLaunch').value;
    var launch = launchSel === 'allow' ? true : (launchSel === 'block' ? false : null);
    nextRules.push({
      id: $('ruleId').value.trim() || null,
      match: {
        aumid: aumid || null,
        exe: exe || null,
        publisher: publisher || null,
        product: product || null,
        sha256: sha256 || null
      },
      access: $('ruleAccess').value,
      launch: launch
    });
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      closeModal('ruleModal');
      showToast(t('toastRuleAdded'));
    }
    await fetchApps();
  }
  async function deleteRule(idx) {
    if (isSystemLocked()) return;
    var rules = (lastAppsState && lastAppsState.appRules && Array.isArray(lastAppsState.appRules.rules)) ? lastAppsState.appRules.rules : [];
    if (!rules[idx]) return;
    if (!window.confirm(t('confirmDeleteRule'))) return;
    var nextRules = [];
    for (var i = 0; i < rules.length; i++) {
      if (i === idx) continue;
      var r = rules[i] || {};
      var mt = (r.match && typeof r.match === 'object') ? r.match : {};
      nextRules.push({
        id: r.id || null,
        match: {
          aumid: mt.aumid || null,
          exe: mt.exe || null,
          publisher: mt.publisher || null,
          product: mt.product || null,
          sha256: mt.sha256 ? String(mt.sha256).toLowerCase() : null
        },
        access: String(r.access || 'prompt'),
        launch: (typeof r.launch === 'boolean') ? r.launch : null
      });
    }
    var d = await apiPost('/api/policy/app-rules', { rules: nextRules });
    if (d && d.ok) {
      appPolicyDirty = false;
      showToast(t('toastRuleDeleted'));
    }
    await fetchApps();
  }

  function renderSkillStudio(st) {
    lastSkillState = st || {};
    var s = lastSkillState;
    var recOn = !!s.recordingActive;
    var act = s.activeTrace;
    var btn = $('btnRecToggle');
    var txt = $('recStatusTxt');
    var actBox = $('activeTraceBox');
    if (recOn) {
      btn.className = 'btn btn-danger';
      btn.textContent = t('recStop');
      var actLabel = act ? String(act.label || act.traceId || '') : '';
      var stepCount = act ? Number(act.stepCount || 0) : 0;
      txt.textContent = t('recActive', { label: actLabel, count: stepCount });
      txt.style.color = 'var(--danger-fg)';
    } else {
      btn.className = 'btn btn-primary';
      btn.textContent = t('recStart');
      txt.textContent = t('recIdle');
      txt.style.color = '';
    }
    if (act && Array.isArray(act.stepsPreview) && act.stepsPreview.length) {
      actBox.innerHTML = '<div class="step-chips">' + act.stepsPreview.map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('') + '</div>';
    } else {
      actBox.innerHTML = '';
    }

    var cands = Array.isArray(s.candidates) ? s.candidates : [];
    $('candCountLbl').textContent = t('candidatesCount', { count: cands.length });
    var cBox = $('candidatesBox');
    if (!cands.length) {
      cBox.innerHTML = '<div class="empty-state">' + esc(t('candidatesEmpty')) + '</div>';
    } else {
      cBox.innerHTML = cands.map(function (c, idx) {
        var win = c.targetWindow || {};
        var winLbl = [win.processName, win.title].filter(Boolean).join(' · ') || 'desktop';
        var chips = (c.stepsPreview || []).map(function (p) { return '<span class="step-chip">' + esc(p) + '</span>'; }).join('');
        var sig = String(c.signature || '');
        var val = Object.prototype.hasOwnProperty.call(candInputVals, sig) ? candInputVals[sig] : String(c.suggestedSkillId || '');
        return '<div class="cand-card">' +
          '<div class="cand-row">' +
            '<div class="cand-info">' +
              '<div class="cand-title"><strong>' + esc(winLbl) + '</strong>' +
                '<span class="badge badge-ok">' + esc(t('candidateBadge', { traces: Number(c.traceCount) || 0, steps: Number(c.stepCount) || 0 })) + '</span></div>' +
              '<div class="step-chips">' + chips + '</div>' +
            '</div>' +
            '<div class="cand-actions">' +
              '<input type="text" class="input" data-candidate-sig="' + esc(sig) + '" value="' + esc(val) + '" aria-label="' + esc(t('skillIdAria')) + '" />' +
              '<button type="button" class="btn btn-sm btn-primary" data-candidate-idx="' + idx + '">' + esc(t('compileBtn')) + '</button>' +
            '</div>' +
          '</div>' +
        '</div>';
      }).join('');
      var inputs = cBox.querySelectorAll('input[data-candidate-sig]');
      for (var i = 0; i < inputs.length; i++) {
        (function (inp) {
          inp.addEventListener('input', function () { candInputVals[inp.dataset.candidateSig] = inp.value; });
        })(inputs[i]);
      }
      var cbtns = cBox.querySelectorAll('button[data-candidate-idx]');
      for (var j = 0; j < cbtns.length; j++) {
        (function (b) {
          b.addEventListener('click', function () { compileCandidate(Number(b.dataset.candidateIdx)); });
        })(cbtns[j]);
      }
    }

    var skills = Array.isArray(s.skills) ? s.skills : [];
    $('skillCountLbl').textContent = t('skillsCount', { count: skills.length });
    var tbody = $('skillsBody');
    if (!skills.length) {
      tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state">' + esc(t('skillsEmpty')) + '</div></td></tr>';
    } else {
      tbody.innerHTML = skills.map(function (sk) {
        var slots = (sk.slots || []).map(function (x) { return '$' + x; }).join(', ') || '-';
        var hmacBadge = sk.hmacValid ? '<span class="badge badge-ok">' + esc(t('hmacValid')) + '</span>' : '<span class="badge badge-danger">' + esc(t('hmacInvalid')) + '</span>';
        var lvlBadge = sk.requiresApproval ? ' <span class="badge badge-warn">L2</span>' : ' <span class="badge badge-neutral">L1</span>';
        var stObj = sk.stats || {};
        var runs = Number(stObj.runs || 0);
        var avgTxt = stObj.avgStepMs ? ' · ' + Number(stObj.avgStepMs).toFixed(0) + ' ms' : '';
        var sid = String(sk.skillId || '');
        return '<tr>' +
          '<td class="mono"><strong>' + esc(sid) + '</strong></td>' +
          '<td class="muted-text">' + esc(sk.description || sk.error || '') + '</td>' +
          '<td class="mono">' + esc(slots) + '</td>' +
          '<td class="num mono">' + esc(Number(sk.steps) || 0) + '</td>' +
          '<td>' + hmacBadge + lvlBadge + '</td>' +
          '<td class="num mono">' + esc(runs) + esc(avgTxt) + '</td>' +
          '<td><div class="toolbar">' +
            '<button type="button" class="btn btn-sm" data-export-skill="' + esc(sid) + '" ' + (sk.hmacValid ? '' : 'disabled') + '>' + esc(t('exportFile')) + '</button>' +
            '<button type="button" class="btn btn-sm btn-danger-ghost" data-delete-skill="' + esc(sid) + '">' + esc(t('btnDelete')) + '</button>' +
          '</div></td>' +
        '</tr>';
      }).join('');
      var ebtns = tbody.querySelectorAll('button[data-export-skill]');
      for (var k = 0; k < ebtns.length; k++) {
        (function (b) {
          b.addEventListener('click', function () { exportSkill(String(b.dataset.exportSkill || '')); });
        })(ebtns[k]);
      }
      var dbtns = tbody.querySelectorAll('button[data-delete-skill]');
      for (var q = 0; q < dbtns.length; q++) {
        (function (b) {
          b.addEventListener('click', function () { deleteSkill(String(b.dataset.deleteSkill || '')); });
        })(dbtns[q]);
      }
    }
  }

  async function toggleRecording() {
    var recOn = !!(lastSkillState && lastSkillState.recordingActive);
    if (recOn) {
      var d = await apiPost('/api/skills/trace/stop', {});
      if (d && d.ok) showToast(t('toastTraceSaved', { count: String(Number(d.stepCount || 0)) }));
    } else {
      var label = ($('recLabelInput').value || '').trim();
      var d2 = await apiPost('/api/skills/trace/start', { label: label });
      if (d2 && d2.ok) showToast(t('toastRecordingStarted'));
    }
    await fetchSkills();
  }
  async function compileCandidate(idx) {
    var c = (lastSkillState && Array.isArray(lastSkillState.candidates)) ? lastSkillState.candidates[idx] : null;
    if (!c) return;
    var sig = String(c.signature || '');
    var skillId = '';
    var inputs = document.querySelectorAll('#candidatesBox input[data-candidate-sig]');
    for (var i = 0; i < inputs.length; i++) {
      if (inputs[i].dataset.candidateSig === sig) { skillId = inputs[i].value.trim(); break; }
    }
    if (!skillId) skillId = String(c.suggestedSkillId || '');
    var d = await apiPost('/api/skills/compile', { skillId: skillId, traceIds: c.traceIds });
    if (d && d.ok) {
      candInputVals = {};
      showToast(t('toastCompiled', { id: String((d.skill && d.skill.skillId) || skillId) }));
    }
    await fetchSkills();
  }
  async function mineSkills() {
    var d = await apiPost('/api/skills/mine', { minRuns: 2 });
    if (d && d.ok) showToast(t('toastMined', { count: String((d.compiled || []).length) }));
    await fetchSkills();
  }
  function exportSkill(skillId) {
    window.location.href = '/api/skills/export?id=' + encodeURIComponent(skillId);
  }
  async function deleteSkill(skillId) {
    if (!window.confirm(t('confirmDeleteSkill', { id: skillId }))) return;
    var d = await apiPost('/api/skills/delete', { skillId: skillId });
    if (d && d.ok) showToast(t('toastSkillDeleted', { id: skillId }));
    await fetchSkills();
  }

  function openImportModal() {
    pendingImport = null;
    $('packFileInp').value = '';
    $('packJsonInp').value = '';
    $('importSkillIdInp').value = '';
    $('chkOverwriteSkill').checked = false;
    $('importErrorBox').style.display = 'none';
    $('importPreviewBox').style.display = 'none';
    $('btnConfirmImport').disabled = true;
    openModal('importModal');
  }
  function loadPackFile(inp) {
    var f = inp.files && inp.files[0];
    if (!f) return;
    var reader = new FileReader();
    reader.onload = function () {
      $('packJsonInp').value = String(reader.result || '');
      previewImportPack();
    };
    reader.readAsText(f, 'utf-8');
  }
  async function previewImportPack() {
    pendingImport = null;
    var errBox = $('importErrorBox');
    var prevBox = $('importPreviewBox');
    var confirmBtn = $('btnConfirmImport');
    errBox.style.display = 'none';
    prevBox.style.display = 'none';
    confirmBtn.disabled = true;
    var packObj = null;
    try {
      packObj = JSON.parse($('packJsonInp').value || '');
    } catch (e) {
      errBox.textContent = t('importJsonInvalid', { msg: e.message });
      errBox.style.display = 'block';
      return;
    }
    var overrideId = ($('importSkillIdInp').value || '').trim() || null;
    try {
      var res = await fetch('/api/skills/import/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CM-CSRF': window.__CM_CSRF__ },
        body: JSON.stringify({ pack: packObj, skillId: overrideId })
      });
      var data = await res.json();
      if (!res.ok || !data.ok) {
        errBox.textContent = t('importRejected', {
          status: String(data.status || res.status),
          detail: String(data.detail || data.error || t('importUnsafe'))
        });
        errBox.style.display = 'block';
        return;
      }
      pendingImport = { pack: packObj, skillId: overrideId, previewHash: data.previewHash };
      var p = data.preview || {};
      var warns = (p.warnings || []).map(function (w) { return '<div class="callout warn">' + esc(w) + '</div>'; }).join('');
      var conflictWarn = data.overwriteConflict
        ? '<div class="callout warn">' + esc(t('importConflictWarn')) + '</div>'
        : '';
      var win = p.targetWindow || {};
      var stepRows = (p.steps || []).map(function (step) {
        var cls = step.policyLevel === 'L2' ? 'badge-warn' : (step.policyLevel === 'L3' ? 'badge-danger' : 'badge-neutral');
        return '<tr><td class="mono">' + esc(step.stepIndex) + '</td><td><span class="badge ' + cls + '">' + esc(step.policyLevel) + '</span></td><td>' + esc(step.summary) + '</td><td class="muted-text">' + esc(step.postcondition || '-') + '</td></tr>';
      }).join('');
      var slotsTxt = (p.slots || []).map(function (x) { return '$' + x; }).join(', ') || t('importNoParams');
      prevBox.innerHTML = warns + conflictWarn +
        '<div class="muted-text mb-16" style="line-height:1.7;">' +
          '<strong>' + esc(p.skillId) + '</strong> · ' + esc(t('importMeta', {
            target: win.processName || win.origin || 'desktop',
            slots: slotsTxt,
            approval: p.requiresApproval ? t('importApprovalYes') : t('importApprovalNo')
          })) +
        '</div>' +
        '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colStepIndex')) + '</th><th>' + esc(t('colStepLevel')) + '</th><th>' + esc(t('colStepAction')) + '</th><th>' + esc(t('colStepPostcondition')) + '</th></tr></thead><tbody>' + stepRows + '</tbody></table></div>';
      prevBox.style.display = 'block';
      confirmBtn.disabled = false;
    } catch (e) {
      errBox.textContent = t('importScanError', { msg: e.message });
      errBox.style.display = 'block';
    }
  }
  async function confirmImportPack() {
    if (!pendingImport) return;
    var overwrite = $('chkOverwriteSkill').checked;
    var d = await apiPost('/api/skills/import/confirm', {
      pack: pendingImport.pack,
      skillId: pendingImport.skillId,
      previewHash: pendingImport.previewHash,
      overwrite: overwrite,
      confirmed: true
    });
    if (d && d.ok) {
      closeModal('importModal');
      showToast(t('toastSkillImported', { id: String(d.skillId || '') }));
      await fetchSkills();
    } else {
      var errBox = $('importErrorBox');
      errBox.textContent = String((d && (d.status || d.error)) || t('errorLabel')) + ': ' + String((d && (d.detail || d.error)) || t('importFailed'));
      errBox.style.display = 'block';
    }
  }

  function renderInputGapSettings() {
    var locked = isSystemLocked();
    var notice = $('inputGapLockedNotice');
    if (notice) notice.style.display = locked ? 'flex' : 'none';
    var ids = ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs', 'btnSaveInputGap'];
    ids.forEach(function (id) {
      var el = $(id);
      if (el) el.disabled = locked;
    });
    if (!inputGapDirty && lastState && lastState.policyProfile) {
      var ig = lastState.policyProfile.inputGap || {};
      $('igEnabled').checked = !!ig.enabled;
      $('igActivateQuietMs').value = ig.activateQuietMs != null ? ig.activateQuietMs : 800;
      $('igActivateMaxWaitMs').value = ig.activateMaxWaitMs != null ? ig.activateMaxWaitMs : 3000;
      $('igInputQuietMs').value = ig.inputQuietMs != null ? ig.inputQuietMs : 400;
      $('igInputMaxWaitMs').value = ig.inputMaxWaitMs != null ? ig.inputMaxWaitMs : 1200;
    }
  }
  async function saveInputGap() {
    if (isSystemLocked()) return;
    var payload = {
      enabled: !!$('igEnabled').checked,
      activateQuietMs: Number($('igActivateQuietMs').value) || 0,
      activateMaxWaitMs: Number($('igActivateMaxWaitMs').value) || 0,
      inputQuietMs: Number($('igInputQuietMs').value) || 0,
      inputMaxWaitMs: Number($('igInputMaxWaitMs').value) || 0
    };
    var d = await apiPost('/api/policy/input-gap', payload);
    if (d && d.ok) {
      inputGapDirty = false;
      showToast(t('toastInputGapSaved'));
    }
    renderInputGapSettings();
  }

  function badgeHtml(cls, text) {
    return '<span class="badge ' + cls + '">' + esc(text) + '</span>';
  }

  function renderSystem() {
    var sys = lastSystemState;
    if (!sys) return;
    var auto = sys.autostart || {};
    var supported = auto.supported !== false;
    var chk = $('chkAutostart');
    if (chk) {
      chk.checked = !!auto.enabled && supported;
      chk.disabled = !supported;
    }
    if ($('autostartRegPath')) $('autostartRegPath').textContent = auto.registryPath || 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
    if ($('autostartCommand')) $('autostartCommand').textContent = auto.command || auto.expectedCommand || '—';
    var noticeTxt = '';
    if (!supported) noticeTxt = t('autostartUnsupported');
    else if (auto.ok === false) noticeTxt = String(auto.detail || t('autostartReadError'));
    else if (auto.enabled) noticeTxt = t('autostartOn');
    else noticeTxt = t('autostartOff');
    if ($('autostartNotice')) $('autostartNotice').textContent = noticeTxt;

    var doc = sys.doctor || {};
    var bins = doc.binaries || {};
    var chrome = doc.chromeNativeHost || {};
    var vlm = doc.groundingVlm || {};
    var worm = sys.wormStatus || {};
    var pip = sys.pip || {};

    var wormBadge = $('wormBadge');
    if (wormBadge) {
      if (worm.ok) {
        wormBadge.className = 'badge badge-ok';
        wormBadge.textContent = t('wormValid');
        wormBadge.title = t('diagRecords', { count: Number(worm.count) || 0 });
      } else {
        wormBadge.className = 'badge badge-danger';
        wormBadge.textContent = t('wormWarning');
        wormBadge.title = String(worm.error || t('wormError'));
      }
    }

    function diagItem(label, valueHtml, subHtml) {
      return '<div class="diag-item"><div class="diag-label">' + esc(label) + '</div><div class="diag-value">' + valueHtml + '</div><div class="diag-sub">' + (subHtml || '') + '</div></div>';
    }
    var items = [];
    items.push(diagItem(t('diagEngineFile'), bins.cmEngineExists ? badgeHtml('badge-ok', t('badgeReady')) : badgeHtml('badge-danger', t('badgeMissingFile')), 'CmEngine'));
    items.push(diagItem(t('diagGuardFile'), bins.cmGuardExists ? badgeHtml('badge-ok', t('badgeReady')) : badgeHtml('badge-danger', t('badgeMissingFile')), 'CmGuard'));
    items.push(diagItem(t('diagEngine'), doc.daemonRunning ? badgeHtml('badge-ok', t('badgeRunning')) : badgeHtml('badge-neutral', t('badgeWaiting')), esc(t('diagIpcLocal'))));
    items.push(diagItem(t('diagEmergencyBrake'), doc.killSwitchActive ? badgeHtml('badge-danger', t('badgeActive')) : badgeHtml('badge-ok', t('badgeNormal')), esc(t('diagHotkeysTray'))));
    items.push(diagItem(t('diagWormChain'), worm.ok ? badgeHtml('badge-ok', t('badgeValid')) : badgeHtml('badge-danger', t('wormWarning')), esc(t('diagRecords', { count: Number(worm.count) || 0 })) + (worm.error ? ' · ' + esc(worm.error) : '')));
    items.push(diagItem(t('diagPip'), pip.active ? badgeHtml('badge-ok', t('diagPipStatusOn')) : badgeHtml('badge-neutral', t('diagPipStatusOff')), pip.active ? (esc(pip.mode || '') + ' · ' + esc(t('diagPipWindows', { count: Number(pip.allowedWindowCount) || 0 }))) : esc(t('diagPipNoSession'))));
    var chromeVal = !chrome.supported ? badgeHtml('badge-neutral', t('badgeUnsupported')) : (chrome.registered ? badgeHtml('badge-ok', t('badgeRegistered')) : badgeHtml('badge-neutral', t('badgeUnregistered')));
    items.push(diagItem(t('diagChromeHost'), chromeVal, chrome.supported ? (chrome.manifestExists ? esc(t('diagManifestReady')) : esc(t('diagManifestMissing'))) : esc(t('diagWindowsOnly'))));
    var vlmVal = vlm.configured ? badgeHtml('badge-ok', t('badgeConfigured')) : badgeHtml('badge-neutral', t('badgeNotConfigured'));
    var vlmSub = '';
    if (vlm.configured) {
      var hostTxt = vlm.endpointHost ? String(vlm.endpointHost) : '-';
      var modelTxt = vlm.model ? String(vlm.model) : '-';
      var scopeTxt = vlm.loopbackOnly ? t('diagLoopbackOnly') : (vlm.allowRemote ? t('diagRemoteAllowed') : t('diagRemoteOff'));
      vlmSub = esc(modelTxt) + ' · ' + esc(hostTxt) + ' · ' + esc(scopeTxt);
    } else {
      vlmSub = vlm.loopbackOnly ? esc(t('diagDefaultLoopback')) : esc(t('diagNotEnabled'));
    }
    items.push(diagItem(t('diagVlm'), vlmVal, vlmSub));
    items.push(diagItem(t('diagVersion'), '<span class="mono">v' + esc(sys.version || '') + '</span>', esc(t('diagCompMasterLocal'))));
    var diagBox = $('diagBox');
    if (diagBox) {
      diagBox.innerHTML =
        '<div class="diag-grid">' + items.join('') + '</div>' +
        '<div class="kv mt-12"><span class="kv-label">' + esc(t('diagStateDir')) + '</span><span class="kv-val mono break">' + esc(sys.stateDir || '-') + '</span></div>';
    }
    renderMcpClients();
    renderUpdates();
  }

  async function onAutostartToggle() {
    var chk = $('chkAutostart');
    if (!chk || chk.disabled) return;
    var desired = !!chk.checked;
    chk.disabled = true;
    var d = await apiPost('/api/settings/autostart', { enabled: desired });
    if (d && d.ok) showToast(desired ? t('toastAutostartOn') : t('toastAutostartOff'));
    await fetchSystem();
  }

  function categoryLabel(cat) {
    var c = String(cat || '').toLowerCase();
    if (c === 'cli') return t('mcpCategoryCli');
    if (c === 'ide') return t('mcpCategoryIde');
    if (c === 'agent') return t('mcpCategoryAgent');
    if (c === 'desktop') return t('mcpCategoryDesktop');
    return c || t('mcpCategoryCli');
  }

  function renderMcpClients() {
    var box = $('mcpClientsBox');
    if (!box) return;
    var sys = lastSystemState;
    var clients = (sys && sys.doctor && Array.isArray(sys.doctor.clients)) ? sys.doctor.clients : [];
    var total = clients.length;
    var btnDet = $('btnMcpFilterDetected');
    var btnAll = $('btnMcpFilterAll');
    if (btnDet) {
      btnDet.textContent = t('mcpFilterDetected');
      btnDet.classList.toggle('active', mcpClientFilter === 'detected');
      btnDet.setAttribute('aria-pressed', mcpClientFilter === 'detected' ? 'true' : 'false');
    }
    if (btnAll) {
      btnAll.textContent = t('mcpFilterAll', { count: total });
      btnAll.classList.toggle('active', mcpClientFilter === 'all');
      btnAll.setAttribute('aria-pressed', mcpClientFilter === 'all' ? 'true' : 'false');
    }
    if (!total) {
      box.innerHTML = '<div class="empty-state">' + esc(t('mcpClientsEmpty')) + '</div>';
      return;
    }
    var filtered = clients.filter(function (c) {
      if (mcpClientFilter === 'all') return true;
      return !!(c && (c.detected || c.configured));
    });
    if (!filtered.length) {
      box.innerHTML = '<div class="empty-state">' + esc(t('mcpClientsEmpty')) + '</div>';
      return;
    }
    var rows = filtered.map(function (c) {
      var name = String(c.name || '');
      var disp = String(c.displayName || name);
      var fmt = String(c.format || '');
      var cat = String(c.category || '');
      var stCls = 'badge-neutral';
      var stKey = 'mcpBadgeNotFound';
      if (c.configured) { stCls = 'badge-ok'; stKey = 'mcpBadgeConfigured'; }
      else if (c.detected) { stCls = 'badge-warn'; stKey = 'mcpBadgeDetected'; }
      var actionBtn = c.configured
        ? '<button type="button" class="btn btn-sm" data-client-remove="' + esc(name) + '">' + esc(t('btnRemove')) + '</button>'
        : '<button type="button" class="btn btn-sm btn-primary" data-client-install="' + esc(name) + '">' + esc(t('btnInstall')) + '</button>';
      var skillSub = '';
      if (c.skillSupported && c.configured) {
        var skillKeyMap = {
          synced: 'skillStatusSynced',
          outdated: 'skillStatusOutdated',
          missing: 'skillStatusMissing',
          custom_modified: 'skillStatusModified'
        };
        var skillKey = skillKeyMap[String(c.skillStatus || '')];
        if (skillKey) {
          skillSub = '<div class="muted-text" data-skill-status="' + esc(String(c.skillStatus || '')) + '">' + esc(t(skillKey)) + '</div>';
        }
      }
      return '<tr>' +
        '<td><strong>' + esc(disp) + '</strong><div class="muted-text">' + esc(categoryLabel(cat)) + ' · ' + esc(name) + '</div></td>' +
        '<td class="mono">' + esc(fmt) + '</td>' +
        '<td><span class="badge ' + stCls + '">' + esc(t(stKey)) + '</span>' + skillSub + '</td>' +
        '<td>' + actionBtn + '</td>' +
      '</tr>';
    }).join('');
    box.innerHTML = '<div class="table-wrap"><table><thead><tr><th>' + esc(t('colApplication')) + '</th><th>' + esc(t('colFormat')) + '</th><th>' + esc(t('colStatus')) + '</th><th>' + esc(t('colAction')) + '</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    var ibtns = box.querySelectorAll('button[data-client-install]');
    for (var i = 0; i < ibtns.length; i++) {
      (function (btn) {
        btn.addEventListener('click', function () { performClientAction(String(btn.dataset.clientInstall || ''), true); });
      })(ibtns[i]);
    }
    var rbtns = box.querySelectorAll('button[data-client-remove]');
    for (var j = 0; j < rbtns.length; j++) {
      (function (btn) {
        btn.addEventListener('click', function () { performClientAction(String(btn.dataset.clientRemove || ''), false); });
      })(rbtns[j]);
    }
  }

  async function performClientAction(name, isInstall) {
    if (!name) return;
    var path = isInstall ? '/api/clients/install' : '/api/clients/uninstall';
    var d = await apiPost(path, { client: name }, { refreshState: false });
    if (d && d.ok) {
      var disp = name;
      var clients = (lastSystemState && lastSystemState.doctor && Array.isArray(lastSystemState.doctor.clients)) ? lastSystemState.doctor.clients : [];
      for (var i = 0; i < clients.length; i++) {
        if (String(clients[i].name || '') === name) { disp = String(clients[i].displayName || name); break; }
      }
      showToast(t(isInstall ? 'toastClientInstalled' : 'toastClientRemoved', { client: disp }));
    }
    await fetchSystem();
  }

  async function syncMcpSkills() {
    var btn = $('btnSyncSkills');
    if (btn) btn.disabled = true;
    var d = await apiPost('/api/clients/sync-skills', {}, { refreshState: false });
    if (d && d.ok) showToast(t('toastSkillsSynced'));
    await fetchSystem();
    if (btn) btn.disabled = false;
  }

  function normalizeCheckedMs(checkedAt) {
    if (checkedAt == null || checkedAt === '') return null;
    var n = Number(checkedAt);
    if (!isFinite(n) || n <= 0) return null;
    return n > 1e12 ? n : n * 1000;
  }

  function renderUpdates() {
    var u = (lastState && lastState.updates) || (lastSystemState && lastSystemState.updates) || {};
    var ui = (lastState && lastState.uiSettings) || (lastSystemState && lastSystemState.uiSettings) || {};
    var curRaw = String(u.currentVersion || (lastState && lastState.version) || '').replace(/^v/i, '');
    var curEl = $('updCurrentVersion');
    if (curEl) curEl.textContent = curRaw ? ('v' + curRaw) : '—';
    var latestTxt = '—';
    if (u.latestTag) latestTxt = String(u.latestTag);
    else if (u.latestVersion) latestTxt = 'v' + String(u.latestVersion).replace(/^v/i, '');
    var latEl = $('updLatestVersion');
    if (latEl) latEl.textContent = latestTxt;
    var statusKey = 'updNotChecked';
    var statusCls = 'badge-neutral';
    if (u.updateAvailable) { statusKey = 'updAvailable'; statusCls = 'badge-ok'; }
    else if (u.status === 'CHECK_FAILED' || u.lastCheckOk === false) { statusKey = 'updCheckFailed'; statusCls = 'badge-danger'; }
    else if (u.latestTag || u.latestVersion) { statusKey = 'updUpToDate'; statusCls = 'badge-ok'; }
    var stEl = $('updStatus');
    if (stEl) stEl.innerHTML = badgeHtml(statusCls, t(statusKey));
    var kind = String(u.installKind || '');
    var kindEl = $('updInstallKind');
    if (kindEl) kindEl.textContent = kind === 'git' ? t('installKindGit') : (kind ? t('installKindZip') : '—');
    var checkedMs = normalizeCheckedMs(u.checkedAt);
    var checkedEl = $('updLastChecked');
    if (checkedEl) checkedEl.textContent = checkedMs ? fmtDateTime(checkedMs) : t('updNever');
    var chkAuto = $('chkAutoCheck');
    if (chkAuto) chkAuto.checked = !!ui.autoCheckUpdates;
    var chkApply = $('chkAutoApply');
    if (chkApply) chkApply.checked = !!ui.autoApplyUpdates;
    var isGit = kind === 'git';
    var btnUpdate = $('btnUpdateNow');
    var btnOpen = $('btnOpenReleases');
    if (btnOpen) {
      btnOpen.href = String(u.releaseUrl || 'https://github.com/NgShawn7/CompMaster/releases');
      btnOpen.style.display = isGit ? '' : 'none';
    }
    if (btnUpdate) {
      btnUpdate.style.display = isGit ? 'none' : '';
      btnUpdate.disabled = !u.updateAvailable;
    }
    var showBadge = !!u.updateAvailable;
    var dot = $('footUpdateDot');
    if (dot) {
      dot.classList.toggle('show', showBadge);
      dot.title = t('updAvailable');
    }
    var row = $('footUpdateRow');
    if (row) row.classList.toggle('show', showBadge);
  }

  async function updateUpdateConfig(payload) {
    var d = await apiPost('/api/updates/config', payload, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateConfigSaved'));
    await fetchState();
    await fetchSystem();
  }
  async function checkUpdatesNow() {
    var btn = $('btnCheckUpdates');
    if (btn) btn.disabled = true;
    var d = await apiPost('/api/updates/check', {}, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateChecked'));
    await fetchState();
    await fetchSystem();
    if (btn) btn.disabled = false;
  }
  async function confirmUpdateApply() {
    closeModal('updateModal');
    var d = await apiPost('/api/updates/apply', { confirmed: true }, { refreshState: false });
    if (d && d.ok) showToast(t('toastUpdateApplying'));
    await fetchState();
    await fetchSystem();
  }

  async function setMode(mode) {
    var d = await apiPost('/api/mode', { mode: mode });
    if (d && d.ok) {
      if (mode === 'turbo') showToast(t('toastModeTurbo'));
      else showToast(t('toastModeStrict'));
    }
  }
  function openUnrestrictedModal() {
    openModal('unresModal');
  }
  async function confirmUnrestricted() {
    var minutes = Number($('unresDuration').value) || 0;
    var revReboot = !!$('chkRevertReboot').checked;
    closeModal('unresModal');
    var d = await apiPost('/api/mode', { mode: 'unrestricted', autoRevertMinutes: minutes, revertOnReboot: revReboot });
    if (d && d.ok) {
      if (minutes > 0) showToast(t('toastModeUnresTimed', { minutes: minutes }));
      else showToast(t('toastModeUnres'));
    }
  }
  async function toggleKill() {
    if (!lastState) return;
    if (lastState.killSwitchActive || lastState.pausedForHuman) {
      var killSrc = lastState.killSwitch ? String(lastState.killSwitch.source || '').toLowerCase() : '';
      if (killSrc === 'guard' || killSrc === 'watchdog') {
        openModal('guardModal');
        return;
      }
      var d = await apiPost('/api/resume', {});
      if (d && d.ok) showToast(t('toastResumed'));
    } else {
      var d2 = await apiPost('/api/kill', {});
      if (d2 && d2.ok) showToast(t('toastKilled'));
    }
  }
  async function confirmGuardResume() {
    closeModal('guardModal');
    var d = await apiPost('/api/resume', { confirmGuardReset: true });
    if (d && d.ok) showToast(t('toastResumed'));
  }
  async function resetTelemetry() {
    if (!window.confirm(t('confirmResetMetrics'))) return;
    var d = await apiPost('/api/metrics/reset', {});
    if (d && d.ok) showToast(t('toastMetricsReset'));
    await fetchSystem();
  }
  function exportAudit() {
    var a = document.createElement('a');
    a.href = '/api/audit/export';
    a.download = 'compmaster-audit.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    showToast(t('exportAuditToast'));
  }
  function setActiveFilter(f) {
    activeFilter = f;
    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var i = 0; i < chips.length; i++) chips[i].classList.toggle('active', chips[i].dataset.filter === f);
    renderActivityTable();
  }

  async function refreshAll() {
    await fetchState();
    if (activeView === 'apps') await fetchApps();
    if (activeView === 'skills') await fetchSkills();
    await fetchSystem();
    showToast(t('toastRefreshed'));
  }

  function getPaletteCommands() {
    return [
      { label: t('paletteGoOverview'), hint: t('paletteHintNav'), icon: ICONS.overview, run: function () { setView('overview'); } },
      { label: t('paletteGoActivity'), hint: t('paletteHintNav'), icon: ICONS.activity, run: function () { setView('activity'); } },
      { label: t('paletteGoApps'), hint: t('paletteHintNav'), icon: ICONS.apps, run: function () { setView('apps'); } },
      { label: t('paletteGoSkills'), hint: t('paletteHintNav'), icon: ICONS.skills, run: function () { setView('skills'); } },
      { label: t('paletteGoSettings'), hint: t('paletteHintNav'), icon: ICONS.settings, run: function () { setView('settings'); } },
      { label: t('paletteToggleTheme'), hint: t('paletteHintDisplay'), icon: ICONS.sun, run: function () { toggleTheme(); } },
      { label: t('paletteModeStandard'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { setMode('strict'); } },
      { label: t('paletteModeFast'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { setMode('turbo'); } },
      { label: t('paletteModeExtended'), hint: t('paletteHintMode'), icon: ICONS.overview, run: function () { openUnrestrictedModal(); } },
      { label: t('paletteKillToggle'), hint: t('paletteHintSystem'), icon: ICONS.power, run: function () { toggleKill(); } },
      { label: t('paletteExportAudit'), hint: t('paletteHintData'), icon: ICONS.download, run: function () { exportAudit(); } },
      { label: t('paletteRefresh'), hint: t('paletteHintData'), icon: ICONS.refresh, run: function () { refreshAll(); } },
      { label: t('paletteLangEn'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('en'); } },
      { label: t('paletteLangVi'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('vi'); } },
      { label: t('paletteLangZh'), hint: t('paletteHintLanguage'), icon: ICONS.settings, run: function () { setLanguage('zh'); } }
    ];
  }
  function renderPalette() {
    var inp = $('paletteInput');
    var q = (inp ? inp.value : '').trim().toLowerCase();
    var all = getPaletteCommands();
    paletteItems = all.filter(function (c) { return !q || c.label.toLowerCase().indexOf(q) !== -1; });
    if (paletteIndex >= paletteItems.length) paletteIndex = 0;
    var list = $('paletteList');
    if (!paletteItems.length) {
      list.innerHTML = '<div class="palette-empty">' + esc(t('paletteEmpty')) + '</div>';
      return;
    }
    list.innerHTML = paletteItems.map(function (c, idx) {
      return '<button type="button" class="palette-item' + (idx === paletteIndex ? ' active' : '') + '" data-palette-idx="' + idx + '">' +
        '<span class="palette-item-left">' + c.icon + '<span class="palette-item-label">' + esc(c.label) + '</span></span>' +
        '<span class="palette-item-hint">' + esc(c.hint) + '</span>' +
      '</button>';
    }).join('');
    var btns = list.querySelectorAll('button[data-palette-idx]');
    for (var i = 0; i < btns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          var idx = Number(b.dataset.paletteIdx);
          runPaletteItem(idx);
        });
      })(btns[i]);
    }
  }
  function runPaletteItem(idx) {
    var cmd = paletteItems[idx];
    if (!cmd) return;
    closeModal('paletteModal');
    try { cmd.run(); } catch (e) {}
  }
  function openPalette() {
    $('paletteInput').value = '';
    paletteIndex = 0;
    renderPalette();
    openModal('paletteModal');
    setTimeout(function () { $('paletteInput').focus(); }, 0);
  }
  function togglePalette() {
    var m = $('paletteModal');
    if (m && m.classList.contains('open')) closeModal('paletteModal');
    else openPalette();
  }

  function bindEvents() {
    var navs = document.querySelectorAll('.nav-item[data-view]');
    for (var i = 0; i < navs.length; i++) {
      (function (b) { b.addEventListener('click', function () { setView(b.dataset.view); }); })(navs[i]);
    }
    $('btnMenu').addEventListener('click', openSidebar);
    $('scrim').addEventListener('click', closeSidebar);
    $('btnKill').addEventListener('click', toggleKill);
    $('btnPalette').addEventListener('click', openPalette);
    $('btnTheme').addEventListener('click', toggleTheme);
    $('btnViewAllLog').addEventListener('click', function () { setView('activity'); });
    $('btnConfirmUnres').addEventListener('click', confirmUnrestricted);
    $('btnConfirmGuard').addEventListener('click', confirmGuardResume);
    $('btnConfirmUpdate').addEventListener('click', confirmUpdateApply);

    var modeBtns = document.querySelectorAll('.seg-mode button[data-mode]');
    for (var j = 0; j < modeBtns.length; j++) {
      (function (b) {
        b.addEventListener('click', function () {
          var mode = String(b.dataset.mode || 'strict');
          if (mode === 'unrestricted') openUnrestrictedModal();
          else setMode(mode);
        });
      })(modeBtns[j]);
    }
    var themeBtns = document.querySelectorAll('[data-theme-choice]');
    for (var tIdx = 0; tIdx < themeBtns.length; tIdx++) {
      (function (b) { b.addEventListener('click', function () { applyTheme(String(b.dataset.themeChoice || 'dark')); }); })(themeBtns[tIdx]);
    }
    var langBtns = document.querySelectorAll('[data-lang-choice]');
    for (var lIdx = 0; lIdx < langBtns.length; lIdx++) {
      (function (b) { b.addEventListener('click', function () { setLanguage(String(b.dataset.langChoice || 'en')); }); })(langBtns[lIdx]);
    }

    var chips = document.querySelectorAll('.chip[data-filter]');
    for (var c = 0; c < chips.length; c++) {
      (function (b) { b.addEventListener('click', function () { setActiveFilter(String(b.dataset.filter || 'all')); }); })(chips[c]);
    }
    $('logSearch').addEventListener('input', renderActivityTable);
    $('btnExportAudit').addEventListener('click', exportAudit);
    $('btnResetMetrics').addEventListener('click', resetTelemetry);

    ['appDefaultAccess', 'chkAllowPersistent', 'chkAllowUnsigned', 'chkRequireInteractive'].forEach(function (id) {
      var el = $(id);
      if (el) el.addEventListener('change', function () { appPolicyDirty = true; });
    });
    $('btnSaveAppPolicy').addEventListener('click', saveAppPolicy);
    $('btnRevokeAll').addEventListener('click', revokeAllSession);
    $('btnRefreshApps').addEventListener('click', function () { fetchApps(); });
    $('btnAddRule').addEventListener('click', openRuleModal);
    $('btnSaveRule').addEventListener('click', saveNewRule);

    $('btnRecToggle').addEventListener('click', toggleRecording);
    $('btnMineSkills').addEventListener('click', mineSkills);
    $('btnOpenImport').addEventListener('click', openImportModal);
    $('btnPreviewImport').addEventListener('click', previewImportPack);
    $('btnConfirmImport').addEventListener('click', confirmImportPack);
    $('packFileInp').addEventListener('change', function () { loadPackFile(this); });
    $('recLabelInput').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') toggleRecording(); });

    ['igEnabled', 'igActivateQuietMs', 'igActivateMaxWaitMs', 'igInputQuietMs', 'igInputMaxWaitMs'].forEach(function (id) {
      var el = $(id);
      if (el) {
        el.addEventListener('input', function () { inputGapDirty = true; });
        el.addEventListener('change', function () { inputGapDirty = true; });
      }
    });
    $('btnSaveInputGap').addEventListener('click', saveInputGap);
    $('chkAutostart').addEventListener('change', onAutostartToggle);

    $('btnMcpFilterDetected').addEventListener('click', function () {
      mcpClientFilter = 'detected';
      renderMcpClients();
    });
    $('btnMcpFilterAll').addEventListener('click', function () {
      mcpClientFilter = 'all';
      renderMcpClients();
    });
    $('btnSyncSkills').addEventListener('click', syncMcpSkills);
    $('chkAutoCheck').addEventListener('change', function () {
      updateUpdateConfig({ autoCheckUpdates: !!$('chkAutoCheck').checked });
    });
    $('chkAutoApply').addEventListener('change', function () {
      updateUpdateConfig({ autoApplyUpdates: !!$('chkAutoApply').checked });
    });
    $('btnCheckUpdates').addEventListener('click', checkUpdatesNow);
    $('btnUpdateNow').addEventListener('click', function () { openModal('updateModal'); });

    $('btnRefreshSystem').addEventListener('click', async function () {
      await fetchSystem();
      showToast(t('toastDiagRefreshed'));
    });

    var closes = document.querySelectorAll('[data-close]');
    for (var q = 0; q < closes.length; q++) {
      (function (b) { b.addEventListener('click', function () { closeModal(String(b.dataset.close || '')); }); })(closes[q]);
    }
    var modals = document.querySelectorAll('.modal-backdrop');
    for (var k = 0; k < modals.length; k++) {
      (function (m) {
        m.addEventListener('mousedown', function (ev) { if (ev.target === m) closeModal(m.id); });
      })(modals[k]);
    }

    $('paletteInput').addEventListener('input', function () { paletteIndex = 0; renderPalette(); });
    $('paletteInput').addEventListener('keydown', function (ev) {
      if (ev.key === 'ArrowDown') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex + 1) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'ArrowUp') {
        ev.preventDefault();
        if (paletteItems.length) { paletteIndex = (paletteIndex - 1 + paletteItems.length) % paletteItems.length; renderPalette(); }
      } else if (ev.key === 'Enter') {
        ev.preventDefault();
        runPaletteItem(paletteIndex);
      }
    });

    document.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && String(ev.key || '').toLowerCase() === 'k') {
        ev.preventDefault();
        togglePalette();
        return;
      }
      if (ev.key === 'Escape') {
        var pal = $('paletteModal');
        if (pal && pal.classList.contains('open')) { closeModal('paletteModal'); return; }
        if (document.querySelector('.modal-backdrop.open')) { closeAllModals(); return; }
        closeSidebar();
      }
    });
    window.addEventListener('hashchange', function () {
      setView(normalizeView(window.location.hash), { skipHash: true });
    });
  }

  function init() {
    var stored = getStoredLang();
    if (stored) langInitDone = true;
    applyLanguage(stored || 'en', { skipRerender: true });
    applyTheme(document.documentElement.getAttribute('data-theme') || 'dark');
    bindEvents();
    setView(normalizeView(window.location.hash), { skipHash: true });
    fetchState();
    fetchSystem();
    if (normalizeView(window.location.hash) === 'apps') fetchApps();
    if (normalizeView(window.location.hash) === 'skills') fetchSkills();
    setInterval(function () {
      fetchState();
      if (activeView === 'skills') fetchSkills();
      if (activeView === 'apps') fetchApps();
    }, 2000);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

</script>
</body>
</html>
'''
    html = html.replace("__CSRF_JSON__", json.dumps(csrf_token)).replace(
        "__I18N_JSON__", json.dumps(_CC_I18N, ensure_ascii=False)
    )
    version_text = "v" + str(__version__)
    html = html.replace(
        'id="updCurrentVersion" class="kv-val mono">—</span>',
        f'id="updCurrentVersion" class="kv-val mono">{version_text}</span>',
    )
    html = html.replace(
        'id="footVersion" class="mono">...</span>',
        f'id="footVersion" class="mono">{version_text}</span>',
    )
    return html


def _render_locked_control_center_html(language: str = DEFAULT_UI_LANGUAGE) -> str:
    locked_lang = json.dumps(normalize_language(language, DEFAULT_UI_LANGUAGE))
    template = r'''<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CompMaster — Local Control Center</title>
<script>
(function () {
  try {
    var t = localStorage.getItem('cm_cc_theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    var l = localStorage.getItem('cm_cc_lang');
    if (l === 'vi' || l === 'zh' || l === 'en') document.documentElement.setAttribute('lang', l);
  } catch (e) {}
})();
</script>
<style>
  :root, [data-theme="dark"] {
    --bg:#09090b; --surface:#111113; --elevated:#18181b; --border:#27272a; --border-subtle:#1f1f23;
    --text:#fafafa; --text-secondary:#a1a1aa; --muted:#71717a; --accent:#fafafa; --accent-fg:#09090b;
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  [data-theme="light"] {
    --bg:#fafafa; --surface:#ffffff; --elevated:#f4f4f5; --border:#e4e4e7; --border-subtle:#f1f1f4;
    --text:#09090b; --text-secondary:#52525b; --muted:#71717a; --accent:#18181b; --accent-fg:#fafafa;
    --font:"Inter", "Segoe UI Variable", system-ui, -apple-system, sans-serif;
    --mono:"JetBrains Mono", "Cascadia Mono", Consolas, monospace;
  }
  * { box-sizing:border-box; }
  body {
    margin:0; min-height:100vh; background:var(--bg); color:var(--text); font-family:var(--font);
    font-size:13px; line-height:1.6; display:flex; align-items:center; justify-content:center; padding:24px;
    -webkit-font-smoothing:antialiased;
  }
  .wrap { width:100%; max-width:440px; }
  .card {
    background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:24px;
    box-shadow:0 12px 32px rgba(0,0,0,0.18);
  }
  .brand { display:flex; align-items:center; gap:12px; margin-bottom:24px; }
  .brand-mark { display:flex; align-items:center; justify-content:center; color:var(--text); }
  .brand-name { font-size:14px; font-weight:600; letter-spacing:-0.02em; line-height:1.2; }
  .brand-sub { font-size:11px; color:var(--muted); margin-top:4px; }
  .lock-row { display:flex; align-items:center; gap:12px; margin-bottom:12px; }
  .lock-ico {
    width:32px; height:32px; border-radius:8px; border:1px solid var(--border); background:var(--elevated);
    display:flex; align-items:center; justify-content:center; color:var(--text-secondary); flex:none;
  }
  h1 { margin:0; font-size:16px; font-weight:600; letter-spacing:-0.02em; }
  p { margin:0 0 12px; color:var(--text-secondary); font-size:12px; }
  ol { margin:0 0 16px; padding-left:20px; color:var(--text-secondary); font-size:12px; }
  li { margin-bottom:8px; }
  strong { color:var(--text); font-weight:600; }
  code {
    font-family:var(--mono); font-size:12px; background:var(--elevated); border:1px solid var(--border-subtle);
    color:var(--text); padding:2px 8px; border-radius:6px;
  }
  .hint { margin:0; padding-top:12px; border-top:1px solid var(--border-subtle); color:var(--muted); font-size:11px; }
  .card-foot { display:flex; justify-content:flex-end; margin-top:16px; }
  .theme-btn {
    height:28px; padding:0 12px; border-radius:8px; border:1px solid var(--border); background:transparent;
    color:var(--text-secondary); font:inherit; font-size:11px; cursor:pointer;
    transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
  }
  .theme-btn:hover { background:var(--elevated); color:var(--text); }
  :focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
.card-foot { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
.card-foot-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-left:auto; }
.lang-seg {
  display:inline-flex; align-items:center; gap:4px; padding:4px; border:1px solid var(--border);
  border-radius:8px; background:var(--surface);
}
.lang-btn {
  height:28px; padding:0 10px; border:none; border-radius:6px; background:transparent;
  color:var(--text-secondary); font:inherit; font-size:11px; cursor:pointer;
  transition:all 0.15s cubic-bezier(0.4, 0, 0.2, 1);
}
.lang-btn:hover { color:var(--text); background:var(--elevated); }
.lang-btn.active { background:var(--accent); color:var(--accent-fg); }
</style>
</head>
<body>
  <main class="wrap">
    <div class="card">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg">
            <rect x="1.5" y="1.5" width="17" height="17" rx="4" stroke="currentColor" stroke-width="1.5"/>
            <path d="M12.5 7A4 4 0 1 0 12.5 13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
          </svg>
        </span>
        <div>
          <div class="brand-name">CompMaster</div>
          <div class="brand-sub" data-locked-i18n="brandSub">Local Control Center</div>
        </div>
      </div>
      <div class="lock-row">
        <span class="lock-ico" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
          </svg>
        </span>
        <h1 data-locked-i18n="heading">Open a session from the system tray</h1>
      </div>
      <p data-locked-i18n="intro">To protect the control center from unauthorized access by local processes, a session can only be opened in one of two ways:</p>
      <ol>
        <li data-locked-i18n="step1">Open the CmTray icon in the Windows system tray and choose Open Control Center.</li>
        <li data-locked-i18n="step2">Run python -m cm_mcp dashboard in a command prompt.</li>
      </ol>
      <p class="hint" data-locked-i18n="hint">This page does not contain a session token and does not ask for a password here.</p>
      <div class="card-foot">
        <div id="langSeg" class="lang-seg" role="group" aria-label="Language">
          <button type="button" class="lang-btn active" data-locked-lang="en" aria-pressed="true">EN</button>
          <button type="button" class="lang-btn" data-locked-lang="vi" aria-pressed="false">VI</button>
          <button type="button" class="lang-btn" data-locked-lang="zh" aria-pressed="false">中文</button>
        </div>
        <div class="card-foot-actions">
          <button type="button" id="themeToggle" class="theme-btn" data-locked-i18n="themeToggle">Switch Dark / Light</button>
        </div>
      </div>
    </div>
  </main>
  <script>
  (function () {
    'use strict';
    var LOCKED_I18N = __LOCKED_I18N_JSON__;
    var SERVER_LANG = __LOCKED_LANG_JSON__;
    function normalize(raw) {
      var s = String(raw == null ? '' : raw).trim().toLowerCase();
      if (s.indexOf('zh') === 0) return 'zh';
      if (s.indexOf('vi') === 0) return 'vi';
      if (s.indexOf('en') === 0) return 'en';
      return 'en';
    }
    function storedLang() {
      try {
        var v = localStorage.getItem('cm_cc_lang');
        if (v === 'en' || v === 'vi' || v === 'zh') return v;
      } catch (e) {}
      return null;
    }
    var current = normalize(storedLang() || SERVER_LANG || 'en');
    function t(key) {
      var table = LOCKED_I18N[current] || LOCKED_I18N.en;
      return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : (LOCKED_I18N.en[key] || '');
    }
    function applyLang(lang) {
      current = normalize(lang);
      try { localStorage.setItem('cm_cc_lang', current); } catch (e) {}
      document.documentElement.setAttribute('lang', current);
      document.title = t('title');
      var nodes = document.querySelectorAll('[data-locked-i18n]');
      for (var i = 0; i < nodes.length; i++) {
        var key = nodes[i].getAttribute('data-locked-i18n');
        if (key) nodes[i].textContent = t(key);
      }
      var langSeg = document.getElementById('langSeg');
      if (langSeg) langSeg.setAttribute('aria-label', t('languageLabel'));
      var btns = document.querySelectorAll('[data-locked-lang]');
      for (var j = 0; j < btns.length; j++) {
        var on = String(btns[j].getAttribute('data-locked-lang') || '') === current;
        btns[j].classList.toggle('active', on);
        btns[j].setAttribute('aria-pressed', on ? 'true' : 'false');
      }
    }
    var langBtns = document.querySelectorAll('[data-locked-lang]');
    for (var k = 0; k < langBtns.length; k++) {
      (function (btn) {
        btn.addEventListener('click', function () {
          applyLang(String(btn.getAttribute('data-locked-lang') || 'en'));
        });
      })(langBtns[k]);
    }
    var themeBtn = document.getElementById('themeToggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
        var next = cur === 'light' ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', next);
        try { localStorage.setItem('cm_cc_theme', next); } catch (e) {}
      });
    }
    applyLang(current);
  })();
  </script>
</body>
</html>
'''
    return template.replace("__LOCKED_LANG_JSON__", locked_lang).replace(
        "__LOCKED_I18N_JSON__", json.dumps(_LOCKED_I18N, ensure_ascii=False)
    )


class _ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError as exc:
                log_exception(
                    logger,
                    "Failed to set SO_EXCLUSIVEADDRUSE on Control Center socket",
                    exc,
                    level=logging.WARNING,
                )
        super().server_bind()


def create_control_center_server(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    csrf_token: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, Dict[str, Any]]:
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    token = csrf_token or secrets.token_urlsafe(24)
    bootstrap_token = secrets.token_urlsafe(24)
    bootstrap_lock = threading.Lock()
    bootstrap_state: Dict[str, Any] = {"token": bootstrap_token, "meta": None}
    session_token = secrets.token_urlsafe(24)
    auth_html_bytes = _render_control_center_html(token).encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _drain_body(self) -> None:
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return
            if 0 < clen <= _MAX_BODY_BYTES:
                try:
                    self.rfile.read(clen)
                except (OSError, ValueError) as exc:
                    log_exception(logger, "Failed to drain rejected HTTP request body", exc)

        def _has_valid_session_cookie(self) -> bool:
            raw_cookie = self.headers.get("Cookie") or ""
            if not raw_cookie:
                return False
            c = SimpleCookie()
            try:
                c.load(raw_cookie)
            except Exception:
                return False
            morsel = c.get("cm_cc_session")
            if morsel is None:
                return False
            return hmac.compare_digest((morsel.value or "").strip(), session_token)

        def _check_origin(self) -> bool:
            if not is_allowed_host(self.headers.get("Host")):
                self._drain_body()
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_HOST"})
                return False
            if not is_allowed_origin(self.headers.get("Origin")):
                self._drain_body()
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                return False
            return True

        def _has_valid_tray_auth(self) -> bool:
            tray_hdr = (self.headers.get("X-CM-TRAY-AUTH") or "").strip()
            return bool(tray_hdr) and hmac.compare_digest(tray_hdr, token)

        def _check_csrf(self) -> bool:
            if self._has_valid_tray_auth():
                return True
            hdr = (self.headers.get("X-CM-CSRF") or "").strip()
            if self._has_valid_session_cookie() and hmac.compare_digest(hdr, token):
                return True
            self._drain_body()
            self._send_json(403, {"ok": False, "error": "INVALID_CSRF"})
            return False

        def _read_json_body(self) -> Dict[str, Any]:
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                return {}
            if clen <= 0 or clen > _MAX_BODY_BYTES:
                return {}
            raw = self.rfile.read(clen)
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def do_GET(self) -> None:
            if not self._check_origin():
                return
            parsed_url = urlparse(self.path)
            path = parsed_url.path.rstrip("/") or "/"
            if path == "/auth":
                qs = parse_qs(parsed_url.query)
                cand = (qs.get("token") or [""])[0].strip()
                with bootstrap_lock:
                    cur_tok = str(bootstrap_state["token"] or "")
                    if not cand or not cur_tok or not hmac.compare_digest(cand, cur_tok):
                        self._send_json(403, {"ok": False, "error": "INVALID_BOOTSTRAP_TOKEN"})
                        return
                    next_tok = secrets.token_urlsafe(24)
                    bootstrap_state["token"] = next_tok
                    base_meta = bootstrap_state.get("meta")
                    if isinstance(base_meta, dict):
                        try:
                            updated_meta = {
                                **base_meta,
                                "bootstrapToken": next_tok,
                                "authUrl": f"{base_meta['url']}/auth?token={next_tok}",
                            }
                            (sd / CONTROL_CENTER_INFO_FILE).write_text(
                                json.dumps(updated_meta, indent=2), encoding="utf-8"
                            )
                        except OSError as exc:
                            log_exception(
                                logger,
                                "Failed to persist rotated bootstrap auth metadata",
                                exc,
                                level=logging.WARNING,
                            )
                next_tab = (qs.get("next") or [""])[0].strip().lower()
                tab_targets = {
                    "overview": "/#overview",
                    "activity": "/#activity",
                    "apps": "/#apps",
                    "skills": "/#skills",
                    "settings": "/#settings",
                }
                redirect_loc = tab_targets.get(next_tab, "/")
                self.send_response(302)
                self.send_header("Set-Cookie", f"cm_cc_session={session_token}; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Location", redirect_loc)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if path == "/":
                if self._has_valid_session_cookie():
                    body_bytes = auth_html_bytes
                else:
                    locked_lang = read_ui_settings(sd).get("language", DEFAULT_UI_LANGUAGE)
                    body_bytes = _render_locked_control_center_html(locked_lang).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body_bytes)
                return
            if path == "/api/health":
                self._send_json(200, {"ok": True, "version": __version__, "pid": os.getpid(), "stateDir": str(sd)})
                return
            if path == "/api/state":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_control_center_state(sd))
                return
            if path == "/api/skills":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_skill_studio_state(sd))
                return
            if path == "/api/apps":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_app_consent_state(sd))
                return
            if path == "/api/system":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, collect_system_diagnostics(sd))
                return
            if path == "/api/settings/autostart":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, get_autostart_status(ROOT_DIR))
                return
            if path == "/api/settings/ui":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                payload = _ui_settings_payload(sd)
                self._send_json(200, {"ok": True, **payload})
                return
            if path == "/api/updates/status":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                self._send_json(200, _safe_update_status(sd))
                return
            if path == "/api/audit/export":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                try:
                    audit_rows = WormAuditLog(sd).list_recent(limit=500)
                except Exception:
                    audit_rows = []
                try:
                    metrics_summary = summarize_metrics(sd, limit=80)
                    telemetry = {
                        "totalCalls": int(metrics_summary.get("totalCalls") or 0),
                        "totalInputTokens": int(metrics_summary.get("totalInputTokens") or 0),
                        "totalOutputTokens": int(metrics_summary.get("totalOutputTokens") or 0),
                        "totalImageTokens": int(metrics_summary.get("totalImageTokens") or 0),
                        "totalTokens": int(metrics_summary.get("totalTokens") or 0),
                        "totalSavedTokensEst": int(metrics_summary.get("totalSavedTokensEst") or 0),
                        "savingsPct": float(metrics_summary.get("savingsPct") or 0.0),
                        "byTool": metrics_summary.get("byTool") or {},
                    }
                except Exception:
                    telemetry = {}
                export_payload = {
                    "ok": True,
                    "version": __version__,
                    "exportedAt": time.time(),
                    "stateDir": str(sd),
                    "audit": audit_rows,
                    "telemetry": telemetry,
                }
                raw = (json.dumps(export_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="compmaster-audit.json"')
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/skills/export":
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
                qs = parse_qs(parsed_url.query)
                sid = (qs.get("id") or [""])[0].strip()
                try:
                    pack = export_skill_pack(sd, sid)
                except SkillTamperedError as exc:
                    self._send_json(409, {"ok": False, "status": "SKILL_TAMPERED", "detail": exc.detail})
                    return
                except (FileNotFoundError, ValueError) as exc:
                    self._send_json(404, {"ok": False, "status": "SKILL_NOT_FOUND", "detail": str(exc)})
                    return
                raw = (json.dumps(pack, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{pack["skillId"]}.cuskill.json"')
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._check_origin():
                return
            path = self.path.split("?", 1)[0].rstrip("/")
            # v3 settings/clients/updater endpoints distinguish unauthenticated
            # requests (401) from authenticated requests missing a valid CSRF
            # token (403). Legacy endpoints keep their historical 403 behavior.
            if (
                path == "/api/settings/ui"
                or path.startswith("/api/clients/")
                or path.startswith("/api/updates/")
            ):
                if not (self._has_valid_session_cookie() or self._has_valid_tray_auth()):
                    self._drain_body()
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return
            if not self._check_csrf():
                return
            body = self._read_json_body()
            audit = WormAuditLog(sd)

            if path == "/api/mode":
                mode = str(body.get("mode") or "strict").strip().lower()
                if mode not in {"strict", "turbo", "unrestricted"}:
                    self._send_json(400, {"ok": False, "error": "INVALID_MODE"})
                    return
                auto_min = body.get("autoRevertMinutes")
                if mode == "unrestricted" and auto_min is None:
                    auto_min = 30
                revert_reboot = bool(body.get("revertOnReboot", True))
                res = write_local_policy_profile(
                    sd,
                    mode,
                    auto_revert_minutes=int(auto_min) if auto_min else None,
                    revert_on_reboot=revert_reboot,
                )
                audit.append(
                    "L2" if mode in {"turbo", "unrestricted"} else "L1",
                    "control_center_ui",
                    "system",
                    "set_profile",
                    res.get("status", "UNKNOWN"),
                    {"mode": mode, "autoRevertMinutes": auto_min, "revertOnReboot": revert_reboot},
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/kill":
                payload = json.dumps({"source": "control_center", "reason": "USER_DASHBOARD_KILL", "ts": time.time()}, separators=(",", ":"))
                (sd / "KILL_SWITCH").write_text(payload, encoding="utf-8")
                audit.append("L1", "control_center_ui", "system", "kill", "KILL_SWITCH_ACTIVE", {})
                self._send_json(200, {"ok": True, "status": "KILL_SWITCH_ACTIVE"})
                return

            if path == "/api/resume":
                kf = sd / "KILL_SWITCH"
                if kf.exists():
                    is_guard_latch = False
                    try:
                        kraw = kf.read_text(encoding="utf-8-sig").strip()
                        kobj = json.loads(kraw) if kraw.startswith("{") else {}
                        is_guard_latch = str(kobj.get("source") or "").strip().lower() in {"guard", "watchdog"}
                    except Exception:
                        is_guard_latch = False
                    confirm_guard = bool(body.get("confirmGuardReset", False)) or bool(
                        body.get("confirmWatchdogReset", False)
                    )
                    if is_guard_latch and not confirm_guard:
                        audit.append("L2", "control_center_ui", "system", "resume_kill", "GUARD_LATCH_LOCKED", {})
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "status": "GUARD_LATCH_LOCKED",
                                "error": "CmGuard emergency latch requires explicit confirmGuardReset=true (legacy confirmWatchdogReset=true accepted).",
                            },
                        )
                        return
                    try:
                        kf.unlink()
                    except OSError as exc:
                        log_exception(
                            logger,
                            "Failed to delete KILL_SWITCH file during resume",
                            exc,
                            level=logging.WARNING,
                        )
                clear_paused_for_human(sd)
                audit.append("L1", "control_center_ui", "system", "resume_kill", "RESUMED", {"via": "control_center_ui"})
                self._send_json(200, {"ok": True, "status": "RESUMED"})
                return

            if path == "/api/metrics/reset":
                res = reset_metrics(sd)
                audit.append("L1", "control_center_ui", "metrics", "reset", "METRICS_RESET", {})
                self._send_json(200, res)
                return

            if path == "/api/settings/autostart":
                raw_enabled = body.get("enabled")
                if not isinstance(raw_enabled, bool):
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "status": "INVALID_AUTOSTART_REQUEST",
                            "error": "enabled must be a boolean.",
                        },
                    )
                    return
                enabled = bool(raw_enabled)
                port_val = DEFAULT_CONTROL_CENTER_PORT
                if body.get("port") is not None:
                    try:
                        port_val = int(body.get("port"))
                    except (TypeError, ValueError):
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "status": "INVALID_AUTOSTART_PORT",
                                "error": "port must be an integer.",
                            },
                        )
                        return
                    if port_val < 1 or port_val > 65535:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "status": "INVALID_AUTOSTART_PORT",
                                "error": "port must be between 1 and 65535.",
                            },
                        )
                        return
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                res = set_autostart(enabled, ROOT_DIR, port=port_val)
                audit.append(
                    "L2",
                    actor,
                    "system",
                    "set_autostart",
                    str(res.get("status") or "UNKNOWN"),
                    {"enabled": enabled, "port": port_val, "ok": bool(res.get("ok"))},
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/policy/input-gap":
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                try:
                    res = update_local_input_gap(sd, body)
                except Exception as exc:
                    res = {
                        "ok": False,
                        "status": "INPUT_GAP_UPDATE_FAILED",
                        "detail": str(exc),
                    }
                audit.append(
                    "L1",
                    actor,
                    "policy_profile",
                    "update_input_gap",
                    str(res.get("status") or "UNKNOWN"),
                    {
                        "ok": bool(res.get("ok")),
                        "status": str(res.get("status") or "UNKNOWN"),
                        "requestedFields": sorted(body.keys()),
                    },
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/policy/app-rules":
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                try:
                    res = update_local_app_rules(sd, body)
                except Exception as exc:
                    res = {
                        "ok": False,
                        "status": "APP_RULES_UPDATE_FAILED",
                        "detail": str(exc),
                    }
                profile_res = res.get("policyProfile") if isinstance(res.get("policyProfile"), dict) else {}
                ar_res = profile_res.get("appRules") if isinstance(profile_res.get("appRules"), dict) else {}
                audit.append(
                    "L2",
                    actor,
                    "policy_profile",
                    "update_app_rules",
                    str(res.get("status") or "UNKNOWN"),
                    {
                        "ok": bool(res.get("ok")),
                        "status": str(res.get("status") or "UNKNOWN"),
                        "defaultAppAccess": str(ar_res.get("defaultAppAccess") or ""),
                        "ruleCount": len(ar_res.get("rules") or []) if isinstance(ar_res.get("rules"), list) else 0,
                    },
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/apps/consent":
                decision = str(body.get("decision") or "").strip().lower()
                scope = str(body.get("scope") or "").strip().lower()
                if decision not in {"allow", "deny"}:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "status": "INVALID_CONSENT_DECISION",
                            "detail": f"decision must be 'allow' or 'deny' (got '{decision}').",
                        },
                    )
                    return
                if scope not in {"session", "persistent"}:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "status": "INVALID_CONSENT_SCOPE",
                            "detail": f"scope must be 'session' or 'persistent' (got '{scope}').",
                        },
                    )
                    return
                is_tray = self._has_valid_tray_auth()
                granted_by = "tray" if is_tray else "control_center"
                actor = "tray_ui" if is_tray else "control_center_ui"
                request_id = str(body.get("requestId") or "").strip() or None
                hwnd = str(body.get("hwnd") or "").strip() or None
                try:
                    pid_val = int(body.get("pid") or 0)
                except (TypeError, ValueError):
                    pid_val = 0
                raw_exe = body.get("exePath") if body.get("exePath") is not None else body.get("exe")
                exe_path = str(raw_exe).strip() if raw_exe is not None else ""
                res = app_consent.decide_consent(
                    sd,
                    request_id=request_id,
                    hwnd=hwnd,
                    pid=pid_val,
                    exe_path=exe_path or None,
                    decision=decision,
                    scope=scope,
                    granted_by=granted_by,
                    ipc_caller=cm._try_ipc,
                )
                audit.append(
                    "L2",
                    actor,
                    "app_consent",
                    "app_consent",
                    str(res.get("status") or "UNKNOWN"),
                    {
                        "requestId": request_id,
                        "pid": pid_val,
                        "decision": decision,
                        "scope": scope,
                        "grantedBy": granted_by,
                        "ok": bool(res.get("ok")),
                        "detail": str(res.get("detail") or "")[:240],
                    },
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/apps/revoke":
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                grant_id = str(body.get("grantId") or "").strip() or None
                exe = str(body.get("exe") or "").strip() or None
                aumid = str(body.get("aumid") or "").strip() or None
                publisher = str(body.get("publisher") or "").strip() or None
                all_session = bool(body.get("allSession", False))
                clear_pending = bool(body.get("clearPending", False))
                res = app_consent.revoke_consent(
                    sd,
                    grant_id=grant_id,
                    exe=exe,
                    aumid=aumid,
                    publisher=publisher,
                    all_session=all_session,
                    clear_pending=clear_pending,
                    ipc_caller=cm._try_ipc,
                )
                try:
                    removed_count = int(res.get("removedCount") or 0)
                except (TypeError, ValueError):
                    removed_count = 0
                audit.append(
                    "L1",
                    actor,
                    "app_consent",
                    "revoke_app",
                    str(res.get("status") or "UNKNOWN"),
                    {
                        "grantId": grant_id,
                        "exe": exe,
                        "aumid": aumid,
                        "publisher": publisher,
                        "allSession": all_session,
                        "clearPending": clear_pending,
                        "removedCount": removed_count,
                        "ok": bool(res.get("ok")),
                    },
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/skills/trace/start":
                label = str(body.get("label") or "").strip()[:80]
                res = TraceRecorder(sd).start_trace(label=label)
                audit.append("L1", "control_center_ui", "skill_trace", "trace_start", "TRACE_STARTED", {"label": label})
                self._send_json(200, res)
                return

            if path == "/api/skills/trace/stop":
                res = TraceRecorder(sd).end_trace()
                audit.append("L1", "control_center_ui", "skill_trace", "trace_stop", str(res.get("status") or "STOPPED"), {"steps": res.get("stepCount", 0)})
                self._send_json(200 if res.get("ok") else 409, res)
                return

            if path == "/api/skills/mine":
                try:
                    min_runs = max(2, int(body.get("minRuns") or 2))
                except (TypeError, ValueError):
                    min_runs = 2
                res = mine_compilable_skills(sd, min_runs=min_runs)
                audit.append("L1", "control_center_ui", "skills", "skill_mine", "MINED", {"compiled": len(res.get("compiled") or [])})
                self._send_json(200, res)
                return

            if path == "/api/skills/compile":
                rec = TraceRecorder(sd)
                raw_ids = body.get("traceIds")
                if isinstance(raw_ids, list) and raw_ids:
                    traces = rec.get_traces_by_ids([str(x) for x in raw_ids], include_active=True)
                else:
                    all_tr = rec.list_traces(include_active=True)
                    traces = all_tr[-2:] if len(all_tr) >= 2 else all_tr
                sid = str(body.get("skillId") or f"skill_{int(time.time())}").strip()
                desc = str(body.get("description") or "").strip()
                try:
                    sk = compile_skill_from_traces(sid, traces, description=desc)
                    saved = SkillStore(sd).save(sk)
                    audit.append("L1", "control_center_ui", sk["skillId"], "skill_compile", "COMPILED", {"traces": sk["compiledFromTraces"]})
                    self._send_json(200, {"ok": True, "status": "COMPILED", "path": str(saved), "skill": sk})
                except (SkillCompilationError, ValueError) as exc:
                    code = getattr(exc, "code", "COMPILE_FAILED")
                    detail = getattr(exc, "detail", str(exc))
                    audit.append("L1", "control_center_ui", sid, "skill_compile", code, {"detail": detail})
                    self._send_json(400, {"ok": False, "status": code, "detail": detail})
                return

            if path == "/api/skills/import/preview":
                raw_pack = body.get("pack")
                override_id = body.get("skillId")
                res = inspect_skill_pack(raw_pack, state_dir=sd, override_skill_id=override_id)
                res.pop("_candidateSkill", None)
                code = 200 if res.get("ok") else (403 if res.get("status") == "DENIED_L3" else 400)
                self._send_json(code, res)
                return

            if path == "/api/skills/import/confirm":
                raw_pack = body.get("pack")
                override_id = body.get("skillId")
                preview_hash = body.get("previewHash")
                confirmed = bool(body.get("confirmed", False))
                overwrite = bool(body.get("overwrite", False))
                res = import_skill_pack(
                    sd,
                    raw_pack,
                    confirmed=confirmed,
                    expected_preview_hash=str(preview_hash) if preview_hash is not None else "",
                    override_skill_id=override_id,
                    overwrite=overwrite,
                    actor="control_center_ui",
                )
                st = str(res.get("status") or "")
                if res.get("ok"):
                    code = 200
                elif st == "DENIED_L3":
                    code = 403
                elif st in {"IMPORT_CONFIRM_REQUIRED", "PREVIEW_HASH_MISMATCH", "SKILL_EXISTS"}:
                    code = 409
                else:
                    code = 400
                self._send_json(code, res)
                return

            if path == "/api/skills/delete":
                sid = str(body.get("skillId") or "").strip()
                try:
                    validate_skill_id(sid)
                    deleted = SkillStore(sd).delete(sid)
                    audit.append("L2", "control_center_ui", sid, "skill_delete", "DELETED" if deleted else "NOT_FOUND", {})
                    self._send_json(200 if deleted else 404, {"ok": deleted, "status": "DELETED" if deleted else "NOT_FOUND", "skillId": sid})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "status": "INVALID_SKILL_ID", "detail": str(exc)})
                return

            if path == "/api/settings/ui":
                raw_lang = body.get("language")
                if not _is_supported_language_input(raw_lang):
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "INVALID_LANGUAGE",
                            "status": "INVALID_LANGUAGE",
                            "detail": "language must be one of en, vi, zh.",
                        },
                    )
                    return
                lang = normalize_language(raw_lang, DEFAULT_UI_LANGUAGE)
                if lang not in SUPPORTED_LANGUAGES:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "INVALID_LANGUAGE",
                            "status": "INVALID_LANGUAGE",
                        },
                    )
                    return
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                saved = write_ui_settings(sd, language=lang)
                audit.append(
                    "L0",
                    actor,
                    "ui_settings",
                    "set_ui_language",
                    "OK",
                    {"language": saved["language"]},
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "language": saved["language"],
                        "supportedLanguages": list(SUPPORTED_LANGUAGES),
                        "autoCheckUpdates": bool(saved["autoCheckUpdates"]),
                        "autoApplyUpdates": bool(saved["autoApplyUpdates"]),
                    },
                )
                return

            if path == "/api/clients/sync-skills":
                raw_client = body.get("client")
                client_arg: Any = "configured"
                if raw_client is not None and str(raw_client).strip() != "":
                    client = str(raw_client).strip().lower()
                    if client not in ALL_CLIENT_NAMES:
                        self._send_json(
                            400,
                            {
                                "ok": False,
                                "error": "INVALID_CLIENT",
                                "status": "INVALID_CLIENT",
                                "detail": f"Unknown client '{client}'.",
                                "supportedClients": list(ALL_CLIENT_NAMES),
                            },
                        )
                        return
                    client_arg = [client]
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                try:
                    sync_res = sync_skills(client_arg)
                    if not isinstance(sync_res, dict):
                        sync_res = {"ok": False, "status": "INVALID_RESULT"}
                except Exception as exc:
                    sync_res = {
                        "ok": False,
                        "status": "SKILL_SYNC_FAILED",
                        "detail": str(exc)[:240],
                    }
                ok = bool(sync_res.get("ok", False))
                target = "configured" if client_arg == "configured" else ",".join(client_arg)
                audit.append(
                    "L1",
                    actor,
                    target,
                    "sync_mcp_skills",
                    "SYNCED" if ok else str(sync_res.get("status") or "FAILED"),
                    {"ok": ok},
                )
                try:
                    refreshed = _sanitize_doctor_summary(run_doctor()).get("clients", [])
                except Exception:
                    refreshed = []
                self._send_json(
                    200 if ok else 500,
                    {"ok": ok, "sync": sync_res, "clients": refreshed},
                )
                return

            if path in {"/api/clients/install", "/api/clients/uninstall"}:
                client = str(body.get("client") or "").strip().lower()
                if client not in ALL_CLIENT_NAMES:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "INVALID_CLIENT",
                            "status": "INVALID_CLIENT",
                            "detail": f"Unknown client '{client}'.",
                            "supportedClients": list(ALL_CLIENT_NAMES),
                        },
                    )
                    return
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                is_install = path == "/api/clients/install"
                action = "install_mcp_client" if is_install else "uninstall_mcp_client"
                try:
                    if is_install:
                        if "syncSkill" in body:
                            res = install_clients(
                                [client], sync_skill=bool(body.get("syncSkill", True))
                            )
                        else:
                            res = install_clients([client])
                    else:
                        if "removeSkill" in body:
                            res = uninstall_clients(
                                [client], remove_skill=bool(body.get("removeSkill", True))
                            )
                        else:
                            res = uninstall_clients([client])
                    if not isinstance(res, dict):
                        res = {"ok": False, "status": "INVALID_RESULT"}
                except Exception as exc:
                    res = {"ok": False, "status": "CLIENT_UPDATE_FAILED", "detail": str(exc)[:240]}
                ok = bool(res.get("ok", False))
                client_info = {}
                if isinstance(res.get("clients"), dict):
                    maybe = res["clients"].get(client)
                    if isinstance(maybe, dict):
                        client_info = maybe
                audit_status = str(
                    client_info.get("status")
                    or ("OK" if ok else str(res.get("status") or "FAILED"))
                )
                audit.append("L2", actor, client, action, audit_status, {"ok": ok})
                try:
                    refreshed = _sanitize_doctor_summary(run_doctor()).get("clients", [])
                except Exception:
                    refreshed = []
                status_word = (
                    ("INSTALLED" if ok else "INSTALL_FAILED")
                    if is_install
                    else ("UNINSTALLED" if ok else "UNINSTALL_FAILED")
                )
                self._send_json(
                    200 if ok else 500,
                    {
                        "ok": ok,
                        "status": status_word,
                        "client": client,
                        "result": res,
                        "clients": refreshed,
                    },
                )
                return

            if path == "/api/updates/check":
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                try:
                    res = check_for_updates(sd, ROOT_DIR, __version__, force=True)
                    if not isinstance(res, dict):
                        res = {"ok": False, "status": "CHECK_FAILED", "error": "Invalid updater response."}
                except Exception as exc:
                    res = {"ok": False, "status": "CHECK_FAILED", "error": str(exc)[:240]}
                audit.append(
                    "L0",
                    actor,
                    "updater",
                    "check_updates",
                    str(res.get("status") or ("OK" if res.get("ok") else "CHECK_FAILED")),
                    {
                        "updateAvailable": bool(res.get("updateAvailable")),
                        "latestTag": res.get("latestTag"),
                    },
                )
                self._send_json(200, res)
                return

            if path == "/api/updates/config":
                raw_auto_check = body.get("autoCheckUpdates")
                raw_auto_apply = body.get("autoApplyUpdates")
                if raw_auto_check is not None and not isinstance(raw_auto_check, bool):
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "INVALID_UPDATE_CONFIG",
                            "status": "INVALID_UPDATE_CONFIG",
                            "detail": "autoCheckUpdates must be a boolean.",
                        },
                    )
                    return
                if raw_auto_apply is not None and not isinstance(raw_auto_apply, bool):
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "INVALID_UPDATE_CONFIG",
                            "status": "INVALID_UPDATE_CONFIG",
                            "detail": "autoApplyUpdates must be a boolean.",
                        },
                    )
                    return
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                current = read_ui_settings(sd)
                next_auto_check = (
                    current["autoCheckUpdates"] if raw_auto_check is None else bool(raw_auto_check)
                )
                next_auto_apply = (
                    current["autoApplyUpdates"] if raw_auto_apply is None else bool(raw_auto_apply)
                )
                if raw_auto_apply is True:
                    if has_system_profile():
                        audit.append(
                            "L1",
                            actor,
                            "ui_settings",
                            "update_config",
                            "SYSTEM_PROFILE_LOCKED",
                            {"autoApplyUpdates": True},
                        )
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "status": "SYSTEM_PROFILE_LOCKED",
                                "error": "SYSTEM_PROFILE_LOCKED",
                                "detail": "A system-wide ProgramData policy profile locks self-update.",
                                **current,
                            },
                        )
                        return
                    try:
                        kind = detect_install_kind(ROOT_DIR)
                    except Exception:
                        kind = "mcp_zip"
                    if kind == "git":
                        audit.append(
                            "L1",
                            actor,
                            "ui_settings",
                            "update_config",
                            "GIT_CHECKOUT_PROTECTED",
                            {"autoApplyUpdates": True},
                        )
                        self._send_json(
                            409,
                            {
                                "ok": False,
                                "status": "GIT_CHECKOUT_PROTECTED",
                                "error": "GIT_CHECKOUT_PROTECTED",
                                "detail": "Git checkouts are updated with git pull; auto-apply is disabled.",
                                **current,
                            },
                        )
                        return
                saved = write_ui_settings(
                    sd,
                    auto_check_updates=next_auto_check,
                    auto_apply_updates=next_auto_apply,
                )
                audit.append(
                    "L1",
                    actor,
                    "ui_settings",
                    "update_config",
                    "OK",
                    {
                        "autoCheckUpdates": bool(saved["autoCheckUpdates"]),
                        "autoApplyUpdates": bool(saved["autoApplyUpdates"]),
                    },
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "language": saved["language"],
                        "supportedLanguages": list(SUPPORTED_LANGUAGES),
                        "autoCheckUpdates": bool(saved["autoCheckUpdates"]),
                        "autoApplyUpdates": bool(saved["autoApplyUpdates"]),
                    },
                )
                return

            if path == "/api/updates/apply":
                is_tray = self._has_valid_tray_auth()
                actor = "tray_ui" if is_tray else "control_center_ui"
                if body.get("confirmed") is not True:
                    self._send_json(
                        400,
                        {
                            "ok": False,
                            "error": "CONFIRMATION_REQUIRED",
                            "status": "CONFIRMATION_REQUIRED",
                            "detail": "Set confirmed=true after reviewing the update.",
                        },
                    )
                    return
                if has_system_profile():
                    audit.append(
                        "L2",
                        actor,
                        "updater",
                        "apply_update",
                        "SYSTEM_PROFILE_LOCKED",
                        {"ok": False},
                    )
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "status": "SYSTEM_PROFILE_LOCKED",
                            "error": "SYSTEM_PROFILE_LOCKED",
                            "detail": "A system-wide ProgramData policy profile locks self-update.",
                        },
                    )
                    return
                try:
                    kind = detect_install_kind(ROOT_DIR)
                except Exception:
                    kind = "mcp_zip"
                if kind == "git":
                    audit.append(
                        "L2",
                        actor,
                        "updater",
                        "apply_update",
                        "GIT_CHECKOUT_PROTECTED",
                        {"ok": False},
                    )
                    self._send_json(
                        409,
                        {
                            "ok": False,
                            "status": "GIT_CHECKOUT_PROTECTED",
                            "error": "GIT_CHECKOUT_PROTECTED",
                            "detail": "Git checkouts are updated with git pull; in-place self-update is disabled.",
                        },
                    )
                    return

                version_override = body.get("version")
                try:
                    info = check_for_updates(sd, ROOT_DIR, __version__, force=True)
                    if not isinstance(info, dict):
                        info = {"ok": False, "status": "CHECK_FAILED"}
                except Exception as exc:
                    info = {"ok": False, "status": "CHECK_FAILED", "error": str(exc)[:240]}
                if not info.get("ok"):
                    audit.append(
                        "L2",
                        actor,
                        "updater",
                        "apply_update",
                        str(info.get("status") or "CHECK_FAILED"),
                        {"ok": False},
                    )
                    self._send_json(502, info)
                    return
                ver_norm = str(
                    version_override
                    or info.get("latestVersion")
                    or str(info.get("latestTag") or "").lstrip("vV")
                    or ""
                ).strip().lstrip("vV")
                if not ver_norm:
                    audit.append("L2", actor, "updater", "apply_update", "NO_RELEASE_FOUND", {"ok": False})
                    self._send_json(409, {"ok": False, "status": "NO_RELEASE_FOUND"})
                    return
                staging_payload = sd / "updates" / "staging" / f"v{ver_norm}" / "payload"
                if not staging_payload.is_dir():
                    try:
                        dl = download_and_verify_release(sd, ROOT_DIR, info)
                        if not isinstance(dl, dict):
                            dl = {"ok": False, "status": "DOWNLOAD_FAILED"}
                    except Exception as exc:
                        dl = {"ok": False, "status": "DOWNLOAD_FAILED", "detail": str(exc)[:240]}
                    if not dl.get("ok"):
                        audit.append(
                            "L2",
                            actor,
                            "updater",
                            "apply_update",
                            str(dl.get("status") or "DOWNLOAD_FAILED"),
                            {"ok": False, "version": ver_norm},
                        )
                        status_code = 409 if str(dl.get("status") or "") in {
                            "CHECKSUM_MISMATCH",
                            "CHECKSUM_MISSING",
                            "ZIP_VALIDATION_FAILED",
                            "UNSAFE_DOWNLOAD_URL",
                            "ASSET_NOT_FOUND",
                            "CHECKSUMS_NOT_FOUND",
                            "SIZE_LIMIT_EXCEEDED",
                        } else 502
                        self._send_json(status_code, dl)
                        return
                port_raw = body.get("port")
                try:
                    port_val = int(port_raw) if port_raw is not None else DEFAULT_CONTROL_CENTER_PORT
                except (TypeError, ValueError):
                    port_val = DEFAULT_CONTROL_CENTER_PORT
                try:
                    res = apply_staged_update(
                        sd,
                        ROOT_DIR,
                        ver_norm,
                        dry_run=False,
                        port=port_val,
                    )
                    if not isinstance(res, dict):
                        res = {"ok": False, "status": "APPLY_FAILED"}
                except Exception as exc:
                    res = {"ok": False, "status": "APPLY_FAILED", "detail": str(exc)[:240]}
                audit.append(
                    "L2",
                    actor,
                    "updater",
                    "apply_update",
                    str(res.get("status") or ("OK" if res.get("ok") else "FAILED")),
                    {"ok": bool(res.get("ok")), "version": ver_norm},
                )
                self._send_json(200 if res.get("ok") else 409, res)
                return

            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    try:
        httpd = _ExclusiveThreadingHTTPServer(("127.0.0.1", int(port)), _Handler)
    except OSError:
        httpd = _ExclusiveThreadingHTTPServer(("127.0.0.1", 0), _Handler)

    actual_port = httpd.server_address[1]
    base_url = f"http://127.0.0.1:{actual_port}"
    meta = {
        "ok": True,
        "url": base_url,
        "authUrl": f"{base_url}/auth?token={bootstrap_token}",
        "port": actual_port,
        "pid": os.getpid(),
        "csrfToken": token,
        "bootstrapToken": bootstrap_token,
        "stateDir": str(sd),
        "startedAt": time.time(),
    }
    info_path = sd / CONTROL_CENTER_INFO_FILE
    bootstrap_state["meta"] = meta
    try:
        info_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError as exc:
        log_exception(
            logger,
            "Failed to persist Control Center metadata file",
            exc,
            level=logging.WARNING,
        )
    return httpd, meta


def read_live_control_center(state_dir: Path, timeout_s: float = 0.4) -> Optional[Dict[str, Any]]:
    info_path = Path(state_dir) / CONTROL_CENTER_INFO_FILE
    if not info_path.exists():
        return None
    try:
        meta = json.loads(info_path.read_text(encoding="utf-8-sig"))
        url = str(meta.get("url") or "").rstrip("/")
        if not url.startswith("http://127.0.0.1:"):
            return None
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout_s) as resp:  # noqa: S310 - URL is constrained to http://127.0.0.1:
            if resp.status == 200:
                body = json.loads(resp.read().decode("utf-8"))
                expected_pid = meta.get("pid")
                if expected_pid is not None and body.get("pid") != expected_pid:
                    return None
                return meta
    except Exception:
        return None
    return None


def ensure_control_center_process(
    state_dir: Path,
    root_dir: Path = ROOT_DIR,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    startup_timeout_s: float = 3.0,
) -> Optional[Dict[str, Any]]:
    sd = Path(state_dir)
    live = read_live_control_center(sd)
    if live is not None:
        return live

    env = dict(os.environ)
    env["CM_STATE_DIR"] = str(sd)
    env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    cmd = [sys.executable, "-m", "cm_mcp", "control-center", "--state-dir", str(sd), "--port", str(port), "--no-tray"]
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        subprocess.Popen(
            cmd,
            cwd=str(root_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception:
        return None

    deadline = time.time() + max(0.5, startup_timeout_s)
    while time.time() < deadline:
        live = read_live_control_center(sd, timeout_s=0.25)
        if live is not None:
            return live
        time.sleep(0.08)
    return None


def _start_update_check_thread(state_dir: Path) -> Optional[threading.Thread]:
    """Opt-in background updater check. Does nothing unless autoCheckUpdates is True."""
    try:
        settings = read_ui_settings(state_dir)
    except Exception:
        return None
    if settings.get("autoCheckUpdates") is not True:
        return None

    def _loop() -> None:
        while True:
            try:
                current = read_ui_settings(state_dir)
                if current.get("autoCheckUpdates") is True:
                    try:
                        check_for_updates(
                            Path(state_dir),
                            ROOT_DIR,
                            __version__,
                            force=False,
                            max_age_seconds=86400,
                        )
                    except Exception as exc:  # noqa: BLE001 - background thread must stay alive
                        log_exception(
                            logger,
                            "Background update check failed",
                            exc,
                            level=logging.WARNING,
                        )
            except Exception as exc:  # noqa: BLE001 - background thread must stay alive
                log_exception(
                    logger,
                    "Background update-check loop iteration failed",
                    exc,
                    level=logging.WARNING,
                )
            time.sleep(3600)

    thread = threading.Thread(target=_loop, name="cm-update-checker", daemon=True)
    thread.start()
    return thread


def serve_control_center(
    state_dir: Path,
    port: int = DEFAULT_CONTROL_CENTER_PORT,
    start_tray: bool = False,
) -> int:
    sd = Path(state_dir)
    httpd, meta = create_control_center_server(sd, port=port)
    _start_update_check_thread(sd)
    if sys.stderr is not None:
        try:
            sys.stderr.write(f"[cm_mcp] Control Center listening on {meta['url']}\n")
            sys.stderr.flush()
        except (OSError, ValueError, AttributeError) as exc:
            log_exception(logger, "Failed to write Control Center startup banner", exc)
    if start_tray and not lifecycle.is_tray_disabled():
        tray_exe = lifecycle.get_tray_path(ROOT_DIR)
        if tray_exe.exists():
            cmd = [
                str(tray_exe),
                "--state-dir",
                str(sd),
                "--url",
                str(meta.get("url") or ""),
                "--stay-open",
            ]
            try:
                subprocess.Popen(
                    cmd,
                    cwd=str(ROOT_DIR),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=0x08000000 if os.name == "nt" else 0,  # CREATE_NO_WINDOW
                )
            except (OSError, ValueError) as exc:
                log_exception(
                    logger,
                    "Failed to launch CmTray subprocess",
                    exc,
                    level=logging.WARNING,
                )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.debug("Control Center server interrupted; shutting down cleanly.")
    finally:
        httpd.server_close()
        info_path = sd / CONTROL_CENTER_INFO_FILE
        try:
            if info_path.exists():
                cur = json.loads(info_path.read_text(encoding="utf-8-sig"))
                if cur.get("pid") == os.getpid():
                    info_path.unlink(missing_ok=True)
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            log_exception(logger, "Failed to remove Control Center metadata on shutdown", exc)
    return 0

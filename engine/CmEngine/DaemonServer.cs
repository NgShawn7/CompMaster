using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using CompMaster.Shared;
using Microsoft.Win32.SafeHandles;

namespace CmEngine;

internal static class DaemonServer
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly object s_nonceLock = new();
    private static readonly Dictionary<string, long> s_seenNonces = new(StringComparer.Ordinal);
    private static readonly object s_auditLock = new();
    private static readonly object s_dispatchLock = new();
    private static readonly SemaphoreSlim s_pipeWorkers = new(8, 8);
    private const int PipeMaxLineChars = 8 * 1024 * 1024;
    private const int DefaultPipeIdleTimeoutMs = 120_000;
    private const int PipeInitialBackoffMs = 100;
    private const int PipeMaxBackoffMs = 2000;
    private const int PipeMaxConsecutiveFailures = 20;
    private const int PipeFailureLogIntervalMs = 5000;
    private const int PipeCircuitCooldownMs = 15_000;
    private static string s_lastAuditHash = new('0', 64);
    private static bool s_supervisedByGuard;
    private static CancellationTokenSource? s_shutdownCts;
    private static int s_shutdownRequested;

    private static readonly HashSet<string> L3LaunchTargets = new(StringComparer.OrdinalIgnoreCase)
    {
        "1password", "1password.exe",
        "bitwarden", "bitwarden.exe",
        "keepass", "keepass.exe", "keepassxc", "keepassxc.exe",
        "lastpass", "lastpass.exe",
        "dashlane", "dashlane.exe",
        "keymgr", "keymgr.dll",
        "cmengine", "cmengine.exe",
        "cmguard", "cmguard.exe",
        "cuwatchdog", "cuwatchdog.exe"
    };

    private static readonly Regex ExplorerUnsafeArgRegex = new(
        @"(\.(?:exe|cmd|bat|ps1|vbs|js|jse|wsf|wsh|hta|msi|scr|com|pif|lnk)\b|[&|;<>`]|/(?:e|select|root|separate)\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static bool IsSafeExplorerArgs(string? args)
    {
        string s = (args ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(s))
            return true;
        if (ExplorerUnsafeArgRegex.IsMatch(s))
            return false;
        string cand = s.Trim('"', '\'');
        return Directory.Exists(cand);
    }

    private static bool IsSafeLoopbackHttpUri(string target)
    {
        if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? uri))
            return false;
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return false;
        string host = (uri.Host ?? string.Empty).ToLowerInvariant();
        if (host != "127.0.0.1" && host != "localhost" && host != "::1")
            return false;
        if (!string.IsNullOrEmpty(uri.Query))
            return false;
        return true;
    }

    internal static string NormalizeBrowserLaunchArgs(string target, string? args)
    {
        string rawArgs = args ?? string.Empty;
        string baseName = Path.GetFileName((target ?? string.Empty).Trim().Trim('"', '\'')).ToLowerInvariant();
        if (baseName is not ("chrome" or "chrome.exe" or "msedge" or "msedge.exe"))
            return rawArgs;
        if (rawArgs.Contains("--force-renderer-accessibility", StringComparison.OrdinalIgnoreCase) ||
            rawArgs.Contains("--disable-renderer-accessibility", StringComparison.OrdinalIgnoreCase))
            return rawArgs;
        string trimmed = rawArgs.Trim();
        return string.IsNullOrEmpty(trimmed)
            ? "--force-renderer-accessibility"
            : trimmed + " --force-renderer-accessibility";
    }

    public static LaunchResult ExecuteLaunch(LaunchRequest req)
    {
        var sw = Stopwatch.StartNew();
        if (KeyboardService.IsKillOrPauseActive(req.StateDir, out string kStatus, out string kDetail))
            return new LaunchResult(false, kStatus, 0, kDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string target = (req.Target ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(target))
            return new LaunchResult(false, "INVALID_LAUNCH_TARGET", 0, "Target executable or URI cannot be empty.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string combined = $"{target} {req.Args ?? string.Empty}";
        var profile = PolicyProfile.Current(req.StateDir);
        if (PolicyGuard.IsGuardTarget(combined))
            return new LaunchResult(false, "DENIED_L3", 0, "L3_GUARD_PROTECTED: Cannot launch or tamper with CmGuard.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        string baseName = Path.GetFileName(target.Trim('"', '\''));
        if (L3LaunchTargets.Contains(baseName) || (!profile.EffectiveAllowL3 && PolicyGuard.IsL3SensitiveText(combined)))
            return new LaunchResult(false, "DENIED_L3", 0, $"L3_SENSITIVE_TARGET: Launch of '{target}' is denied.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        // App consent / appRules enforcement (req.Approved never bypasses this gate).
        if (!AppConsentService.ValidateLaunchAccess(req.StateDir, target, out string appStatus, out string appDetail))
            return new LaunchResult(false, appStatus, 0, appDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        bool isSettingsUri = target.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase);
        bool isHttpUri = target.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || target.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        bool isExplorer = baseName.Equals("explorer", StringComparison.OrdinalIgnoreCase) || baseName.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

        if (!profile.EffectiveAllowL2 && !req.Approved)
        {
            if (isHttpUri && !IsSafeLoopbackHttpUri(target))
            {
                return new LaunchResult(false, "HALTED_L2_CONFIRM_REQUIRED", 0,
                    $"L2_LAUNCH_EXTERNAL_URI: Launching external or parameterized URL '{target}' in strict mode requires explicit approval.",
                    Math.Round(sw.Elapsed.TotalMilliseconds, 2));
            }
            if (isExplorer && !IsSafeExplorerArgs(req.Args))
            {
                return new LaunchResult(false, "HALTED_L2_CONFIRM_REQUIRED", 0,
                    "L2_LAUNCH_EXPLORER_ARGS: Launching explorer.exe with non-directory arguments requires explicit approval.",
                    Math.Round(sw.Elapsed.TotalMilliseconds, 2));
            }
            if (!PolicyGuard.SafeGuiLaunchTargets.Contains(baseName) && !isSettingsUri && !isHttpUri)
            {
                return new LaunchResult(false, "HALTED_L2_CONFIRM_REQUIRED", 0,
                    $"L2_LAUNCH_CONFIRM: Launching '{target}' outside the safe GUI allowlist in strict mode requires explicit approval.",
                    Math.Round(sw.Elapsed.TotalMilliseconds, 2));
            }
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = target,
                Arguments = NormalizeBrowserLaunchArgs(target, req.Args),
                UseShellExecute = true
            };
            if (!string.IsNullOrWhiteSpace(req.WorkingDir))
                psi.WorkingDirectory = req.WorkingDir;
            using var proc = Process.Start(psi);
            int pid = 0;
            try { if (proc != null) pid = proc.Id; } catch { }
            return new LaunchResult(true, "LAUNCHED", pid, $"Launched '{target}'.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
        catch (Exception ex)
        {
            return new LaunchResult(false, "LAUNCH_FAILED", 0, ex.Message, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
    }

    private static bool IsKillSwitchActive(string stateDir)
    {
        return File.Exists(Path.Combine(stateDir, "KILL_SWITCH"));
    }

    private static string ComputeHmac(byte[] key, string message)
    {
        using var hmac = new HMACSHA256(key);
        byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
        return Convert.ToHexString(sig).ToLowerInvariant();
    }

    private static string ComputeSha256Hex(string input)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static void AppendDaemonAudit(string stateDir, string command, string status, string detail)
    {
        try
        {
            Directory.CreateDirectory(stateDir);
            string auditPath = Path.Combine(stateDir, "daemon_audit.jsonl");
            lock (s_auditLock)
            {
                if (s_lastAuditHash == new string('0', 64) && File.Exists(auditPath))
                {
                    string? lastLine = File.ReadLines(auditPath, Encoding.UTF8).LastOrDefault(l => !string.IsNullOrWhiteSpace(l));
                    if (!string.IsNullOrWhiteSpace(lastLine))
                    {
                        using var doc = JsonDocument.Parse(lastLine);
                        if (doc.RootElement.TryGetProperty("hash", out var hProp) && hProp.GetString() is string prev)
                            s_lastAuditHash = prev;
                    }
                }
                long tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                string canonical = $"{s_lastAuditHash}|{tsMs}|{command}|{status}|{detail}";
                string entryHash = ComputeSha256Hex(canonical);
                string line = JsonSerializer.Serialize(new
                {
                    tsMs,
                    command,
                    status,
                    detail,
                    prevHash = s_lastAuditHash,
                    hash = entryHash
                }, JsonOpts);
                File.AppendAllText(auditPath, line + "\n", Utf8NoBom);
                s_lastAuditHash = entryHash;
            }
        }
        catch
        {
            // Do not crash daemon loop on transient audit IO failures.
        }
    }

    private static byte[] EnsureSessionKey(string stateDir)
    {
        Directory.CreateDirectory(stateDir);
        string keyPath = Path.Combine(stateDir, "session.key");
        if (File.Exists(keyPath))
        {
            string hex = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
            if (hex.Length >= 32)
                return Convert.FromHexString(hex);
        }
        byte[] key = RandomNumberGenerator.GetBytes(32);
        File.WriteAllText(keyPath, Convert.ToHexString(key).ToLowerInvariant(), Utf8NoBom);
        return key;
    }

    private static bool ValidateEnvelope(byte[] key, IpcEnvelope? env, out string errorCode)
    {
        if (env == null ||
            string.IsNullOrWhiteSpace(env.Id) ||
            string.IsNullOrWhiteSpace(env.Command) ||
            env.PayloadJson == null ||
            string.IsNullOrWhiteSpace(env.Nonce) ||
            string.IsNullOrWhiteSpace(env.Hmac))
        {
            errorCode = "HMAC_VERIFICATION_FAILED";
            return false;
        }

        if (!env.TsMs.HasValue)
        {
            errorCode = "MISSING_TIMESTAMP";
            return false;
        }

        string canonical = $"{env.Id}|{env.Command}|{env.PayloadJson}|{env.Nonce}|{env.TsMs.Value}";
        string expected = ComputeHmac(key, canonical);
        byte[] expectedBytes = Encoding.UTF8.GetBytes(expected);
        byte[] actualBytes = Encoding.UTF8.GetBytes(env.Hmac.Trim().ToLowerInvariant());
        if (expectedBytes.Length != actualBytes.Length || !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            errorCode = "HMAC_VERIFICATION_FAILED";
            return false;
        }

        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (Math.Abs(nowMs - env.TsMs.Value) > 30_000)
        {
            errorCode = "STALE_TIMESTAMP";
            return false;
        }

        lock (s_nonceLock)
        {
            if (s_seenNonces.Count > 4096)
            {
                var expired = s_seenNonces.Where(kv => nowMs - kv.Value > 120_000).Select(kv => kv.Key).ToList();
                foreach (string k in expired)
                    s_seenNonces.Remove(k);
                if (s_seenNonces.Count > 4096)
                {
                    foreach (string k in s_seenNonces.OrderBy(kv => kv.Value).Take(s_seenNonces.Count - 2048).Select(kv => kv.Key).ToList())
                        s_seenNonces.Remove(k);
                }
            }

            string idNonceKey = $"{env.Id}:{env.Nonce}";
            if (s_seenNonces.ContainsKey(env.Nonce) || s_seenNonces.ContainsKey(idNonceKey))
            {
                errorCode = "REPLAY_DETECTED";
                return false;
            }
            s_seenNonces[env.Nonce] = nowMs;
            s_seenNonces[idNonceKey] = nowMs;
        }

        errorCode = "OK";
        return true;
    }

    private static IpcResponse Dispatch(IpcEnvelope env, string stateDir)
    {
        try
        {
            switch (env.Command)
            {
                case "ping":
                {
                    int myRid = Win32Native.GetCurrentIntegrityRid();
                    var profile = PolicyProfile.Current(stateDir);
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(new
                    {
                        ok = true,
                        pid = Environment.ProcessId,
                        integrityLevel = Win32Native.IntegrityRidToName(myRid),
                        isElevated = myRid >= 0x3000,
                        policyProfile = profile.Mode,
                        supervisedByGuard = s_supervisedByGuard
                    }, JsonOpts));
                }

                case "list-windows":
                {
                    bool includeShell = false;
                    if (!string.IsNullOrWhiteSpace(env.PayloadJson))
                    {
                        using var doc = JsonDocument.Parse(env.PayloadJson);
                        includeShell = doc.RootElement.TryGetProperty("includeShell", out var incProp) && incProp.GetBoolean();
                    }
                    var wins = PipSessionService.FilterWindows(stateDir, UiaService.ListTopWindows(includeShell));
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(wins, JsonOpts));
                }

                case "snapshot":
                {
                    using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(env.PayloadJson) ? "{}" : env.PayloadJson);
                    string? hwnd = doc.RootElement.TryGetProperty("hwnd", out var hProp) ? hProp.GetString() : null;
                    string? app = doc.RootElement.TryGetProperty("app", out var aProp) ? aProp.GetString() : null;
                    string scope = doc.RootElement.TryGetProperty("scope", out var sProp) ? (sProp.GetString() ?? "content") : "content";
                    bool uncached = doc.RootElement.TryGetProperty("uncached", out var uProp) && uProp.GetBoolean();
                    bool profile = doc.RootElement.TryGetProperty("profile", out var pProp) && pProp.ValueKind == JsonValueKind.True;
                    var el = UiaService.ResolveWindow(hwnd, app);
                    if (el == null)
                        return new IpcResponse(env.Id, false, "{}", "No matching visible window found.");
                    var winCheck = UiaService.BuildWindowDto(el);
                    if (!PipSessionService.ValidateWindowAccess(stateDir, UiaService.ParseHwnd(winCheck.Hwnd), winCheck.Pid, out string pipStatus, out string pipDetail))
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = pipStatus, error = pipDetail }, JsonOpts), pipDetail);
                    if (!AppConsentService.ValidateWindowAccess(stateDir, UiaService.ParseHwnd(winCheck.Hwnd), winCheck.Pid, "snapshot", out string snapAppStatus, out string snapAppDetail, out _))
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = snapAppStatus, error = snapAppDetail, effect = "refused", verifiedBy = "none", escalation = new { recommended = "none", reason = snapAppDetail } }, JsonOpts), snapAppDetail);
                    var snap = uncached ? UiaService.ScanWindowUncached(el, 250) : UiaService.ScanWindowCached(el, 250, scope, profile);
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(snap, JsonOpts));
                }

                case "act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.", null, null, "refused", "none", new EscalationHintDto("none", "KILL_SWITCH is active."));
                        AppendDaemonAudit(stateDir, "act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<ActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid ActionRequest payload.");
                    // Unconditionally enforce the daemon's own stateDir so requests cannot spoof it.
                    var reqWithState = req with { StateDir = stateDir };
                    var res = UiaService.ExecuteAtomic(reqWithState);
                    AppendDaemonAudit(stateDir, "act", res.Status, $"{req.Hwnd}:{req.Action}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "key_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.", null, null, "refused", "none", new EscalationHintDto("none", "KILL_SWITCH is active."));
                        AppendDaemonAudit(stateDir, "key_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<KeyActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid KeyActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = KeyboardService.ExecuteKeyAction(reqWithState);
                    AppendDaemonAudit(stateDir, "key_act", res.Status, $"{req.Hwnd}:{req.Mode}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "mouse_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.", null, null, "refused", "none", new EscalationHintDto("none", "KILL_SWITCH is active."));
                        AppendDaemonAudit(stateDir, "mouse_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<MouseActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid MouseActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = MouseService.ExecuteMouseAction(reqWithState);
                    AppendDaemonAudit(stateDir, "mouse_act", res.Status, $"{req.Action}:({req.X},{req.Y}):{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "launch":
                {
                    var req = JsonSerializer.Deserialize<LaunchRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid LaunchRequest payload.");
                    var res = ExecuteLaunch(req with { StateDir = stateDir });
                    AppendDaemonAudit(stateDir, "launch", res.Status, $"{req.Target}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "wait_for":
                {
                    using var doc = JsonDocument.Parse(env.PayloadJson);
                    string hwndHex = doc.RootElement.GetProperty("hwnd").GetString() ?? "";
                    var pred = JsonSerializer.Deserialize<WaitForPredicate>(doc.RootElement.GetProperty("predicate").GetRawText(), JsonOpts)
                        ?? new WaitForPredicate();
                    var res = UiaService.WaitForCondition(UiaService.ParseHwnd(hwndHex), pred);
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "capture":
                case "vision_scan":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedCap = new CaptureResultDto(false, "KILLED_BY_USER", null, "None", false, 0, 0, null, "", new List<DetectedBoxDto>(), 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, env.Command, killedCap.Status, killedCap.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedCap, JsonOpts), killedCap.Detail);
                    }
                    var req = string.IsNullOrWhiteSpace(env.PayloadJson)
                        ? new CaptureRequest()
                        : (JsonSerializer.Deserialize<CaptureRequest>(env.PayloadJson, JsonOpts) ?? new CaptureRequest());
                    var reqWithState = env.Command == "vision_scan"
                        ? req with { StateDir = stateDir, IncludeOcr = true }
                        : req with { StateDir = stateDir };
                    var capWinEl = UiaService.ResolveWindow(reqWithState.Hwnd, reqWithState.App);
                    if (capWinEl != null)
                    {
                        var capWinDto = UiaService.BuildWindowDto(capWinEl);
                        IntPtr capHwnd = UiaService.ParseHwnd(capWinDto.Hwnd);
                        if (!PipSessionService.ValidateWindowAccess(stateDir, capHwnd, capWinDto.Pid, out string capPipStatus, out string capPipDetail))
                            return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = capPipStatus, error = capPipDetail }, JsonOpts), capPipDetail);
                        if (!AppConsentService.ValidateWindowAccess(stateDir, capHwnd, capWinDto.Pid, env.Command, out string capAppStatus, out string capAppDetail, out _))
                            return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = capAppStatus, error = capAppDetail, effect = "refused", verifiedBy = "none", escalation = new { recommended = "none", reason = capAppDetail } }, JsonOpts), capAppDetail);
                    }
                    var capRes = CaptureService.CaptureWindow(reqWithState);
                    AppendDaemonAudit(stateDir, env.Command, capRes.Status, $"{capRes.Window?.Hwnd ?? req.Hwnd ?? ""}:{capRes.CaptureBackend}:{capRes.Detail ?? ""}");
                    return new IpcResponse(env.Id, capRes.Ok, JsonSerializer.Serialize(capRes, JsonOpts), capRes.Detail);
                }

                case "vision_act":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ActionResult(false, "KILLED_BY_USER", "", "", 0.0, "KILL_SWITCH is active.", null, null, "refused", "none", new EscalationHintDto("none", "KILL_SWITCH is active."));
                        AppendDaemonAudit(stateDir, "vision_act", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<VisionActionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid VisionActionRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = CaptureService.ExecuteVisionAtomic(reqWithState);
                    AppendDaemonAudit(stateDir, "vision_act", res.Status, $"{req.Hwnd}:{req.Action}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "replay_step":
                {
                    if (IsKillSwitchActive(stateDir))
                    {
                        var killedRes = new ReplayStepResult(false, "KILLED_BY_USER", "none", false, 0.0, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "replay_step", killedRes.Status, killedRes.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedRes, JsonOpts), killedRes.Detail);
                    }
                    var req = JsonSerializer.Deserialize<ReplayStepRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid ReplayStepRequest payload.");
                    var reqWithState = req with { StateDir = stateDir };
                    var res = SkillReplayService.ExecuteReplayStep(reqWithState);
                    AppendDaemonAudit(stateDir, "replay_step", res.Status, $"{req.Hwnd}:{req.Action}:{req.Locator.AutomationId}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "verify_postcondition":
                {
                    var req = JsonSerializer.Deserialize<VerifyPostconditionRequest>(env.PayloadJson, JsonOpts);
                    if (req == null || req.Postcondition == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid VerifyPostconditionRequest payload.");
                    var (passed, detail) = SkillReplayService.VerifyPostcondition(UiaService.ParseHwnd(req.Hwnd), req.Postcondition, req.PreHash);
                    string payloadOut = JsonSerializer.Serialize(new { ok = passed, status = passed ? "OK" : "POSTCONDITION_FAILED", postconditionPassed = passed, detail }, JsonOpts);
                    return new IpcResponse(env.Id, passed, payloadOut, passed ? null : detail);
                }

                case "pip":
                {
                    var req = JsonSerializer.Deserialize<PipCommandRequest>(env.PayloadJson, JsonOpts);
                    if (req == null)
                        return new IpcResponse(env.Id, false, "{}", "Invalid PipCommandRequest payload.");
                    string act = (req.Action ?? string.Empty).Trim().ToLowerInvariant();
                    if (IsKillSwitchActive(stateDir) && act is "start" or "attach" or "launch")
                    {
                        var killedPip = new PipCommandResult(false, "KILLED_BY_USER", null, "KILL_SWITCH is active.");
                        AppendDaemonAudit(stateDir, "pip", killedPip.Status, killedPip.Detail ?? "");
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(killedPip, JsonOpts), killedPip.Detail);
                    }
                    var res = PipSessionService.ExecuteCommand(req with { StateDir = stateDir });
                    AppendDaemonAudit(stateDir, $"pip:{act}", res.Status, res.Detail ?? "");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Detail);
                }

                case "shutdown":
                {
                    Interlocked.Exchange(ref s_shutdownRequested, 1);
                    var cts = s_shutdownCts;
                    try { cts?.Cancel(); } catch { }
                    AppendDaemonAudit(stateDir, "shutdown", "SHUTTING_DOWN", "IPC shutdown requested");
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(new { ok = true, status = "SHUTTING_DOWN" }, JsonOpts));
                }

                case "app_identity":
                {
                    using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(env.PayloadJson) ? "{}" : env.PayloadJson);
                    string? hwnd = doc.RootElement.TryGetProperty("hwnd", out var hProp) ? hProp.GetString() : null;
                    int pid = 0;
                    if (doc.RootElement.TryGetProperty("pid", out var pidProp) && pidProp.ValueKind == JsonValueKind.Number && pidProp.TryGetInt32(out int parsedPid))
                        pid = parsedPid;
                    string? exe = doc.RootElement.TryGetProperty("exe", out var eProp) ? eProp.GetString() : null;
                    if (string.IsNullOrWhiteSpace(exe) && doc.RootElement.TryGetProperty("exePath", out var epProp))
                        exe = epProp.GetString();
                    IntPtr ih = IntPtr.Zero;
                    if (!string.IsNullOrWhiteSpace(hwnd))
                    {
                        try { ih = UiaService.ParseHwnd(hwnd); } catch { ih = IntPtr.Zero; }
                    }
                    AppIdentityDto? ident = null;
                    if (ih != IntPtr.Zero)
                        ident = AppIdentityService.ResolveForWindow(ih);
                    else if (pid > 0)
                        ident = AppIdentityService.ResolveForPid(pid);
                    else if (!string.IsNullOrWhiteSpace(exe))
                        ident = AppIdentityService.ResolveForExePath(exe!);
                    if (ident == null)
                    {
                        const string unavailable = "Unable to resolve app identity.";
                        return new IpcResponse(env.Id, false, JsonSerializer.Serialize(new { ok = false, status = "APP_IDENTITY_UNAVAILABLE", error = unavailable }, JsonOpts), unavailable);
                    }
                    return new IpcResponse(env.Id, true, JsonSerializer.Serialize(new { ok = true, status = "OK", identity = ident }, JsonOpts));
                }

                case "app_consent_list":
                {
                    var res = AppConsentService.ListState(stateDir);
                    AppendDaemonAudit(stateDir, "app_consent_list", res.Status, res.Detail ?? "");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Ok ? null : res.Detail);
                }

                case "app_consent_decide":
                {
                    var req = string.IsNullOrWhiteSpace(env.PayloadJson)
                        ? new AppConsentDecideRequest()
                        : (JsonSerializer.Deserialize<AppConsentDecideRequest>(env.PayloadJson, JsonOpts) ?? new AppConsentDecideRequest());
                    IntPtr dh = IntPtr.Zero;
                    if (!string.IsNullOrWhiteSpace(req.Hwnd))
                    {
                        try { dh = UiaService.ParseHwnd(req.Hwnd); } catch { dh = IntPtr.Zero; }
                    }
                    string? exePath = !string.IsNullOrWhiteSpace(req.ExePath) ? req.ExePath : req.Exe;
                    var res = AppConsentService.DecideConsent(stateDir, req.RequestId, dh, req.Pid, exePath, req.Decision, req.Scope, req.GrantedBy);
                    AppendDaemonAudit(stateDir, "app_consent_decide", res.Status, $"{req.RequestId}:{req.Decision}:{req.Scope}:{res.Detail ?? ""}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Ok ? null : res.Detail);
                }

                case "app_consent_revoke":
                {
                    var req = string.IsNullOrWhiteSpace(env.PayloadJson)
                        ? new AppConsentRevokeRequest()
                        : (JsonSerializer.Deserialize<AppConsentRevokeRequest>(env.PayloadJson, JsonOpts) ?? new AppConsentRevokeRequest());
                    var res = AppConsentService.RevokeConsent(stateDir, req.GrantId, req.Exe, req.Aumid, req.Publisher, req.AllSession, req.ClearPending);
                    AppendDaemonAudit(stateDir, "app_consent_revoke", res.Status, $"{req.GrantId}:{req.Exe}:removed={res.RemovedCount}");
                    return new IpcResponse(env.Id, res.Ok, JsonSerializer.Serialize(res, JsonOpts), res.Ok ? null : res.Detail);
                }

                default:
                    return new IpcResponse(env.Id, false, "{}", $"Unknown command: {env.Command}");
            }
        }
        catch (Exception ex)
        {
            return new IpcResponse(env.Id, false, "{}", ex.Message);
        }
    }

    private static void StartStandaloneOneWayKillHotkey(string stateDir, CancellationToken token)
    {
        var t = new Thread(() =>
        {
            bool registered = Win32Native.RegisterHotKey(IntPtr.Zero, 1, Win32Native.MOD_WIN | Win32Native.MOD_ALT, Win32Native.VK_K);
            try
            {
                while (!token.IsCancellationRequested)
                {
                    if (registered && Win32Native.PeekMessage(out var msg, IntPtr.Zero, Win32Native.WM_HOTKEY, Win32Native.WM_HOTKEY, 1))
                    {
                        if (msg.message == Win32Native.WM_HOTKEY)
                        {
                            // One-Way Latch only: repeated presses NEVER toggle back off.
                            string killPath = Path.Combine(stateDir, "KILL_SWITCH");
                            string payload = JsonSerializer.Serialize(new
                            {
                                source = "daemon_hotkey",
                                reason = "HOTKEY_WIN_ALT_K",
                                timestampUtc = DateTime.UtcNow.ToString("O")
                            }, JsonOpts);
                            File.WriteAllText(killPath, payload, Utf8NoBom);
                            AppendDaemonAudit(stateDir, "kill_hotkey", "KILL_SWITCH_ACTIVE", "Win+Alt+K one-way latched");
                            Console.Error.WriteLine("[CmEngine] Standalone One-Way Kill-Switch Win+Alt+K triggered!");
                        }
                    }
                    Thread.Sleep(50);
                }
            }
            finally
            {
                if (registered)
                    Win32Native.UnregisterHotKey(IntPtr.Zero, 1);
            }
        })
        {
            IsBackground = true
        };
        t.Start();
    }

    private static IpcResponse ProcessValidatedEnvelope(byte[] key, string stateDir, IpcEnvelope? env, string fallbackId)
    {
        if (!ValidateEnvelope(key, env, out string errCode))
        {
            AppendDaemonAudit(stateDir, env?.Command ?? "unknown", errCode, fallbackId);
            return new IpcResponse(env?.Id ?? fallbackId, false, "{}", errCode);
        }
        return Dispatch(env!, stateDir);
    }

    private static void StartNamedPipeLoop(string pipeName, byte[] key, string stateDir, IntPtr initialPipe, CancellationToken token)
    {
        string fullPipePath = $@"\\.\pipe\{pipeName}";
        var t = new Thread(() =>
        {
            IntPtr nextHandle = initialPipe;
            int consecutiveFailures = 0;
            int nextBackoffMs = PipeInitialBackoffMs;
            long lastFailureLogTickMs = 0;

            // Returns true when the listener should continue after waiting out the backoff.
            bool RegisterFailure(string kind, string detail)
            {
                consecutiveFailures++;
                if (consecutiveFailures >= PipeMaxConsecutiveFailures)
                {
                    Console.Error.WriteLine(
                        $"[ERROR] DAEMON_PIPE_CIRCUIT_OPEN: {consecutiveFailures} consecutive failures; " +
                        $"cooling down {PipeCircuitCooldownMs}ms before retrying. last={kind}: {detail}");
                    consecutiveFailures = 0;
                    nextBackoffMs = PipeInitialBackoffMs;
                    return !token.WaitHandle.WaitOne(PipeCircuitCooldownMs);
                }
                long nowMs = Environment.TickCount64;
                if (consecutiveFailures == 1 || nowMs - lastFailureLogTickMs >= PipeFailureLogIntervalMs)
                {
                    lastFailureLogTickMs = nowMs;
                    Console.Error.WriteLine(
                        $"[WARN] DAEMON_PIPE_FAILURE: consecutive={consecutiveFailures} " +
                        $"backoffMs={nextBackoffMs} {kind}: {detail}");
                }
                int delayMs = nextBackoffMs;
                nextBackoffMs = Math.Min(nextBackoffMs * 2, PipeMaxBackoffMs);
                return !token.WaitHandle.WaitOne(delayMs);
            }

            while (!token.IsCancellationRequested)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    IntPtr hPipe = nextHandle;
                    nextHandle = Win32Native.INVALID_HANDLE_VALUE;
                    if (hPipe == Win32Native.INVALID_HANDLE_VALUE)
                    {
                        // Never fall back to a default-ACL NamedPipeServerStream: fail closed.
                        hPipe = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out string? pipeDiag, out int pipeErr, firstInstance: false);
                        if (hPipe == Win32Native.INVALID_HANDLE_VALUE)
                        {
                            int win32Err = pipeErr != 0 ? pipeErr : Marshal.GetLastWin32Error();
                            string detail = $"CreateLowIntegrityNamedPipeHandle failed win32={win32Err} diag={pipeDiag ?? "n/a"}";
                            if (!RegisterFailure("PIPE_CREATE_FAILED", detail))
                                break;
                            continue;
                        }
                    }

                    var safeHandle = new SafePipeHandle(hPipe, ownsHandle: true);
                    server = new NamedPipeServerStream(PipeDirection.InOut, isAsync: false, isConnected: false, safeHandle);

                    server.WaitForConnection();
                    // A successful connection resets consecutive failures and exponential backoff.
                    consecutiveFailures = 0;
                    nextBackoffMs = PipeInitialBackoffMs;

                    // Pre-create next listening handle before closing this connection so clients do not hit ERROR_FILE_NOT_FOUND.
                    nextHandle = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out string? nextPipeDiag, out int nextPipeErr, firstInstance: false);
                    if (nextHandle == Win32Native.INVALID_HANDLE_VALUE)
                    {
                        int nextErr = nextPipeErr != 0 ? nextPipeErr : Marshal.GetLastWin32Error();
                        Console.Error.WriteLine(
                            $"[WARN] DAEMON_PIPE_NEXT_HANDLE_FAILED: win32={nextErr} diag={nextPipeDiag ?? "n/a"}");
                    }

                    if (!s_pipeWorkers.Wait(0))
                    {
                        // Too many live clients: close so callers retry or use the file queue.
                        server.Dispose();
                        server = null;
                        continue;
                    }
                    var connected = server;
                    server = null;
                    try
                    {
                        ThreadPool.QueueUserWorkItem(_ => HandlePipeConnection(connected, key, stateDir));
                    }
                    catch (Exception ex)
                    {
                        connected.Dispose();
                        s_pipeWorkers.Release();
                        if (!token.IsCancellationRequested)
                        {
                            Console.Error.WriteLine(
                                $"[WARN] DAEMON_PIPE_QUEUE_FAILED: {ex.GetType().Name}: {ex.Message}");
                        }
                    }
                }
                catch (Exception ex)
                {
                    if (token.IsCancellationRequested)
                        break;
                    string detail = $"{ex.GetType().Name}: {ex.Message}";
                    if (!RegisterFailure("PIPE_EXCEPTION", detail))
                        break;
                }
                finally
                {
                    server?.Dispose();
                }
            }
            if (nextHandle != Win32Native.INVALID_HANDLE_VALUE)
                Win32Native.CloseHandle(nextHandle);
        })
        {
            IsBackground = true
        };
        t.Start();
    }

    private static string? ReadLineLimited(StreamReader reader, int maxChars)
    {
        var sb = new StringBuilder();
        while (true)
        {
            int ch = reader.Read();
            if (ch < 0)
                return sb.Length > 0 ? sb.ToString() : null;
            if (ch == '\n')
                return sb.ToString();
            if (ch == '\r')
                continue;
            if (sb.Length >= maxChars)
                throw new InvalidDataException("PIPE_LINE_TOO_LONG");
            sb.Append((char)ch);
        }
    }

    private static void HandlePipeConnection(NamedPipeServerStream server, byte[] key, string stateDir)
    {
        IntPtr pipeThreadHandle = IntPtr.Zero;
        int idleTimeoutMs = DefaultPipeIdleTimeoutMs;
        if (int.TryParse(CmEnv.GetEnv("CM_PIPE_IDLE_TIMEOUT_MS", "CU_PIPE_IDLE_TIMEOUT_MS"), out int parsedIdle) &&
            parsedIdle >= 100 && parsedIdle <= 3_600_000)
        {
            idleTimeoutMs = parsedIdle;
        }
        object cancelLock = new();
        bool closed = false;
        bool processing = false;
        System.Threading.Timer? idleTimer = null;
        try
        {
            pipeThreadHandle = Win32Native.OpenThread(
                Win32Native.THREAD_TERMINATE,
                false,
                Win32Native.GetCurrentThreadId());
            using var reader = new StreamReader(server, Utf8NoBom, detectEncodingFromByteOrderMarks: false, bufferSize: 65536, leaveOpen: true);
            using var writer = new StreamWriter(server, Utf8NoBom, bufferSize: 65536, leaveOpen: true) { AutoFlush = true };
            idleTimer = new System.Threading.Timer(_ =>
            {
                lock (cancelLock)
                {
                    if (closed || processing)
                        return;
                    try
                    {
                        // A synchronous handle blocks ReadFile; CancelSynchronousIo
                        // wakes the worker thread so it can exit and free its slot.
                        if (pipeThreadHandle != IntPtr.Zero)
                            Win32Native.CancelSynchronousIo(pipeThreadHandle);
                        Win32Native.CancelIoEx(server.SafePipeHandle.DangerousGetHandle(), IntPtr.Zero);
                    }
                    catch { }
                    try { server.Dispose(); } catch { }
                }
            }, null, Timeout.Infinite, Timeout.Infinite);

            while (true)
            {
                idleTimer.Change(idleTimeoutMs, Timeout.Infinite);
                string? line;
                try
                {
                    line = ReadLineLimited(reader, PipeMaxLineChars);
                }
                catch (InvalidDataException ex)
                {
                    try
                    {
                        var err = new IpcResponse("", false, "{}", ex.Message);
                        writer.WriteLine(JsonSerializer.Serialize(err, JsonOpts));
                    }
                    catch { }
                    break;
                }
                // Disarm before command processing; a racing timer callback must
                // never cancel UIA/COM I/O on this worker thread.
                lock (cancelLock)
                {
                    processing = true;
                    try { idleTimer.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
                }
                if (line == null)
                    break;
                if (string.IsNullOrWhiteSpace(line))
                {
                    lock (cancelLock)
                    {
                        processing = false;
                    }
                    continue;
                }

                IpcResponse resp;
                try
                {
                    var env = JsonSerializer.Deserialize<IpcEnvelope>(line, JsonOpts);
                    lock (s_dispatchLock)
                        resp = ProcessValidatedEnvelope(key, stateDir, env, "");
                }
                catch (Exception ex)
                {
                    resp = new IpcResponse("", false, "{}", ex.Message);
                }
                try
                {
                    writer.WriteLine(JsonSerializer.Serialize(resp, JsonOpts));
                    writer.Flush();
                }
                catch
                {
                    break;
                }
                lock (cancelLock)
                {
                    processing = false;
                }
            }
        }
        catch
        {
            // Client disconnected, timed out, or the pipe was closed.
        }
        finally
        {
            try { idleTimer?.Dispose(); } catch { }
            lock (cancelLock)
            {
                closed = true;
            }
            try { server.Dispose(); } catch { }
            if (pipeThreadHandle != IntPtr.Zero)
            {
                try { Win32Native.CloseHandle(pipeThreadHandle); } catch { }
            }
            s_pipeWorkers.Release();
        }
    }

    private static void TryRefreshHeartbeat(string heartbeatPath, ref long lastHeartbeatMs)
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (nowMs - lastHeartbeatMs >= 900)
        {
            string hbTmp = heartbeatPath + ".tmp";
            File.WriteAllText(hbTmp, nowMs.ToString(CultureInfo.InvariantCulture), Utf8NoBom);
            File.Move(hbTmp, heartbeatPath, overwrite: true);
            lastHeartbeatMs = nowMs;
        }
    }

    public static int Run(string stateDir, bool supervisedByGuard = false)
    {
        s_supervisedByGuard = supervisedByGuard;
        byte[] key = EnsureSessionKey(stateDir);
        string reqDir = Path.Combine(stateDir, "ipc", "requests");
        string respDir = Path.Combine(stateDir, "ipc", "responses");
        Directory.CreateDirectory(reqDir);
        Directory.CreateDirectory(respDir);

        string fullStateDir = Path.GetFullPath(stateDir).TrimEnd('\\', '/').ToLowerInvariant();
        string pipeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fullStateDir)))[..8].ToLowerInvariant();
        string pipeName = $"cm_daemon_{Environment.UserName}_{pipeHash}";
        string fullPipePath = $@"\\.\pipe\{pipeName}";
        IntPtr initialPipe = Win32Native.CreateLowIntegrityNamedPipeHandle(fullPipePath, out string? pipeDiag, out int pipeErr, firstInstance: true);
        if (initialPipe == Win32Native.INVALID_HANDLE_VALUE && pipeErr == 5)
        {
            Console.Error.WriteLine($"PIPE_SQUATTING_DETECTED: {pipeDiag}");
            return 4;
        }

        File.WriteAllText(Path.Combine(stateDir, "daemon.pid"), Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        string heartbeatPath = Path.Combine(stateDir, "daemon.heartbeat");
        File.WriteAllText(heartbeatPath, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture), Utf8NoBom);

        using var cts = new CancellationTokenSource();
        s_shutdownCts = cts;
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        if (!supervisedByGuard)
        {
            StartStandaloneOneWayKillHotkey(stateDir, cts.Token);
        }
        StartNamedPipeLoop(pipeName, key, stateDir, initialPipe, cts.Token);
        OcrWorkerService.WarmUpAsync();

        Console.WriteLine(JsonSerializer.Serialize(new
        {
            status = "DAEMON_READY",
            pid = Environment.ProcessId,
            pipe = fullPipePath,
            ipcQueue = reqDir,
            supervisedByGuard,
            killHotkey = supervisedByGuard ? "ManagedByGuard" : "Win+Alt+K"
        }, JsonOpts));

        long lastHeartbeatMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        try
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    TryRefreshHeartbeat(heartbeatPath, ref lastHeartbeatMs);

                    var files = Directory.GetFiles(reqDir, "*.json").OrderBy(f => f, StringComparer.Ordinal).ToArray();
                    foreach (var file in files)
                    {
                        if (cts.IsCancellationRequested)
                            break;
                        TryRefreshHeartbeat(heartbeatPath, ref lastHeartbeatMs);
                        string raw;
                        try
                        {
                            raw = File.ReadAllText(file, Encoding.UTF8);
                            File.Delete(file);
                        }
                        catch
                        {
                            continue;
                        }

                        var env = JsonSerializer.Deserialize<IpcEnvelope>(raw, JsonOpts);
                        IpcResponse resp;
                        lock (s_dispatchLock)
                            resp = ProcessValidatedEnvelope(key, stateDir, env, Path.GetFileNameWithoutExtension(file));

                        string outPath = Path.Combine(respDir, $"{resp.Id}.json");
                        string tmpPath = outPath + ".tmp";
                        File.WriteAllText(tmpPath, JsonSerializer.Serialize(resp, JsonOpts), Utf8NoBom);
                        File.Move(tmpPath, outPath, overwrite: true);
                    }
                }
                catch
                {
                    // Keep daemon alive across transient IO errors.
                }
                Thread.Sleep(25);
            }
        }
        finally
        {
            if (ReferenceEquals(s_shutdownCts, cts))
                s_shutdownCts = null;
            if (Interlocked.Exchange(ref s_shutdownRequested, 0) != 0)
                Thread.Sleep(150);
            OcrWorkerService.Shutdown();
        }

        return 0;
    }
}

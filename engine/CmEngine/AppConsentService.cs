using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CompMaster.Shared;

namespace CmEngine;

public sealed class AppConsentIdentityDto
{
    public string? ExePath { get; init; }
    public string? NormalizedExePath { get; init; }
    public string? ProcessName { get; init; }
    public string? DisplayName { get; init; }
    public string? Sha256 { get; init; }
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "Wire-format field 'signed' is part of the public JSON contract.")]
    public bool Signed { get; init; }
    public string? SignatureSource { get; init; }
    public string? Publisher { get; init; }
    public string? ProductName { get; init; }
    public string? SignerThumbprint { get; init; }
    public string? Aumid { get; init; }
}

public sealed class AppConsentGrantDto
{
    public string? GrantId { get; init; }
    public string? Scope { get; init; }
    public string? Decision { get; init; }
    public AppConsentIdentityDto? Identity { get; init; }
    public int BoundPid { get; init; }
    public long BoundCreateTimeTicks { get; init; }
    public string? GrantedBy { get; init; }
    public string? CreatedAtUtc { get; init; }
}

public sealed class PendingAppConsentDto
{
    public string? RequestId { get; init; }
    public AppConsentIdentityDto? Identity { get; init; }
    public string? Hwnd { get; init; }
    public int Pid { get; init; }
    public string? Action { get; init; }
    public string? RequestedAtUtc { get; init; }
}

internal sealed class AppConsentStoreState
{
    public int Version { get; set; } = 1;
    public long UpdatedAtMs { get; set; }
    public List<AppConsentGrantDto> Grants { get; set; } = new();
    public List<PendingAppConsentDto> Pending { get; set; } = new();
    public string? Hmac { get; set; }
}

public sealed class AppConsentDecideRequest
{
    public string? RequestId { get; set; }
    public string? Hwnd { get; set; }
    public int Pid { get; set; }
    public string? ExePath { get; set; }
    public string? Exe { get; set; }
    public string? Decision { get; set; }
    public string? Scope { get; set; }
    public string? GrantedBy { get; set; }
}

public sealed class AppConsentRevokeRequest
{
    public string? GrantId { get; set; }
    public string? Exe { get; set; }
    public string? Aumid { get; set; }
    public string? Publisher { get; set; }
    public bool AllSession { get; set; }
    public bool ClearPending { get; set; }
}

public sealed class AppConsentDecisionResult
{
    public bool Ok { get; init; }
    public string Status { get; init; } = "UNKNOWN";
    public string? Detail { get; init; }
    public AppConsentGrantDto? Grant { get; init; }
}

public sealed class AppConsentRevokeResult
{
    public bool Ok { get; init; }
    public string Status { get; init; } = "REVOKED";
    public string? Detail { get; init; }
    public int RemovedCount { get; init; }
    public int RemainingCount { get; init; }
}

public sealed class AppConsentListResult
{
    public bool Ok { get; init; }
    public string Status { get; init; } = "OK";
    public bool ConsentTampered { get; init; }
    public AppRulesPolicySettings? AppRules { get; init; }
    public List<AppConsentGrantDto> Grants { get; init; } = new();
    public List<PendingAppConsentDto> Pending { get; init; } = new();
    public string? Detail { get; init; }
}

internal static class AppConsentService
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };
    private const int MaxPendingEntries = 32;
    private static readonly object s_consentLock = new();

    private static string StorePath(string stateDir) => Path.Combine(stateDir, "app_consent.json");
    private static string KeyPath(string stateDir) => Path.Combine(stateDir, "session.key");

    private static string San(string? s) =>
        (s ?? string.Empty).Replace("|", "/").Replace("\r", "").Replace("\n", "").Trim();

    private static string NowIsoUtc() => DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static byte[] GetOrCreateSessionKey(string stateDir)
    {
        Directory.CreateDirectory(stateDir);
        string keyPath = KeyPath(stateDir);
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

    private static string ComputeConsentHmac(byte[] key, AppConsentStoreState st)
    {
        var grants = st.Grants ?? new List<AppConsentGrantDto>();
        var pending = st.Pending ?? new List<PendingAppConsentDto>();

        var grantLines = new List<string>(grants.Count);
        foreach (var g in grants)
        {
            var id = g?.Identity;
            grantLines.Add(string.Join("|",
                San(g?.GrantId),
                San(g?.Scope),
                San(g?.Decision),
                San(id?.NormalizedExePath),
                San(id?.Sha256),
                (id?.Signed == true) ? "1" : "0",
                San(id?.Publisher),
                San(id?.ProductName),
                San(id?.Aumid),
                (g?.BoundPid ?? 0).ToString(CultureInfo.InvariantCulture),
                (g?.BoundCreateTimeTicks ?? 0).ToString(CultureInfo.InvariantCulture),
                San(g?.GrantedBy),
                San(g?.CreatedAtUtc)));
        }

        var pendingLines = new List<string>(pending.Count);
        foreach (var p in pending)
        {
            var id = p?.Identity;
            pendingLines.Add(string.Join("|",
                San(p?.RequestId),
                San(id?.NormalizedExePath),
                San(id?.Sha256),
                (id?.Signed == true) ? "1" : "0",
                San(id?.Publisher),
                San(id?.ProductName),
                San(id?.Aumid),
                San(p?.Hwnd),
                (p?.Pid ?? 0).ToString(CultureInfo.InvariantCulture),
                San(p?.Action),
                San(p?.RequestedAtUtc)));
        }

        var sb = new StringBuilder();
        sb.Append("v1|");
        sb.Append(st.UpdatedAtMs.ToString(CultureInfo.InvariantCulture));
        sb.Append("|G:");
        sb.Append(grants.Count.ToString(CultureInfo.InvariantCulture));
        if (grants.Count > 0)
        {
            sb.Append('|');
            sb.Append(string.Join("|", grantLines));
        }
        sb.Append("|P:");
        sb.Append(pending.Count.ToString(CultureInfo.InvariantCulture));
        if (pending.Count > 0)
        {
            sb.Append('|');
            sb.Append(string.Join("|", pendingLines));
        }

        using var hmac = new HMACSHA256(key);
        byte[] digest = hmac.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }

    private static void SaveSignedStateLocked(string stateDir, AppConsentStoreState st)
    {
        byte[] key = GetOrCreateSessionKey(stateDir);
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var updated = new AppConsentStoreState
        {
            Version = 1,
            UpdatedAtMs = nowMs,
            Grants = st.Grants ?? new List<AppConsentGrantDto>(),
            Pending = st.Pending ?? new List<PendingAppConsentDto>(),
            Hmac = null
        };
        string sig = ComputeConsentHmac(key, updated);
        var signed = new AppConsentStoreState
        {
            Version = 1,
            UpdatedAtMs = updated.UpdatedAtMs,
            Grants = updated.Grants,
            Pending = updated.Pending,
            Hmac = sig
        };
        string path = StorePath(stateDir);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(signed, JsonOpts), Utf8NoBom);
        File.Move(tmp, path, overwrite: true);
    }

    private static bool TryLoadVerifiedStore(
        string? stateDir,
        out AppConsentStoreState? store,
        out bool fileExists,
        out string status,
        out string detail)
    {
        store = null;
        fileExists = false;
        if (string.IsNullOrWhiteSpace(stateDir))
        {
            status = "OK";
            detail = string.Empty;
            return true;
        }

        string path = StorePath(stateDir);
        if (!File.Exists(path))
        {
            status = "OK";
            detail = string.Empty;
            return true;
        }
        fileExists = true;

        string keyPath = KeyPath(stateDir);
        if (!File.Exists(keyPath))
        {
            status = "APP_CONSENT_TAMPERED";
            detail = "app_consent.json exists without session.key.";
            return false;
        }

        try
        {
            string raw = File.ReadAllText(path, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<AppConsentStoreState>(raw, JsonOpts);
            if (parsed == null || string.IsNullOrWhiteSpace(parsed.Hmac))
            {
                status = "APP_CONSENT_TAMPERED";
                detail = "app_consent.json missing HMAC signature.";
                return false;
            }

            parsed.Grants ??= new List<AppConsentGrantDto>();
            parsed.Pending ??= new List<PendingAppConsentDto>();

            string keyHex = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
            if (keyHex.Length < 32)
            {
                status = "APP_CONSENT_TAMPERED";
                detail = "session.key is invalid for app_consent.json verification.";
                return false;
            }
            byte[] key = Convert.FromHexString(keyHex);
            string expected = ComputeConsentHmac(key, parsed);
            byte[] expBytes = Encoding.UTF8.GetBytes(expected);
            byte[] actBytes = Encoding.UTF8.GetBytes(parsed.Hmac.Trim().ToLowerInvariant());
            if (expBytes.Length != actBytes.Length || !CryptographicOperations.FixedTimeEquals(expBytes, actBytes))
            {
                status = "APP_CONSENT_TAMPERED";
                detail = "app_consent.json HMAC verification failed.";
                return false;
            }

            store = parsed;
            status = "OK";
            detail = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            status = "APP_CONSENT_TAMPERED";
            detail = $"Corrupted app_consent.json: {ex.Message}";
            return false;
        }
    }

    private static AppConsentIdentityDto ToStoredIdentity(AppIdentityDto id)
    {
        return new AppConsentIdentityDto
        {
            ExePath = id.ExePath,
            NormalizedExePath = id.NormalizedExePath,
            ProcessName = id.ProcessName,
            DisplayName = id.DisplayName,
            Sha256 = id.Sha256,
            Signed = id.Signed,
            SignatureSource = id.SignatureSource,
            Publisher = id.Publisher,
            ProductName = id.ProductName,
            SignerThumbprint = id.SignerThumbprint,
            Aumid = id.Aumid
        };
    }

    private static string Field(string? value) => value ?? string.Empty;

    private static bool IdentityMatches(AppConsentIdentityDto? target, AppConsentIdentityDto? granted)
    {
        if (target == null || granted == null)
            return false;

        string grantAumid = Field(granted.Aumid).Trim();
        if (grantAumid.Length > 0)
        {
            if (!string.Equals(Field(target.Aumid).Trim(), grantAumid, StringComparison.OrdinalIgnoreCase))
                return false;
            if (granted.Signed)
            {
                if (!target.Signed ||
                    !string.Equals(Field(target.Publisher).Trim(), Field(granted.Publisher).Trim(), StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        if (granted.Signed)
        {
            if (!target.Signed ||
                !string.Equals(Field(target.Publisher).Trim(), Field(granted.Publisher).Trim(), StringComparison.OrdinalIgnoreCase))
                return false;
            if (!string.IsNullOrWhiteSpace(granted.ProductName))
            {
                return string.Equals(Field(target.ProductName).Trim(), Field(granted.ProductName).Trim(), StringComparison.OrdinalIgnoreCase);
            }
            return string.Equals(Field(target.NormalizedExePath), Field(granted.NormalizedExePath), StringComparison.OrdinalIgnoreCase);
        }

        return !string.IsNullOrEmpty(target.Sha256)
            && string.Equals(Field(target.NormalizedExePath), Field(granted.NormalizedExePath), StringComparison.OrdinalIgnoreCase)
            && string.Equals(Field(target.Sha256), Field(granted.Sha256), StringComparison.OrdinalIgnoreCase);
    }

    private static bool GrantMatchesIdentity(AppIdentityDto target, AppConsentIdentityDto? grantIdentity) =>
        IdentityMatches(ToStoredIdentity(target), grantIdentity);

    private static bool GrantMatchesIdentity(AppConsentIdentityDto target, AppConsentIdentityDto? grantIdentity) =>
        IdentityMatches(target, grantIdentity);

    private static bool IsPersistentGrantHonored(AppRulesPolicySettings appRules, AppConsentGrantDto grant)
    {
        if (!string.Equals(grant.Scope, "persistent", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!appRules.AllowPersistentApproval)
            return false;
        bool signed = grant.Identity?.Signed == true;
        bool hasAumid = !string.IsNullOrWhiteSpace(grant.Identity?.Aumid);
        return signed || hasAumid || appRules.AllowUnsignedPersistent;
    }

    private static bool IsSessionGrantActive(AppConsentGrantDto grant, AppIdentityDto identity)
    {
        // Direct identity matches are already verified via GrantMatchesIdentity, so a
        // session grant applies to any live window/launch of that verified app during
        // this session (including a second window or restarted instance).
        // BoundPid/BoundCreateTimeTicks are enforced strictly for process-tree inheritance
        // in TryInheritSessionGrantLocked to prevent PID-reuse forgery.
        return true;
    }

    private static bool IsGrantActiveForIdentity(AppRulesPolicySettings appRules, AppConsentGrantDto grant, AppIdentityDto identity)
    {
        if (string.Equals(grant.Scope, "session", StringComparison.OrdinalIgnoreCase))
            return IsSessionGrantActive(grant, identity);
        if (string.Equals(grant.Scope, "persistent", StringComparison.OrdinalIgnoreCase))
            return IsPersistentGrantHonored(appRules, grant);
        return false;
    }

    private static string NormalizeHwnd(IntPtr hwnd) => hwnd != IntPtr.Zero ? $"0x{hwnd.ToInt64():X8}" : string.Empty;

    private static string RecordPendingLocked(
        string? stateDir,
        AppConsentStoreState? store,
        AppIdentityDto identity,
        IntPtr hwnd,
        int pid,
        string actionName)
    {
        var storedIdentity = ToStoredIdentity(identity);
        string requestId = "req_" + Guid.NewGuid().ToString("N")[..16];
        if (string.IsNullOrWhiteSpace(stateDir))
            return requestId;

        string reqId = requestId;
        var current = store ?? new AppConsentStoreState
        {
            Version = 1,
            UpdatedAtMs = 0,
            Grants = new List<AppConsentGrantDto>(),
            Pending = new List<PendingAppConsentDto>()
        };
        var pending = new List<PendingAppConsentDto>(current.Pending ?? new List<PendingAppConsentDto>());
        string hwndHex = NormalizeHwnd(hwnd);
        int effectivePid = identity.Pid > 0 ? identity.Pid : pid;

        int existingIdx = pending.FindIndex(p => IdentityMatches(storedIdentity, p?.Identity));
        if (existingIdx >= 0)
        {
            var existing = pending[existingIdx];
            reqId = existing?.RequestId ?? reqId;
            bool changed = !string.Equals(existing?.Hwnd, hwndHex, StringComparison.OrdinalIgnoreCase)
                || (existing?.Pid ?? 0) != effectivePid
                || !string.Equals(existing?.Action, actionName, StringComparison.OrdinalIgnoreCase);
            if (changed)
            {
                pending[existingIdx] = new PendingAppConsentDto
                {
                    RequestId = reqId,
                    Identity = existing?.Identity ?? storedIdentity,
                    Hwnd = hwndHex,
                    Pid = effectivePid,
                    Action = actionName,
                    RequestedAtUtc = existing?.RequestedAtUtc ?? NowIsoUtc()
                };
                current.Pending = pending;
                SaveSignedStateLocked(stateDir, current);
            }
            return reqId;
        }

        pending.Add(new PendingAppConsentDto
        {
            RequestId = reqId,
            Identity = storedIdentity,
            Hwnd = hwndHex,
            Pid = effectivePid,
            Action = actionName,
            RequestedAtUtc = NowIsoUtc()
        });
        if (pending.Count > MaxPendingEntries)
            pending.RemoveRange(0, pending.Count - MaxPendingEntries);

        current.Pending = pending;
        current.Grants ??= new List<AppConsentGrantDto>();
        SaveSignedStateLocked(stateDir, current);
        return reqId;
    }

    private static bool TryInheritSessionGrantLocked(
        string? stateDir,
        AppConsentStoreState? store,
        AppIdentityDto identity)
    {
        if (store == null || store.Grants == null || store.Grants.Count == 0)
            return false;
        if (PolicyGuard.IsL3Window(identity.ProcessName, "", stateDir))
            return false;
        if (PolicyGuard.IsBlockedPipExecutable(identity.ExePath, out _, out _, stateDir))
            return false;
        if (identity.ParentPid <= 0)
            return false;

        int parentPid = identity.ParentPid;
        long childCreate = identity.CreateTimeTicks;
        for (int depth = 0; depth < 4 && parentPid > 0; depth++)
        {
            var ancestor = AppIdentityService.ResolveForPid(parentPid);
            if (ancestor.Pid <= 0 || ancestor.CreateTimeTicks <= 0)
                break;
            if (childCreate > 0 && ancestor.CreateTimeTicks > childCreate)
                break;

            foreach (var grant in store.Grants)
            {
                if (grant == null)
                    continue;
                if (!string.Equals(grant.Decision, "allow", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.Equals(grant.Scope, "session", StringComparison.OrdinalIgnoreCase))
                    continue;

                bool boundMatch = grant.BoundPid > 0
                    && grant.BoundCreateTimeTicks > 0
                    && ancestor.Pid == grant.BoundPid
                    && ancestor.CreateTimeTicks == grant.BoundCreateTimeTicks;
                if (boundMatch)
                    return true;
            }

            childCreate = ancestor.CreateTimeTicks;
            parentPid = ancestor.ParentPid;
        }
        return false;
    }

    private static void BuildPendingRequiredDetail(AppIdentityDto identity, string requestId, out string detail)
    {
        string display = !string.IsNullOrWhiteSpace(identity.DisplayName)
            ? identity.DisplayName!
            : (!string.IsNullOrWhiteSpace(identity.ProcessName) ? identity.ProcessName! : "unknown");
        string sigText = identity.Signed
            ? $"signed publisher='{(string.IsNullOrWhiteSpace(identity.Publisher) ? "unknown" : identity.Publisher)}'"
            : "publisher=unsigned";
        detail = $"CONSENT_REQUIRED: requestId={requestId} app='{display}' exe='{identity.ExePath}' {sigText}";
    }

    public static bool ValidateWindowAccess(
        string? stateDir,
        IntPtr hwnd,
        int pid,
        string actionName,
        out string status,
        out string detail,
        out AppIdentityDto? resolvedIdentity)
    {
        lock (s_consentLock)
        {
            resolvedIdentity = null;
            status = "OK";
            detail = string.Empty;

            bool storeExists = !string.IsNullOrWhiteSpace(stateDir) && File.Exists(StorePath(stateDir!));
            AppConsentStoreState? store = null;
            if (storeExists)
            {
                if (!TryLoadVerifiedStore(stateDir, out store, out _, out status, out detail))
                    return false;
            }

            var appRules = PolicyProfile.Current(stateDir).EffectiveAppRules;
            if (!storeExists &&
                string.Equals(appRules.DefaultAppAccess, "allow", StringComparison.OrdinalIgnoreCase) &&
                appRules.Rules.Count == 0)
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            AppIdentityDto identity = hwnd != IntPtr.Zero
                ? AppIdentityService.ResolveForWindow(hwnd)
                : AppIdentityService.ResolveForPid(pid);
            resolvedIdentity = identity;

            var eval = AppIdentityService.EvaluateAppRules(appRules, identity, isLaunch: false);
            string decision = (eval.Decision ?? "none").Trim().ToLowerInvariant();
            if (decision == "deny")
            {
                status = "APP_ACCESS_DENIED";
                detail = $"APP_ACCESS_DENIED: ruleId={eval.RuleId ?? "none"} reason={eval.Reason ?? "matched_deny_rule"} app='{identity.DisplayName}' exe='{identity.ExePath}'";
                return false;
            }
            if (decision == "allow")
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            if (store != null)
            {
                foreach (var grant in store.Grants ?? new List<AppConsentGrantDto>())
                {
                    if (grant == null)
                        continue;
                    if (string.Equals(grant.Decision, "deny", StringComparison.OrdinalIgnoreCase) &&
                        GrantMatchesIdentity(identity, grant.Identity))
                    {
                        status = "APP_CONSENT_DENIED";
                        detail = $"APP_CONSENT_DENIED: explicit deny grant '{grant.GrantId}' matches app '{identity.DisplayName}' exe='{identity.ExePath}'.";
                        return false;
                    }
                }

                foreach (var grant in store.Grants ?? new List<AppConsentGrantDto>())
                {
                    if (grant == null)
                        continue;
                    if (!string.Equals(grant.Decision, "allow", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!GrantMatchesIdentity(identity, grant.Identity))
                        continue;
                    if (string.Equals(grant.Scope, "persistent", StringComparison.OrdinalIgnoreCase))
                    {
                        if (IsPersistentGrantHonored(appRules, grant))
                        {
                            status = "OK";
                            detail = string.Empty;
                            return true;
                        }
                    }
                    else if (string.Equals(grant.Scope, "session", StringComparison.OrdinalIgnoreCase))
                    {
                        if (IsSessionGrantActive(grant, identity))
                        {
                            status = "OK";
                            detail = string.Empty;
                            return true;
                        }
                    }
                }

                if (TryInheritSessionGrantLocked(stateDir, store, identity))
                {
                    status = "OK";
                    detail = string.Empty;
                    return true;
                }
            }

            if (decision == "prompt" ||
                (decision == "none" && string.Equals(appRules.DefaultAppAccess, "prompt", StringComparison.OrdinalIgnoreCase)))
            {
                string requestId = RecordPendingLocked(stateDir, store, identity, hwnd, pid, actionName);
                status = "CONSENT_REQUIRED";
                BuildPendingRequiredDetail(identity, requestId, out detail);
                return false;
            }

            if (string.Equals(appRules.DefaultAppAccess, "deny", StringComparison.OrdinalIgnoreCase))
            {
                status = "APP_ACCESS_DENIED";
                detail = $"APP_ACCESS_DENIED: defaultAppAccess=deny blocked app '{identity.DisplayName}' exe='{identity.ExePath}'.";
                return false;
            }

            status = "OK";
            detail = string.Empty;
            return true;
        }
    }

    private static string? ResolveExecutablePathOnDisk(string target)
    {
        string t = (target ?? string.Empty).Trim().Trim('"', '\'');
        if (string.IsNullOrWhiteSpace(t))
            return null;
        try
        {
            if (Path.IsPathRooted(t))
            {
                if (File.Exists(t))
                    return Path.GetFullPath(t);
                if (!t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(t + ".exe"))
                    return Path.GetFullPath(t + ".exe");
                return null;
            }

            var dirs = new List<string>();
            string? pathEnv = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrWhiteSpace(pathEnv))
            {
                foreach (string rawDir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
                {
                    string d = rawDir.Trim().Trim('"');
                    if (!string.IsNullOrWhiteSpace(d))
                        dirs.Add(d);
                }
            }
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (!string.IsNullOrWhiteSpace(sysDir))
                dirs.Add(sysDir);
            if (!string.IsNullOrWhiteSpace(winDir))
                dirs.Add(winDir);

            string[] suffixes = { string.Empty, ".exe" };
            foreach (string dir in dirs)
            {
                foreach (string suffix in suffixes)
                {
                    try
                    {
                        string candidate = Path.Combine(dir, t + suffix);
                        if (File.Exists(candidate))
                            return Path.GetFullPath(candidate);
                    }
                    catch
                    {
                        // Ignore malformed PATH entries.
                    }
                }
            }
        }
        catch
        {
            // Unresolvable target is handled by caller.
        }
        return null;
    }

    public static bool ValidateLaunchAccess(
        string? stateDir,
        string target,
        out string status,
        out string detail)
    {
        lock (s_consentLock)
        {
            status = "OK";
            detail = string.Empty;

            bool storeExists = !string.IsNullOrWhiteSpace(stateDir) && File.Exists(StorePath(stateDir!));
            AppConsentStoreState? store = null;
            if (storeExists)
            {
                if (!TryLoadVerifiedStore(stateDir, out store, out _, out status, out detail))
                    return false;
            }

            var appRules = PolicyProfile.Current(stateDir).EffectiveAppRules;
            if (!storeExists &&
                string.Equals(appRules.DefaultAppAccess, "allow", StringComparison.OrdinalIgnoreCase) &&
                appRules.Rules.Count == 0)
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            string t = (target ?? string.Empty).Trim();
            if (t.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                t.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                t.StartsWith("ms-settings:", StringComparison.OrdinalIgnoreCase))
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            string defaultAccess = (appRules.DefaultAppAccess ?? "allow").Trim().ToLowerInvariant();
            string? resolvedPath = ResolveExecutablePathOnDisk(t);
            if (string.IsNullOrWhiteSpace(resolvedPath) || !File.Exists(resolvedPath))
            {
                if (defaultAccess == "deny")
                {
                    status = "APP_ACCESS_DENIED";
                    detail = "APP_ACCESS_DENIED: Unable to verify executable identity for launch target under defaultAppAccess=deny.";
                    return false;
                }
                if (defaultAccess == "prompt")
                {
                    status = "APP_IDENTITY_UNAVAILABLE";
                    detail = "APP_IDENTITY_UNAVAILABLE: Unable to verify executable identity for launch target under defaultAppAccess=prompt; pass full executable path.";
                    return false;
                }
                status = "OK";
                detail = string.Empty;
                return true;
            }

            AppIdentityDto identity = AppIdentityService.ResolveForExePath(resolvedPath);
            var eval = AppIdentityService.EvaluateAppRules(appRules, identity, isLaunch: true);
            string decision = (eval.Decision ?? "none").Trim().ToLowerInvariant();
            if (decision == "deny")
            {
                status = "APP_ACCESS_DENIED";
                detail = $"APP_ACCESS_DENIED: ruleId={eval.RuleId ?? "none"} reason={eval.Reason ?? "matched_deny_rule"} app='{identity.DisplayName}' exe='{identity.ExePath}'";
                return false;
            }
            if (decision == "allow")
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            // Explicit deny consent grants always win over defaultAppAccess=allow
            // (1-to-1 parity with ValidateWindowAccess).
            if (store != null)
            {
                foreach (var grant in store.Grants ?? new List<AppConsentGrantDto>())
                {
                    if (grant == null)
                        continue;
                    if (string.Equals(grant.Decision, "deny", StringComparison.OrdinalIgnoreCase) &&
                        GrantMatchesIdentity(identity, grant.Identity))
                    {
                        status = "APP_CONSENT_DENIED";
                        detail = $"APP_CONSENT_DENIED: explicit deny grant '{grant.GrantId}' matches app '{identity.DisplayName}' exe='{identity.ExePath}'.";
                        return false;
                    }
                }
            }

            if (decision == "prompt" || (decision == "none" && defaultAccess != "allow"))
            {
                if (store != null)
                {
                    foreach (var grant in store.Grants ?? new List<AppConsentGrantDto>())
                    {
                        if (grant == null)
                            continue;
                        if (!string.Equals(grant.Decision, "allow", StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (!GrantMatchesIdentity(identity, grant.Identity))
                            continue;
                        if (IsGrantActiveForIdentity(appRules, grant, identity))
                        {
                            status = "OK";
                            detail = string.Empty;
                            return true;
                        }
                    }
                }

                if (decision == "prompt" || defaultAccess == "prompt")
                {
                    string requestId = RecordPendingLocked(stateDir, store, identity, IntPtr.Zero, 0, $"launch:{t}");
                    status = "CONSENT_REQUIRED";
                    BuildPendingRequiredDetail(identity, requestId, out detail);
                    return false;
                }

                if (defaultAccess == "deny")
                {
                    status = "APP_ACCESS_DENIED";
                    detail = $"APP_ACCESS_DENIED: defaultAppAccess=deny blocked launch of app '{identity.DisplayName}' exe='{identity.ExePath}'.";
                    return false;
                }
            }

            status = "OK";
            detail = string.Empty;
            return true;
        }
    }

    private static AppConsentIdentityDto CloneIdentity(AppConsentIdentityDto? src)
    {
        if (src == null)
            return new AppConsentIdentityDto();
        return new AppConsentIdentityDto
        {
            ExePath = src.ExePath,
            NormalizedExePath = src.NormalizedExePath,
            ProcessName = src.ProcessName,
            DisplayName = src.DisplayName,
            Sha256 = src.Sha256,
            Signed = src.Signed,
            SignatureSource = src.SignatureSource,
            Publisher = src.Publisher,
            ProductName = src.ProductName,
            SignerThumbprint = src.SignerThumbprint,
            Aumid = src.Aumid
        };
    }

    private static string NormalizeExe(string? exe)
    {
        if (string.IsNullOrWhiteSpace(exe))
            return string.Empty;
        return AppIdentityService.NormalizeExePath(exe);
    }

    public static AppConsentDecisionResult DecideConsent(
        string stateDir,
        string? requestId,
        IntPtr hwnd,
        int pid,
        string? exePath,
        string? decision,
        string? scope,
        string? grantedBy)
    {
        string decisionNorm = (decision ?? string.Empty).Trim().ToLowerInvariant();
        if (decisionNorm is not ("allow" or "deny"))
        {
            return new AppConsentDecisionResult
            {
                Ok = false,
                Status = "INVALID_CONSENT_DECISION",
                Detail = $"decision must be 'allow' or 'deny' (got '{decision}')."
            };
        }
        string scopeNorm = (scope ?? string.Empty).Trim().ToLowerInvariant();
        if (scopeNorm is not ("session" or "persistent"))
        {
            return new AppConsentDecisionResult
            {
                Ok = false,
                Status = "INVALID_CONSENT_SCOPE",
                Detail = $"scope must be 'session' or 'persistent' (got '{scope}')."
            };
        }

        string safeStateDir = string.IsNullOrWhiteSpace(stateDir)
            ? CmEnv.DefaultLocalStateDir()
            : stateDir!;

        lock (s_consentLock)
        {
            bool storeExists = File.Exists(StorePath(safeStateDir));
            AppConsentStoreState? store = null;
            if (storeExists)
            {
                if (!TryLoadVerifiedStore(safeStateDir, out store, out _, out string tamperStatus, out string tamperDetail))
                {
                    return new AppConsentDecisionResult
                    {
                        Ok = false,
                        Status = tamperStatus,
                        Detail = tamperDetail
                    };
                }
            }
            store ??= new AppConsentStoreState
            {
                Version = 1,
                UpdatedAtMs = 0,
                Grants = new List<AppConsentGrantDto>(),
                Pending = new List<PendingAppConsentDto>()
            };

            var appRules = PolicyProfile.Current(safeStateDir).EffectiveAppRules;
            string grantedByNorm = (grantedBy ?? string.Empty).Trim().ToLowerInvariant();
            if (grantedByNorm.Length == 0)
                grantedByNorm = "interactive";

            if (grantedByNorm == "mcp_approved" && appRules.RequireInteractiveConsent)
            {
                return new AppConsentDecisionResult
                {
                    Ok = false,
                    Status = "INTERACTIVE_CONSENT_REQUIRED",
                    Detail = "MCP approval is disabled by requireInteractiveConsent=true; approve this app in the Control Center or System Tray."
                };
            }

            PendingAppConsentDto? pendingMatch = null;
            if (!string.IsNullOrWhiteSpace(requestId))
            {
                pendingMatch = (store.Pending ?? new List<PendingAppConsentDto>()).FirstOrDefault(p =>
                    p != null && string.Equals(p.RequestId, requestId!.Trim(), StringComparison.OrdinalIgnoreCase));
            }

            AppConsentIdentityDto storedIdentity;
            int identityPid = 0;
            long identityCreateTicks = 0;

            if (pendingMatch != null)
            {
                storedIdentity = CloneIdentity(pendingMatch.Identity);
                int pendingPid = pendingMatch.Pid;
                if (pendingPid > 0)
                {
                    var live = AppIdentityService.ResolveForPid(pendingPid);
                    if (live.Pid > 0 && live.CreateTimeTicks > 0 && !string.IsNullOrWhiteSpace(live.NormalizedExePath))
                    {
                        if (!IdentityMatches(ToStoredIdentity(live), storedIdentity))
                        {
                            return new AppConsentDecisionResult
                            {
                                Ok = false,
                                Status = "APP_IDENTITY_CHANGED",
                                Detail = $"Pending request '{pendingMatch.RequestId}' PID {pendingPid} no longer matches the original app identity."
                            };
                        }
                        identityPid = live.Pid;
                        identityCreateTicks = live.CreateTimeTicks;
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(requestId) && hwnd == IntPtr.Zero && pid <= 0 && string.IsNullOrWhiteSpace(exePath))
            {
                return new AppConsentDecisionResult
                {
                    Ok = false,
                    Status = "PENDING_CONSENT_NOT_FOUND",
                    Detail = $"Pending consent request '{requestId}' was not found."
                };
            }
            else
            {
                AppIdentityDto? resolved = null;
                if (hwnd != IntPtr.Zero)
                {
                    resolved = AppIdentityService.ResolveForWindow(hwnd);
                }
                if ((resolved == null || string.IsNullOrWhiteSpace(resolved.NormalizedExePath)) && pid > 0)
                {
                    resolved = AppIdentityService.ResolveForPid(pid);
                }
                if ((resolved == null || string.IsNullOrWhiteSpace(resolved.NormalizedExePath)) && !string.IsNullOrWhiteSpace(exePath))
                {
                    string? disk = ResolveExecutablePathOnDisk(exePath!);
                    resolved = AppIdentityService.ResolveForExePath(disk ?? exePath!);
                }
                if (resolved == null)
                {
                    return new AppConsentDecisionResult
                    {
                        Ok = false,
                        Status = "APP_IDENTITY_UNAVAILABLE",
                        Detail = "Unable to resolve app identity from pending request, hwnd, pid, or exePath."
                    };
                }
                storedIdentity = ToStoredIdentity(resolved);
                identityPid = resolved.Pid;
                identityCreateTicks = resolved.CreateTimeTicks;
            }

            if (scopeNorm == "persistent" && decisionNorm == "allow")
            {
                if (!appRules.AllowPersistentApproval)
                {
                    return new AppConsentDecisionResult
                    {
                        Ok = false,
                        Status = "PERSISTENT_APPROVAL_DISABLED",
                        Detail = "Persistent app approval is disabled by allowPersistentApproval=false."
                    };
                }
                bool signed = storedIdentity.Signed;
                bool hasAumid = !string.IsNullOrWhiteSpace(storedIdentity.Aumid);
                if (!signed && !hasAumid && !appRules.AllowUnsignedPersistent)
                {
                    return new AppConsentDecisionResult
                    {
                        Ok = false,
                        Status = "UNSIGNED_PERSISTENT_DENIED",
                        Detail = "Persistent approval for unsigned apps without AUMID is disabled by allowUnsignedPersistent=false."
                    };
                }
            }

            var grants = new List<AppConsentGrantDto>(store.Grants ?? new List<AppConsentGrantDto>());
            grants.RemoveAll(g => g != null &&
                string.Equals(g.Scope, scopeNorm, StringComparison.OrdinalIgnoreCase) &&
                IdentityMatches(storedIdentity, g.Identity));

            var grant = new AppConsentGrantDto
            {
                GrantId = "g_" + Guid.NewGuid().ToString("N")[..16],
                Scope = scopeNorm,
                Decision = decisionNorm,
                Identity = storedIdentity,
                BoundPid = identityPid > 0 ? identityPid : 0,
                BoundCreateTimeTicks = identityPid > 0 ? identityCreateTicks : 0,
                GrantedBy = grantedByNorm,
                CreatedAtUtc = NowIsoUtc()
            };
            grants.Add(grant);

            var pending = new List<PendingAppConsentDto>(store.Pending ?? new List<PendingAppConsentDto>());
            pending.RemoveAll(p =>
            {
                if (p == null)
                    return false;
                if (!string.IsNullOrWhiteSpace(requestId) &&
                    string.Equals(p.RequestId, requestId!.Trim(), StringComparison.OrdinalIgnoreCase))
                    return true;
                return IdentityMatches(storedIdentity, p.Identity);
            });

            store.Grants = grants;
            store.Pending = pending;
            SaveSignedStateLocked(safeStateDir, store);

            return new AppConsentDecisionResult
            {
                Ok = true,
                Status = "CONSENT_RECORDED",
                Detail = $"{decisionNorm} ({scopeNorm}) recorded for '{storedIdentity.DisplayName ?? storedIdentity.ProcessName ?? "app"}' by {grantedByNorm}.",
                Grant = grant
            };
        }
    }

    private static bool MatchesRevokeFilter(AppConsentGrantDto grant, string grantId, string normalizedExe, string aumid, string publisher, bool allSession)
    {
        if (grant == null)
            return false;
        if (allSession && !string.Equals(grant.Scope, "session", StringComparison.OrdinalIgnoreCase))
            return false;
        if (grantId.Length > 0 && !string.Equals(Field(grant.GrantId).Trim(), grantId, StringComparison.OrdinalIgnoreCase))
            return false;
        if (normalizedExe.Length > 0)
        {
            string gNorm = Field(grant.Identity?.NormalizedExePath);
            string gExeNorm = NormalizeExe(grant.Identity?.ExePath);
            if (!string.Equals(gNorm, normalizedExe, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(gExeNorm, normalizedExe, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        if (aumid.Length > 0 && !string.Equals(Field(grant.Identity?.Aumid).Trim(), aumid, StringComparison.OrdinalIgnoreCase))
            return false;
        if (publisher.Length > 0 && !string.Equals(Field(grant.Identity?.Publisher).Trim(), publisher, StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }

    private static bool MatchesPendingRevokeFilter(PendingAppConsentDto pending, string normalizedExe, string aumid, string publisher)
    {
        if (pending == null)
            return false;
        if (normalizedExe.Length > 0)
        {
            string pNorm = Field(pending.Identity?.NormalizedExePath);
            string pExeNorm = NormalizeExe(pending.Identity?.ExePath);
            if (!string.Equals(pNorm, normalizedExe, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(pExeNorm, normalizedExe, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        if (aumid.Length > 0 && !string.Equals(Field(pending.Identity?.Aumid).Trim(), aumid, StringComparison.OrdinalIgnoreCase))
            return false;
        if (publisher.Length > 0 && !string.Equals(Field(pending.Identity?.Publisher).Trim(), publisher, StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }

    public static AppConsentRevokeResult RevokeConsent(
        string stateDir,
        string? grantId,
        string? exe,
        string? aumid,
        string? publisher,
        bool allSession,
        bool clearPending)
    {
        string safeStateDir = string.IsNullOrWhiteSpace(stateDir)
            ? CmEnv.DefaultLocalStateDir()
            : stateDir!;

        string grantIdNorm = (grantId ?? string.Empty).Trim();
        string normalizedExe = NormalizeExe(exe);
        string aumidNorm = (aumid ?? string.Empty).Trim();
        string publisherNorm = (publisher ?? string.Empty).Trim();

        lock (s_consentLock)
        {
            if (!File.Exists(StorePath(safeStateDir)))
            {
                return new AppConsentRevokeResult
                {
                    Ok = true,
                    Status = "REVOKED",
                    Detail = "No app_consent.json store present.",
                    RemovedCount = 0,
                    RemainingCount = 0
                };
            }

            if (!TryLoadVerifiedStore(safeStateDir, out AppConsentStoreState? store, out _, out string tamperStatus, out string tamperDetail))
            {
                return new AppConsentRevokeResult
                {
                    Ok = false,
                    Status = tamperStatus,
                    Detail = tamperDetail,
                    RemovedCount = 0,
                    RemainingCount = 0
                };
            }

            var current = store ?? new AppConsentStoreState
            {
                Version = 1,
                UpdatedAtMs = 0,
                Grants = new List<AppConsentGrantDto>(),
                Pending = new List<PendingAppConsentDto>()
            };

            bool hasGrantFilter = grantIdNorm.Length > 0 || normalizedExe.Length > 0 ||
                aumidNorm.Length > 0 || publisherNorm.Length > 0 || allSession;

            var grants = new List<AppConsentGrantDto>(current.Grants ?? new List<AppConsentGrantDto>());
            int removed = 0;
            if (hasGrantFilter)
            {
                int before = grants.Count;
                grants.RemoveAll(g => MatchesRevokeFilter(g, grantIdNorm, normalizedExe, aumidNorm, publisherNorm, allSession));
                removed = before - grants.Count;
            }

            var pending = new List<PendingAppConsentDto>(current.Pending ?? new List<PendingAppConsentDto>());
            if (clearPending)
            {
                bool hasPendingIdentityFilter = normalizedExe.Length > 0 || aumidNorm.Length > 0 || publisherNorm.Length > 0;
                if (hasPendingIdentityFilter)
                    pending.RemoveAll(p => MatchesPendingRevokeFilter(p, normalizedExe, aumidNorm, publisherNorm));
                else
                    pending.Clear();
            }

            current.Grants = grants;
            current.Pending = pending;
            SaveSignedStateLocked(safeStateDir, current);

            return new AppConsentRevokeResult
            {
                Ok = true,
                Status = "REVOKED",
                Detail = $"Removed {removed} app consent grant(s); {grants.Count} remaining.",
                RemovedCount = removed,
                RemainingCount = grants.Count
            };
        }
    }

    public static AppConsentListResult ListState(string stateDir)
    {
        string safeStateDir = string.IsNullOrWhiteSpace(stateDir)
            ? CmEnv.DefaultLocalStateDir()
            : stateDir!;
        var appRules = PolicyProfile.Current(safeStateDir).EffectiveAppRules;

        lock (s_consentLock)
        {
            if (!File.Exists(StorePath(safeStateDir)))
            {
                return new AppConsentListResult
                {
                    Ok = true,
                    Status = "OK",
                    ConsentTampered = false,
                    AppRules = appRules,
                    Grants = new List<AppConsentGrantDto>(),
                    Pending = new List<PendingAppConsentDto>()
                };
            }

            if (!TryLoadVerifiedStore(safeStateDir, out AppConsentStoreState? store, out _, out string tamperStatus, out string tamperDetail))
            {
                return new AppConsentListResult
                {
                    Ok = false,
                    Status = tamperStatus,
                    ConsentTampered = true,
                    AppRules = appRules,
                    Grants = new List<AppConsentGrantDto>(),
                    Pending = new List<PendingAppConsentDto>(),
                    Detail = tamperDetail
                };
            }

            return new AppConsentListResult
            {
                Ok = true,
                Status = "OK",
                ConsentTampered = false,
                AppRules = appRules,
                Grants = store?.Grants ?? new List<AppConsentGrantDto>(),
                Pending = store?.Pending ?? new List<PendingAppConsentDto>()
            };
        }
    }
}

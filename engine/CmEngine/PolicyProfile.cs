using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using CompMaster.Shared;

namespace CmEngine;

internal sealed record InputGapPolicySettings
{
    public bool Enabled { get; init; }
    public int ActivateQuietMs { get; init; } = 800;
    public int ActivateMaxWaitMs { get; init; } = 3000;
    public int InputQuietMs { get; init; } = 400;
    public int InputMaxWaitMs { get; init; } = 1200;
}

internal sealed record GuardPolicySettings(
    List<string>? Hotkeys = null,
    bool CornerPanicEnabled = true,
    int CornerHoldMs = 350,
    bool TripleEscEnabled = true,
    int TripleEscWindowMs = 600,
    int HeartbeatTimeoutMs = 5000
);

internal sealed record PolicyProfileConfig(
    string Mode = "strict",
    bool? AllowL2WithoutApproval = null,
    bool? AllowL3Targets = null,
    bool? AllowUnrestrictedTier0 = null,
    bool? AllowAllBrowserTabs = null,
    GuardPolicySettings? Guard = null,
    string? ExpiresAtUtc = null,
    long? BootSessionMs = null,
    bool RevertOnReboot = true,
    InputGapPolicySettings? InputGap = null,
    AppRulesPolicySettings? AppRules = null
)
{
    // Legacy v2 profiles used the "watchdog" JSON key. Read it as a fallback.
    [JsonPropertyName("watchdog")]
    public GuardPolicySettings? LegacyWatchdog { get; init; }

    public GuardPolicySettings? EffectiveGuard => Guard ?? LegacyWatchdog;

    public bool IsTurbo => string.Equals(Mode, "turbo", StringComparison.OrdinalIgnoreCase);
    public bool IsUnrestricted => string.Equals(Mode, "unrestricted", StringComparison.OrdinalIgnoreCase);
    public bool EffectiveAllowL2 => AllowL2WithoutApproval ?? (IsTurbo || IsUnrestricted);
    public bool EffectiveAllowL3 => AllowL3Targets ?? IsUnrestricted;
    public bool EffectiveAllowUnrestrictedTier0 => AllowUnrestrictedTier0 ?? IsUnrestricted;
    public bool EffectiveAllowAllBrowserTabs => AllowAllBrowserTabs ?? false;
    public InputGapPolicySettings EffectiveInputGap =>
        PolicyProfile.NormalizeInputGap(InputGap, PolicyProfile.HasSystemProfile);
    public AppRulesPolicySettings EffectiveAppRules =>
        PolicyProfile.NormalizeAppRules(AppRules, PolicyProfile.HasSystemProfile);
}

internal static class PolicyProfile
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly PolicyProfileConfig DefaultStrict = new(Mode: "strict");
    private static readonly object s_cacheLock = new();
    private static string? s_cachedKey;
    private static DateTime s_cachedAtUtc = DateTime.MinValue;
    private static DateTime s_cachedFileMtime = DateTime.MinValue;
    private static PolicyProfileConfig s_cachedProfile = DefaultStrict;

    public static string SystemProfilePath
    {
        get
        {
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(progData))
                progData = @"C:\ProgramData";
            return Path.Combine(progData, "CompMaster", "policy_profile.json");
        }
    }

    public static string LegacySystemProfilePath
    {
        get
        {
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(progData))
                progData = @"C:\ProgramData";
            return Path.Combine(progData, "LocalComputerUse", "policy_profile.json");
        }
    }

    public static bool HasSystemProfile =>
        File.Exists(SystemProfilePath) || File.Exists(LegacySystemProfilePath);

    private static string? ResolveExistingSystemProfilePath()
    {
        string primary = SystemProfilePath;
        if (File.Exists(primary))
            return primary;
        string legacy = LegacySystemProfilePath;
        if (File.Exists(legacy))
            return legacy;
        return null;
    }

    internal static InputGapPolicySettings NormalizeInputGap(InputGapPolicySettings? raw, bool systemProfileExists)
    {
        var cfg = raw ?? new InputGapPolicySettings();
        bool enabled = cfg.Enabled;
        int activateQuietMs = Math.Clamp(cfg.ActivateQuietMs, 50, 10000);
        int activateMaxWaitMs = Math.Clamp(cfg.ActivateMaxWaitMs, 50, 15000);
        int inputQuietMs = Math.Clamp(cfg.InputQuietMs, 50, 10000);
        int inputMaxWaitMs = Math.Clamp(cfg.InputMaxWaitMs, 50, 15000);

        // Env overrides apply ONLY when the ProgramData admin profile is absent.
        if (!systemProfileExists)
        {
            string? envEnabled = CmEnv.GetEnv("CM_INPUT_GAP_ENABLED", "CU_INPUT_GAP_ENABLED");
            if (!string.IsNullOrWhiteSpace(envEnabled))
            {
                string v = envEnabled.Trim().ToLowerInvariant();
                if (v is "1" or "true" or "yes") enabled = true;
                else if (v is "0" or "false" or "no") enabled = false;
            }

            string? envQuiet = CmEnv.GetEnv("CM_INPUT_GAP_QUIET_MS", "CU_INPUT_GAP_QUIET_MS");
            if (int.TryParse(envQuiet, NumberStyles.Integer, CultureInfo.InvariantCulture, out int quietOverride))
            {
                int clamped = Math.Clamp(quietOverride, 50, 10000);
                activateQuietMs = clamped;
                inputQuietMs = clamped;
            }

            string? envMaxWait = CmEnv.GetEnv("CM_INPUT_GAP_MAX_WAIT_MS", "CU_INPUT_GAP_MAX_WAIT_MS");
            if (int.TryParse(envMaxWait, NumberStyles.Integer, CultureInfo.InvariantCulture, out int maxWaitOverride))
            {
                int clamped = Math.Clamp(maxWaitOverride, 50, 15000);
                activateMaxWaitMs = clamped;
                inputMaxWaitMs = clamped;
            }
        }

        return new InputGapPolicySettings
        {
            Enabled = enabled,
            ActivateQuietMs = activateQuietMs,
            ActivateMaxWaitMs = activateMaxWaitMs,
            InputQuietMs = inputQuietMs,
            InputMaxWaitMs = inputMaxWaitMs
        };
    }

    private static string? TrimToNull(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        return value.Trim();
    }

    internal static AppRulesPolicySettings NormalizeAppRules(AppRulesPolicySettings? raw, bool systemProfileExists)
    {
        var cfg = raw ?? new AppRulesPolicySettings();

        string defaultAccess;
        string rawDefault = cfg.DefaultAppAccess;
        if (string.IsNullOrWhiteSpace(rawDefault))
        {
            defaultAccess = "allow";
        }
        else
        {
            string v = rawDefault.Trim().ToLowerInvariant();
            defaultAccess = v is "allow" or "prompt" or "deny" ? v : "prompt";
        }

        // Env override applies ONLY when the ProgramData admin profile is absent.
        if (!systemProfileExists)
        {
            string? envAccess = CmEnv.GetEnv("CM_DEFAULT_APP_ACCESS", "CU_DEFAULT_APP_ACCESS");
            if (!string.IsNullOrWhiteSpace(envAccess))
            {
                string v = envAccess.Trim().ToLowerInvariant();
                if (v is "allow" or "prompt" or "deny")
                    defaultAccess = v;
            }
        }

        var normalizedRules = new List<AppRuleEntryDto>();
        if (cfg.Rules != null)
        {
            foreach (var rule in cfg.Rules)
            {
                if (rule == null || rule.Match == null)
                    continue;
                var match = rule.Match;
                string? aumid = TrimToNull(match.Aumid);
                string? exe = TrimToNull(match.Exe);
                string? publisher = TrimToNull(match.Publisher);
                string? product = TrimToNull(match.Product);
                string? sha256 = TrimToNull(match.Sha256)?.ToLowerInvariant();
                if (aumid == null && exe == null && publisher == null && product == null && sha256 == null)
                    continue;

                string accessRaw = (rule.Access ?? string.Empty).Trim().ToLowerInvariant();
                string access = accessRaw is "allow" or "deny" or "prompt" ? accessRaw : "prompt";

                normalizedRules.Add(new AppRuleEntryDto
                {
                    Id = TrimToNull(rule.Id),
                    Match = new AppRuleMatchDto
                    {
                        Aumid = aumid,
                        Exe = exe,
                        Publisher = publisher,
                        Product = product,
                        Sha256 = sha256
                    },
                    Access = access,
                    Launch = rule.Launch
                });
            }
        }

        return new AppRulesPolicySettings
        {
            DefaultAppAccess = defaultAccess,
            AllowPersistentApproval = cfg.AllowPersistentApproval,
            AllowUnsignedPersistent = cfg.AllowUnsignedPersistent,
            RequireInteractiveConsent = cfg.RequireInteractiveConsent,
            Rules = normalizedRules
        };
    }

    public static PolicyProfileConfig Current(string? stateDir = null)
    {
        try
        {
            string? resolvedPath = null;

            // 1. System-wide Admin-protected profile takes highest precedence.
            //    Read the v3 CompMaster lock first, then fall back read-only to
            //    the legacy LocalComputerUse lock so existing admin locks cannot
            //    be silently weakened on upgrade.
            string? existingSysPath = ResolveExistingSystemProfilePath();
            if (existingSysPath != null)
            {
                resolvedPath = existingSysPath;
            }
            else
            {
                // 2. Explicit dev/test env override when not locked by ProgramData
                string? envMode = CmEnv.GetEnv("CM_POLICY_PROFILE", "CU_POLICY_PROFILE");
                if (!string.IsNullOrWhiteSpace(envMode))
                {
                    string m = envMode.Trim().ToLowerInvariant();
                    if (m is "strict" or "turbo" or "unrestricted")
                        return new PolicyProfileConfig(Mode: m);
                }

                // 3. StateDir-scoped policy_profile.json
                if (!string.IsNullOrWhiteSpace(stateDir))
                {
                    string localPath = Path.Combine(stateDir, "policy_profile.json");
                    if (File.Exists(localPath))
                        resolvedPath = localPath;
                }
            }

            if (resolvedPath == null)
                return DefaultStrict;

            DateTime now = DateTime.UtcNow;
            DateTime mtime = File.GetLastWriteTimeUtc(resolvedPath);
            lock (s_cacheLock)
            {
                if (s_cachedKey == resolvedPath &&
                    s_cachedFileMtime == mtime &&
                    (now - s_cachedAtUtc).TotalMilliseconds < 500)
                {
                    return s_cachedProfile;
                }
            }

            string raw = File.ReadAllText(resolvedPath);
            var parsed = JsonSerializer.Deserialize<PolicyProfileConfig>(raw, JsonOpts) ?? DefaultStrict;
            string lowMode = (parsed.Mode ?? "strict").Trim().ToLowerInvariant();
            string normMode = lowMode switch
            {
                "unrestricted" => "unrestricted",
                "turbo" => "turbo",
                _ => "strict"
            };
            var finalProfile = parsed with { Mode = normMode };

            if (finalProfile.IsUnrestricted)
            {
                bool expired = false;
                if (!string.IsNullOrWhiteSpace(finalProfile.ExpiresAtUtc) &&
                    DateTime.TryParse(finalProfile.ExpiresAtUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime expUtc))
                {
                    if (now >= expUtc.ToUniversalTime())
                        expired = true;
                }
                if (!expired && finalProfile.RevertOnReboot && finalProfile.BootSessionMs.HasValue)
                {
                    long currentBootMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Environment.TickCount64;
                    if (Math.Abs(currentBootMs - finalProfile.BootSessionMs.Value) > 120_000)
                        expired = true;
                }
                if (expired)
                {
                    // Preserve Guard, InputGap and AppRules while reverting to safe strict defaults.
                    finalProfile = finalProfile with
                    {
                        Mode = "strict",
                        AllowL2WithoutApproval = false,
                        AllowL3Targets = false,
                        AllowUnrestrictedTier0 = false,
                        AllowAllBrowserTabs = false,
                        ExpiresAtUtc = null,
                        BootSessionMs = null
                    };
                }
            }

            lock (s_cacheLock)
            {
                s_cachedKey = resolvedPath;
                s_cachedFileMtime = mtime;
                s_cachedAtUtc = now;
                s_cachedProfile = finalProfile;
            }
            return finalProfile;
        }
        catch
        {
            return DefaultStrict;
        }
    }
}

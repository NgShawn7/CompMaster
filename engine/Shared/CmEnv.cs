using System.IO;

namespace CompMaster.Shared;

/// <summary>
/// Environment variable helper that prefers the v3 CM_* name and falls back
/// to the legacy CU_* name only when CM_* is unset or whitespace.
/// Shared by CmEngine, CmGuard and CmTray via linked compile item.
/// </summary>
internal static class CmEnv
{
    public static string? GetEnv(string cmName, string legacyCuName)
    {
        string? cmValue = Environment.GetEnvironmentVariable(cmName);
        if (!string.IsNullOrWhiteSpace(cmValue))
            return cmValue;

        string? legacyValue = Environment.GetEnvironmentVariable(legacyCuName);
        return string.IsNullOrWhiteSpace(legacyValue) ? null : legacyValue;
    }

    public static string DefaultLocalStateDir()
    {
        string? envDir = GetEnv("CM_STATE_DIR", "CU_STATE_DIR");
        return envDir ?? Path.Combine(Directory.GetCurrentDirectory(), ".cm_state");
    }
}

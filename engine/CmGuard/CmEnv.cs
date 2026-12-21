namespace CmGuard;

/// <summary>
/// Environment variable helper that prefers the v3 CM_* name and falls back
/// to the legacy CU_* name only when CM_* is unset or whitespace.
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
}

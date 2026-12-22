using System.IO;
using System.Text.Json;

namespace CmEngine;

internal sealed class PolicyGoldenVectorReport
{
    public bool Ok { get; init; }
    public int Passed { get; init; }
    public int Total { get; init; }
    public Dictionary<string, int> Counts { get; init; } = new();
    public Dictionary<string, object?> Results { get; init; } = new();
    public List<string> Mismatches { get; init; } = new();
}

internal static class PolicyGoldenVectors
{
    private static readonly JsonSerializerOptions VecJsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static string GetString(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out JsonElement value))
            return string.Empty;
        return value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : string.Empty;
    }

    private static string? GetNullableString(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out JsonElement value))
            return null;
        if (value.ValueKind == JsonValueKind.Null)
            return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static bool GetBool(JsonElement obj, string name)
    {
        return obj.ValueKind == JsonValueKind.Object &&
               obj.TryGetProperty(name, out JsonElement value) &&
               value.ValueKind == JsonValueKind.True;
    }

    private static IEnumerable<JsonElement> GetArray(JsonElement root, string name)
    {
        if (root.ValueKind == JsonValueKind.Object &&
            root.TryGetProperty(name, out JsonElement arr) &&
            arr.ValueKind == JsonValueKind.Array)
        {
            return arr.EnumerateArray();
        }
        return Array.Empty<JsonElement>();
    }

    public static PolicyGoldenVectorReport Run(string path)
    {
        string raw = File.ReadAllText(path);
        using JsonDocument doc = JsonDocument.Parse(raw);
        JsonElement root = doc.RootElement;

        var mismatches = new List<string>();
        var results = new Dictionary<string, object?>();
        var counts = new Dictionary<string, int>();
        int passed = 0;
        int total = 0;

        var textResults = new Dictionary<string, object?>();
        int textCount = 0;
        foreach (JsonElement v in GetArray(root, "text"))
        {
            string id = GetString(v, "id");
            string input = GetString(v, "input");
            string expectedNorm = GetString(v, "normalize");
            string expectedFold = GetString(v, "fold");
            bool expectedL3 = GetBool(v, "isL3Sensitive");
            bool expectedGuard = GetBool(v, "isGuardTarget");
            string norm = PolicyGuard.NormalizeForPolicy(input);
            string folded = PolicyGuard.FoldConfusables(input);
            bool l3 = PolicyGuard.IsL3SensitiveText(input);
            bool guard = PolicyGuard.IsGuardTarget(input);
            bool ok = norm == expectedNorm && folded == expectedFold &&
                      l3 == expectedL3 && guard == expectedGuard;
            if (!ok)
            {
                mismatches.Add(
                    $"text:{id}: expected normalize={expectedNorm} fold={expectedFold} " +
                    $"isL3Sensitive={expectedL3} isGuardTarget={expectedGuard}; got normalize={norm} " +
                    $"fold={folded} isL3Sensitive={l3} isGuardTarget={guard}");
            }
            textResults[id] = new
            {
                normalize = norm,
                fold = folded,
                isL3Sensitive = l3,
                isGuardTarget = guard,
                passed = ok
            };
            textCount++;
            total++;
            if (ok) passed++;
        }
        counts["text"] = textCount;
        results["text"] = textResults;

        var pathResults = new Dictionary<string, object?>();
        int pathCount = 0;
        foreach (JsonElement v in GetArray(root, "pathNormalization"))
        {
            string id = GetString(v, "id");
            string input = GetString(v, "input");
            string expected = GetString(v, "normalized");
            string actual = AppIdentityService.NormalizeExePath(input);
            bool ok = actual == expected;
            if (!ok)
                mismatches.Add($"pathNormalization:{id}: expected={expected} got={actual}");
            pathResults[id] = new { normalized = actual, passed = ok };
            pathCount++;
            total++;
            if (ok) passed++;
        }
        counts["pathNormalization"] = pathCount;
        results["pathNormalization"] = pathResults;

        var actionResults = new Dictionary<string, object?>();
        int actionCount = 0;
        foreach (JsonElement v in GetArray(root, "actions"))
        {
            string id = GetString(v, "id");
            var (level, reason) = PolicyGuard.ClassifyAction(
                GetString(v, "processName"),
                GetString(v, "windowTitle"),
                GetString(v, "controlType"),
                GetString(v, "elementName"),
                GetString(v, "automationId"),
                GetString(v, "valuePreview"),
                GetString(v, "action"),
                GetString(v, "value"),
                stateDir: null);
            string expectedLevel = GetString(v, "level");
            string expectedReason = GetString(v, "reason");
            bool ok = level == expectedLevel && reason == expectedReason;
            if (!ok)
            {
                mismatches.Add(
                    $"actions:{id}: expected={expectedLevel}|{expectedReason} got={level}|{reason}");
            }
            actionResults[id] = new
            {
                level,
                reason,
                passed = ok
            };
            actionCount++;
            total++;
            if (ok) passed++;
        }
        counts["actions"] = actionCount;
        results["actions"] = actionResults;

        var appRuleResults = new Dictionary<string, object?>();
        int appRuleCount = 0;
        foreach (JsonElement v in GetArray(root, "appRules"))
        {
            string id = GetString(v, "id");
            AppRulesPolicySettings settings;
            AppIdentityDto identity;
            try
            {
                settings = JsonSerializer.Deserialize<AppRulesPolicySettings>(
                    v.GetProperty("settings").GetRawText(), VecJsonOpts) ?? new AppRulesPolicySettings();
                identity = JsonSerializer.Deserialize<AppIdentityDto>(
                    v.GetProperty("identity").GetRawText(), VecJsonOpts)
                    ?? throw new InvalidOperationException("identity is required");
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                mismatches.Add($"appRules:{id}: invalid vector payload ({ex.Message})");
                appRuleResults[id] = new
                {
                    decision = "invalid",
                    ruleId = (string?)null,
                    reason = (string?)null,
                    passed = false
                };
                appRuleCount++;
                total++;
                continue;
            }

            bool isLaunch = GetBool(v, "isLaunch");
            var eval = AppIdentityService.EvaluateAppRules(settings, identity, isLaunch);
            string decision = eval.Decision;
            string? ruleId = eval.RuleId;
            string? reason = eval.Reason;
            string expectedDecision = GetString(v, "decision");
            string? expectedRuleId = GetNullableString(v, "ruleId");
            string? expectedReason = GetNullableString(v, "reason");
            bool ok = decision == expectedDecision &&
                      ruleId == expectedRuleId &&
                      reason == expectedReason;
            if (!ok)
            {
                mismatches.Add(
                    $"appRules:{id}: expected={expectedDecision}|{expectedRuleId ?? "<null>"}|{expectedReason ?? "<null>"} " +
                    $"got={decision}|{ruleId ?? "<null>"}|{reason ?? "<null>"}");
            }
            appRuleResults[id] = new
            {
                decision,
                ruleId,
                reason,
                passed = ok
            };
            appRuleCount++;
            total++;
            if (ok) passed++;
        }
        counts["appRules"] = appRuleCount;
        results["appRules"] = appRuleResults;

        return new PolicyGoldenVectorReport
        {
            Ok = mismatches.Count == 0 && total > 0,
            Passed = passed,
            Total = total,
            Counts = counts,
            Results = results,
            Mismatches = mismatches
        };
    }
}

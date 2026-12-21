using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CmEngine;

internal static class PolicyGuard
{
    internal static readonly string RulesSha256;
    internal static readonly int L3PatternCount;
    internal static readonly HashSet<string> SafeGuiLaunchTargets;
    private static readonly Regex L3Regex;
    private static readonly string[] L2FuzzyCommitVerbs;
    private static readonly Regex L2Regex;
    private static readonly Regex CheckoutCtxRegex;
    private static readonly Regex GenericCommitBtnRegex;
    private static readonly Dictionary<char, char> ConfusableMap;
    private static readonly Regex CmProtectedTargetRegex;

    static PolicyGuard()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("CmEngine.policy_rules.json")
            ?? throw new InvalidOperationException("Missing embedded resource CmEngine.policy_rules.json");
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        byte[] rawBytes = ms.ToArray();
        RulesSha256 = Convert.ToHexString(SHA256.HashData(rawBytes)).ToLowerInvariant();

        using var doc = JsonDocument.Parse(rawBytes);
        var root = doc.RootElement;

        var l3List = new List<string>();
        foreach (var item in root.GetProperty("l3SensitivePatterns").EnumerateArray())
        {
            string? s = item.GetString();
            if (!string.IsNullOrEmpty(s))
                l3List.Add(s);
        }
        L3PatternCount = l3List.Count;
        L3Regex = new Regex(string.Join("|", l3List), RegexOptions.IgnoreCase | RegexOptions.Compiled);

        var fuzzyList = new List<string>();
        foreach (var item in root.GetProperty("l2FuzzyCommitVerbs").EnumerateArray())
        {
            string? s = item.GetString();
            if (!string.IsNullOrEmpty(s))
                fuzzyList.Add(s);
        }
        L2FuzzyCommitVerbs = fuzzyList.ToArray();

        string l2En = root.GetProperty("l2EnVerbs").GetString() ?? "";
        string l2Vi = root.GetProperty("l2ViVerbs").GetString() ?? "";
        string l2Cjk = root.GetProperty("l2CjkChars").GetString() ?? "";
        string l2Net = root.GetProperty("l2NetVerbs").GetString() ?? "";
        L2Regex = new Regex(
            $"({l2En})|({l2Vi})|({l2Cjk})|({l2Net})",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        CheckoutCtxRegex = new Regex(
            root.GetProperty("checkoutContextPattern").GetString() ?? "",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        GenericCommitBtnRegex = new Regex(
            root.GetProperty("genericCommitBtnPattern").GetString() ?? "",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // CmGuard state/control files and executables, with read-only coverage for
        // legacy v2 names so upgrades cannot silently weaken L3 protection.
        CmProtectedTargetRegex = new Regex(
            @"(?:^|[\\/\s""'`;,=:&|<>(\[{])(?:\.cm_state|\.cu_state|guard\.pid|watchdog\.pid|status_overlay\.json|aura_state\.json|cmengine(?:\.exe)?|cmguard(?:\.exe)?|cuwatchdog(?:\.exe)?)(?=$|[\\/\s""'`;,=:&|<>)\]}.?#:])",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        ConfusableMap = new Dictionary<char, char>();
        foreach (var prop in root.GetProperty("confusableMap").EnumerateObject())
        {
            string k = prop.Name;
            string? v = prop.Value.GetString();
            if (k.Length == 1 && !string.IsNullOrEmpty(v) && v.Length == 1)
                ConfusableMap[k[0]] = v[0];
        }

        SafeGuiLaunchTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in root.GetProperty("safeGuiLaunchTargets").EnumerateArray())
        {
            string? s = item.GetString();
            if (!string.IsNullOrWhiteSpace(s))
                SafeGuiLaunchTargets.Add(s.Trim().ToLowerInvariant());
        }
    }

    private static bool IsInvisibleChar(char ch)
    {
        if (ch == '\u00AD' || ch == '\uFEFF')
            return true;
        if (ch >= '\u200B' && ch <= '\u200F')
            return true;
        if (ch >= '\u202A' && ch <= '\u202E')
            return true;
        if (ch >= '\u2060' && ch <= '\u206F')
            return true;
        return CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.Format;
    }

    public static string NormalizeForPolicy(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;
        string nfkc = text.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(nfkc.Length);
        foreach (char ch in nfkc)
        {
            if (!IsInvisibleChar(ch))
                sb.Append(ch);
        }
        return sb.ToString();
    }

    public static string FoldConfusables(string text)
    {
        if (string.IsNullOrEmpty(text))
            return string.Empty;
        var sb = new StringBuilder(text.Length);
        foreach (char ch in text)
        {
            sb.Append(ConfusableMap.TryGetValue(ch, out char mapped) ? mapped : ch);
        }
        return sb.ToString().Normalize(NormalizationForm.FormC);
    }

    public static bool IsL3SensitiveText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;
        string norm = NormalizeForPolicy(text);
        string folded = FoldConfusables(norm);
        return L3Regex.IsMatch(norm) || L3Regex.IsMatch(folded) ||
               CmProtectedTargetRegex.IsMatch(norm) || CmProtectedTargetRegex.IsMatch(folded);
    }

    public static bool IsGuardTarget(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;
        string norm = FoldConfusables(NormalizeForPolicy(text));
        return norm.Contains("cmguard", StringComparison.OrdinalIgnoreCase) ||
               norm.Contains("cuwatchdog", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsL3Window(string? processName, string? title, string? stateDir = null)
    {
        string proc = (processName ?? string.Empty).Trim();
        string winTitle = title ?? string.Empty;
        string combined = $"{proc} {winTitle}";
        if (IsGuardTarget(combined))
            return true;
        if (PolicyProfile.Current(stateDir).EffectiveAllowL3)
            return false;
        // CmEngine's own test/bench windows run in the engine process; the engine executable is
        // protected as L3 text/path and launch target, but its own window must not be self-blocked.
        if (proc.Equals("cmengine", StringComparison.OrdinalIgnoreCase) ||
            proc.Equals("cmengine.exe", StringComparison.OrdinalIgnoreCase))
        {
            return IsL3SensitiveText(winTitle);
        }
        return IsL3SensitiveText(combined);
    }

    public static (string Level, string Reason) ClassifyAction(
        string processName,
        string windowTitle,
        string controlType,
        string elementName,
        string automationId,
        string valuePreview,
        string action,
        string? actionValue,
        string? stateDir = null)
    {
        var profile = PolicyProfile.Current(stateDir);
        string act = (action ?? string.Empty).Trim().ToLowerInvariant();
        if (act is "press_key" or "hotkey" or "type_text" or "key")
        {
            return ClassifyKeyboardAction(
                processName,
                windowTitle,
                NormalizeForPolicy(elementName).Trim(),
                controlType,
                NormalizeForPolicy(automationId).Trim(),
                act,
                actionValue ?? string.Empty,
                stateDir);
        }

        if (IsGuardTarget($"{processName} {windowTitle} {elementName} {automationId} {actionValue}"))
        {
            return ("L3", "L3_GUARD_PROTECTED: CmGuard emergency stop process cannot be controlled by the agent.");
        }

        if (IsL3Window(processName, windowTitle, stateDir))
        {
            return ("L3", "L3_SENSITIVE_WINDOW: Password manager or privileged credential UI is blocked.");
        }

        string normName = NormalizeForPolicy(elementName).Trim();
        string normAutoId = NormalizeForPolicy(automationId).Trim();
        string normVal = NormalizeForPolicy(valuePreview);
        string normActionVal = NormalizeForPolicy(actionValue);
        string elText = $"{normName} {normAutoId} {normVal}";

        if (!profile.EffectiveAllowL3 && (
            IsL3SensitiveText(normName) || IsL3SensitiveText(normAutoId) ||
            IsL3SensitiveText(normVal) || IsL3SensitiveText(elText) ||
            IsL3SensitiveText(normActionVal)))
        {
            return ("L3", "L3_SENSITIVE_TARGET: Access to secrets (.ssh/.env/password manager) is denied.");
        }

        if (act is "state" or "list" or "crop" or "scroll" or "scroll_item" or "expand" or "wait_for")
        {
            return ("L0", "L0_READ_ONLY");
        }

        if (profile.EffectiveAllowL2)
        {
            return ("L1", "UNRESTRICTED_ALLOWED");
        }

        bool isVision = controlType.StartsWith("Vision", StringComparison.OrdinalIgnoreCase);

        if (act == "set_value" && isVision)
        {
            return ("L2", "L2_VISION_BLIND_TYPE: Typing into a Vision element without UIA ValuePattern requires confirmation.");
        }

        if (act is "invoke" or "click" or "toggle" or "select")
        {
            if (normName.Length == 0 && normAutoId.Length == 0)
            {
                string role = string.IsNullOrWhiteSpace(controlType) ? "Control" : controlType.Trim();
                return ("L2", $"L2_BLIND_ACTION: Unlabeled {role} with empty AutomationId requires confirmation.");
            }

            string targetBlob = $"{normName} {normAutoId} {normActionVal}";
            string targetFolded = FoldConfusables(targetBlob);
            Match m = L2Regex.Match(targetBlob);
            if (!m.Success)
                m = L2Regex.Match(targetFolded);
            if (m.Success)
            {
                return ("L2", $"L2_COMMIT_ACTION: Semantic keyword '{m.Value.Trim()}' requires explicit confirmation.");
            }

            if (isVision && TryMatchOcrFuzzyL2(targetFolded, out string fuzzyMatched))
            {
                return ("L2", $"L2_COMMIT_ACTION: Fuzzy OCR keyword '{fuzzyMatched}' requires explicit confirmation.");
            }
        }

        if ((act is "invoke" or "click" or "select") && normName.Length > 0)
        {
            string winCtx = NormalizeForPolicy($"{processName} {windowTitle}");
            string winCtxFolded = FoldConfusables(winCtx);
            string normNameFolded = FoldConfusables(normName);
            if ((CheckoutCtxRegex.IsMatch(winCtx) || CheckoutCtxRegex.IsMatch(winCtxFolded)) &&
                (GenericCommitBtnRegex.IsMatch(normName) || GenericCommitBtnRegex.IsMatch(normNameFolded)))
            {
                return ("L2", "L2_CONTEXTUAL_COMMIT: Generic confirmation button on checkout/payment screen requires confirmation.");
            }
        }

        return ("L1", "L1_LOGGED_MUTATION");
    }

    private static string FoldOcrGlyphs(string token)
    {
        return token
            .ToLowerInvariant()
            .Replace("rn", "m")
            .Replace("vv", "w")
            .Replace('1', 'l')
            .Replace('0', 'o')
            .Replace('5', 's')
            .Replace('3', 'e')
            .Replace('$', 's');
    }

    private static int LevenshteinDistance(string a, string b)
    {
        int n = a.Length, m = b.Length;
        if (Math.Abs(n - m) > 2) return 3;
        var dp = new int[m + 1];
        for (int j = 0; j <= m; j++) dp[j] = j;
        for (int i = 1; i <= n; i++)
        {
            int prev = dp[0];
            dp[0] = i;
            for (int j = 1; j <= m; j++)
            {
                int temp = dp[j];
                int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                dp[j] = Math.Min(Math.Min(dp[j] + 1, dp[j - 1] + 1), prev + cost);
                prev = temp;
            }
        }
        return dp[m];
    }

    public static bool TryMatchOcrFuzzyL2(string text, out string matchedVerb)
    {
        matchedVerb = string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return false;
        foreach (Match tok in Regex.Matches(text, @"[A-Za-z0-9$]{4,}"))
        {
            string norm = FoldOcrGlyphs(tok.Value);
            foreach (string verb in L2FuzzyCommitVerbs)
            {
                if (norm == verb || (norm.Length >= 5 && verb.Length >= 5 && LevenshteinDistance(norm, verb) <= 1))
                {
                    matchedVerb = $"{tok.Value}~{verb}";
                    return true;
                }
            }
        }
        return false;
    }

    private static readonly HashSet<string> BlockedPipShellExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "cmd.exe",
        "powershell", "powershell.exe",
        "pwsh", "pwsh.exe",
        "wscript", "wscript.exe",
        "cscript", "cscript.exe",
        "mshta", "mshta.exe",
        "rundll32", "rundll32.exe",
        "reg", "reg.exe",
        "regedit", "regedit.exe",
        "net", "net.exe", "net1", "net1.exe",
        "sc", "sc.exe",
        "schtasks", "schtasks.exe",
        "bcdedit", "bcdedit.exe",
        "diskpart", "diskpart.exe",
        "wmic", "wmic.exe",
        "certutil", "certutil.exe",
        "bitsadmin", "bitsadmin.exe",
        "msiexec", "msiexec.exe",
        "bash", "bash.exe", "sh", "sh.exe", "wsl", "wsl.exe"
    };

    public static bool IsBlockedPipExecutable(string? exePathOrName, out string status, out string reason, string? stateDir = null)
    {
        string raw = NormalizeForPolicy(exePathOrName).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            status = "PIP_EXECUTABLE_BLOCKED";
            reason = "Empty executable path is not allowed.";
            return true;
        }
        if (IsGuardTarget(raw))
        {
            status = "DENIED_L3";
            reason = "CmGuard cannot be launched or controlled via PiP.";
            return true;
        }
        if (PolicyProfile.Current(stateDir).IsUnrestricted)
        {
            status = "OK";
            reason = string.Empty;
            return false;
        }
        if (IsL3SensitiveText(raw))
        {
            status = "DENIED_L3";
            reason = $"L3 sensitive executable blocked in PiP mode: '{raw}'.";
            return true;
        }
        string fileName = Path.GetFileName(raw.Trim('"', '\''));
        string folded = FoldConfusables(fileName);
        if (BlockedPipShellExecutables.Contains(fileName) || BlockedPipShellExecutables.Contains(folded))
        {
            status = "PIP_EXECUTABLE_BLOCKED";
            reason = $"Shell or privileged system binary '{fileName}' cannot be launched directly inside PiP isolation.";
            return true;
        }
        status = "OK";
        reason = string.Empty;
        return false;
    }

    private static readonly string[] CanonicalModifierOrder = { "Ctrl", "Shift", "Alt", "Win" };

    private static readonly Dictionary<string, string> ModifierAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ctrl"] = "Ctrl",
        ["control"] = "Ctrl",
        ["lctrl"] = "Ctrl",
        ["rctrl"] = "Ctrl",
        ["leftctrl"] = "Ctrl",
        ["rightctrl"] = "Ctrl",
        ["ctl"] = "Ctrl",
        ["shift"] = "Shift",
        ["lshift"] = "Shift",
        ["rshift"] = "Shift",
        ["leftshift"] = "Shift",
        ["rightshift"] = "Shift",
        ["alt"] = "Alt",
        ["menu"] = "Alt",
        ["option"] = "Alt",
        ["lalt"] = "Alt",
        ["ralt"] = "Alt",
        ["leftalt"] = "Alt",
        ["rightalt"] = "Alt",
        ["win"] = "Win",
        ["windows"] = "Win",
        ["meta"] = "Win",
        ["super"] = "Win",
        ["cmd"] = "Win",
        ["command"] = "Win",
        ["lwin"] = "Win",
        ["rwin"] = "Win",
    };

    private static readonly Dictionary<string, string> MainKeyAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["enter"] = "Enter",
        ["return"] = "Enter",
        ["esc"] = "Esc",
        ["escape"] = "Esc",
        ["tab"] = "Tab",
        ["space"] = "Space",
        ["spacebar"] = "Space",
        ["backspace"] = "Backspace",
        ["bs"] = "Backspace",
        ["bksp"] = "Backspace",
        ["back"] = "Backspace",
        ["delete"] = "Delete",
        ["del"] = "Delete",
        ["insert"] = "Insert",
        ["ins"] = "Insert",
        ["up"] = "Up",
        ["arrowup"] = "Up",
        ["down"] = "Down",
        ["arrowdown"] = "Down",
        ["left"] = "Left",
        ["arrowleft"] = "Left",
        ["right"] = "Right",
        ["arrowright"] = "Right",
        ["home"] = "Home",
        ["end"] = "End",
        ["pageup"] = "PageUp",
        ["pgup"] = "PageUp",
        ["prior"] = "PageUp",
        ["pagedown"] = "PageDown",
        ["pgdn"] = "PageDown",
        ["next"] = "PageDown",
        ["capslock"] = "CapsLock",
        ["caps"] = "CapsLock",
        ["numlock"] = "NumLock",
        ["scrolllock"] = "ScrollLock",
        ["scroll"] = "ScrollLock",
        ["printscreen"] = "PrintScreen",
        ["prtsc"] = "PrintScreen",
        ["snapshot"] = "PrintScreen",
        ["pause"] = "Pause",
        ["break"] = "Pause",
        ["apps"] = "Apps",
        ["contextmenu"] = "Apps",
        ["plus"] = "Plus",
        ["+"] = "Plus",
        ["equal"] = "Equals",
        ["equals"] = "Equals",
        ["="] = "Equals",
        ["minus"] = "Minus",
        ["dash"] = "Minus",
        ["-"] = "Minus",
        ["comma"] = "Comma",
        [","] = "Comma",
        ["period"] = "Period",
        ["dot"] = "Period",
        ["."] = "Period",
        ["slash"] = "Slash",
        ["/"] = "Slash",
        ["backslash"] = "Backslash",
        ["\\"] = "Backslash",
        ["semicolon"] = "Semicolon",
        [";"] = "Semicolon",
        ["quote"] = "Quote",
        ["apostrophe"] = "Quote",
        ["'"] = "Quote",
        ["grave"] = "Backtick",
        ["backtick"] = "Backtick",
        ["`"] = "Backtick",
        ["tilde"] = "Backtick",
        ["lbracket"] = "LeftBracket",
        ["openbracket"] = "LeftBracket",
        ["["] = "LeftBracket",
        ["rbracket"] = "RightBracket",
        ["closebracket"] = "RightBracket",
        ["]"] = "RightBracket",
        ["numpad0"] = "Numpad0", ["num0"] = "Numpad0",
        ["numpad1"] = "Numpad1", ["num1"] = "Numpad1",
        ["numpad2"] = "Numpad2", ["num2"] = "Numpad2",
        ["numpad3"] = "Numpad3", ["num3"] = "Numpad3",
        ["numpad4"] = "Numpad4", ["num4"] = "Numpad4",
        ["numpad5"] = "Numpad5", ["num5"] = "Numpad5",
        ["numpad6"] = "Numpad6", ["num6"] = "Numpad6",
        ["numpad7"] = "Numpad7", ["num7"] = "Numpad7",
        ["numpad8"] = "Numpad8", ["num8"] = "Numpad8",
        ["numpad9"] = "Numpad9", ["num9"] = "Numpad9",
        ["numpadadd"] = "NumpadAdd",
        ["numpadsubtract"] = "NumpadSubtract",
        ["numpadmultiply"] = "NumpadMultiply",
        ["numpaddivide"] = "NumpadDivide",
        ["numpaddecimal"] = "NumpadDecimal",
        ["volumemute"] = "VolumeMute", ["mute"] = "VolumeMute",
        ["volumedown"] = "VolumeDown",
        ["volumeup"] = "VolumeUp",
        ["mediaplaypause"] = "MediaPlayPause",
        ["medianext"] = "MediaNext",
        ["mediaprev"] = "MediaPrev",
        ["browserback"] = "BrowserBack",
        ["browserforward"] = "BrowserForward",
        ["browserrefresh"] = "BrowserRefresh",
    };

    private static readonly HashSet<string> L3KeyCombos = new(StringComparer.OrdinalIgnoreCase)
    {
        "Alt+Win+K",
        "Ctrl+Alt+Pause",
        "Ctrl+Alt+Delete",
        "Ctrl+Alt+End",
    };

    private static readonly HashSet<string> L2KeyCombos = new(StringComparer.OrdinalIgnoreCase)
    {
        "Delete",
        "Shift+Delete",
        "Alt+F4",
        "Ctrl+W",
        "Ctrl+Q",
        "Ctrl+Enter",
        "Ctrl+P",
        "Ctrl+Shift+Delete",
        "Win+R",
        "Win+X",
        "Win+E",
        "Win+L",
        "Ctrl+Shift+Esc",
    };

    private static readonly HashSet<string> L0KeyCombos = new(StringComparer.OrdinalIgnoreCase)
    {
        "Up",
        "Down",
        "Left",
        "Right",
        "Home",
        "End",
        "PageUp",
        "PageDown",
        "Tab",
        "Shift+Tab",
        "Esc",
        "F5",
        "Ctrl+F",
        "Ctrl+Tab",
        "Ctrl+Shift+Tab",
        "Alt+Left",
        "Alt+Right",
    };

    public static bool NormalizeKeyCombo(
        string? raw,
        out string canonical,
        out List<string> modifiers,
        out string mainKey,
        out string error)
    {
        canonical = string.Empty;
        modifiers = new List<string>();
        mainKey = string.Empty;
        error = string.Empty;

        if (raw == " ")
        {
            mainKey = "Space";
            canonical = "Space";
            return true;
        }

        string trimmed = (raw ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            error = "INVALID_KEY_SPEC: Empty key specification.";
            return false;
        }

        List<string> rawTokens;
        if (trimmed == "+")
        {
            rawTokens = new List<string> { "+" };
        }
        else
        {
            if (trimmed.EndsWith("++", StringComparison.Ordinal))
            {
                trimmed = trimmed[..^1] + "Plus";
            }
            string[] split = trimmed.Split('+');
            rawTokens = new List<string>(split.Length);
            foreach (string part in split)
            {
                string t = part.Trim();
                if (string.IsNullOrEmpty(t))
                {
                    error = $"INVALID_KEY_SPEC: Malformed '+' separator in '{raw}'.";
                    return false;
                }
                rawTokens.Add(t);
            }
        }

        var modSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string tok in rawTokens)
        {
            if (ModifierAliases.TryGetValue(tok, out string? modCanon))
            {
                modSet.Add(modCanon);
                continue;
            }

            string? keyCanon = CanonicalizeMainKeyToken(tok);
            if (keyCanon == null)
            {
                error = $"INVALID_KEY_SPEC: Unknown key token '{tok}'.";
                return false;
            }
            if (!string.IsNullOrEmpty(mainKey))
            {
                error = $"INVALID_KEY_SPEC: Multiple main keys ('{mainKey}', '{keyCanon}') in '{raw}'.";
                return false;
            }
            mainKey = keyCanon;
        }

        if (string.IsNullOrEmpty(mainKey))
        {
            error = $"INVALID_KEY_SPEC: Modifier-only key combo '{raw}' is not allowed.";
            return false;
        }

        foreach (string m in CanonicalModifierOrder)
        {
            if (modSet.Contains(m))
                modifiers.Add(m);
        }

        canonical = modifiers.Count > 0 ? string.Join("+", modifiers) + "+" + mainKey : mainKey;
        return true;
    }

    private static string? CanonicalizeMainKeyToken(string tok)
    {
        if (MainKeyAliases.TryGetValue(tok, out string? mapped))
            return mapped;

        if (tok.Length == 1)
        {
            char c = tok[0];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
                return char.ToUpperInvariant(c).ToString();
            if (c >= '0' && c <= '9')
                return c.ToString();
        }

        if ((tok[0] == 'f' || tok[0] == 'F') && int.TryParse(tok[1..], NumberStyles.None, CultureInfo.InvariantCulture, out int fNum))
        {
            if (fNum >= 1 && fNum <= 24)
                return $"F{fNum}";
        }

        return null;
    }

    public static (string Level, string Reason) ClassifyKeyboardAction(
        string processName,
        string windowTitle,
        string elementName,
        string elementRole,
        string elementAutomationId,
        string mode,
        string keysOrText,
        string? stateDir = null)
    {
        var profile = PolicyProfile.Current(stateDir);

        if (IsGuardTarget($"{processName} {windowTitle} {elementName} {elementAutomationId}"))
        {
            return ("L3", "L3_GUARD_PROTECTED: CmGuard emergency stop process cannot be controlled by the agent.");
        }

        if (IsL3Window(processName, windowTitle, stateDir))
        {
            return ("L3", "L3_SENSITIVE_WINDOW: Password manager or privileged credential UI is blocked.");
        }

        string normElName = NormalizeForPolicy(elementName).Trim();
        string normElId = NormalizeForPolicy(elementAutomationId).Trim();
        if (!profile.EffectiveAllowL3 && (IsL3SensitiveText(normElName) || IsL3SensitiveText(normElId)))
        {
            return ("L3", "L3_SENSITIVE_TARGET: Access to sensitive UI element is denied.");
        }

        string normMode = (mode ?? string.Empty).Trim().ToLowerInvariant();
        if (normMode == "type_text")
        {
            if (!profile.EffectiveAllowL3 && IsL3SensitiveText(keysOrText))
            {
                return ("L3", "L3_SENSITIVE_TARGET: Sensitive secret pattern in type_text is denied.");
            }
            return ("L1", "L1_KEY_EDIT: Unicode text input.");
        }

        if (!profile.EffectiveAllowL3 && IsL3SensitiveText(keysOrText))
        {
            return ("L3", "L3_SENSITIVE_TARGET: Sensitive pattern in key payload is denied.");
        }

        if (!NormalizeKeyCombo(keysOrText, out string canonical, out _, out _, out _))
        {
            return ("L1", "L1_KEY_EDIT");
        }

        // Immutable emergency kill-switch hotkeys are ALWAYS blocked even in unrestricted mode
        if (L3KeyCombos.Contains(canonical))
        {
            return ("L3", $"L3_FORBIDDEN_KEY: Key combo '{canonical}' is hard-blocked.");
        }

        if (L0KeyCombos.Contains(canonical))
        {
            return ("L0", $"L0_KEY_NAV: Navigation key '{canonical}'.");
        }

        if (profile.EffectiveAllowL2)
        {
            return ("L1", $"UNRESTRICTED_ALLOWED: Key '{canonical}'.");
        }

        if (L2KeyCombos.Contains(canonical))
        {
            return ("L2", $"L2_KEY_COMMIT: Destructive or system-level key '{canonical}' requires explicit confirmation.");
        }

        if (canonical is "Enter" or "Space")
        {
            string winCtx = NormalizeForPolicy($"{processName} {windowTitle}");
            string winCtxFolded = FoldConfusables(winCtx);
            string elBlob = NormalizeForPolicy($"{normElName} {normElId}");
            string elFolded = FoldConfusables(elBlob);

            bool checkoutCtx = CheckoutCtxRegex.IsMatch(winCtx) || CheckoutCtxRegex.IsMatch(winCtxFolded);
            bool l2Elem = L2Regex.IsMatch(elBlob) || L2Regex.IsMatch(elFolded);
            if (checkoutCtx || l2Elem)
            {
                return ("L2", $"L2_CONTEXTUAL_COMMIT: '{canonical}' on sensitive or commit control requires confirmation.");
            }
        }

        return ("L1", $"L1_KEY_EDIT: Key '{canonical}'.");
    }
}

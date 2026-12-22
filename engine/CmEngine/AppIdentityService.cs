using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace CmEngine;

public sealed record AppIdentitySelfTestReport(
    bool Ok,
    Dictionary<string, bool> Checks,
    AppIdentityDto? NotepadSample,
    AppIdentityDto? UnsignedSample
);

internal static class AppIdentityService
{
    private const int CacheCapacity = 256;

    private sealed record ProcessCacheEntry(string ExePath, string? Aumid, int ParentPid);

    private sealed record FileTrustCacheEntry(
        string Sha256,
        bool Signed,
        string SignatureSource,
        string? Publisher,
        string? ProductName,
        string? SignerThumbprint,
        string? TrustStatusHex,
        string DisplayName
    );

    private sealed class BoundedCache<TKey, TValue> where TKey : notnull
    {
        private readonly int _capacity;
        private readonly Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>> _map = new();
        private readonly LinkedList<(TKey Key, TValue Value)> _order = new();
        private readonly object _lock = new();

        public BoundedCache(int capacity)
        {
            _capacity = capacity;
        }

        public bool TryGet(TKey key, out TValue value)
        {
            lock (_lock)
            {
                if (_map.TryGetValue(key, out var node))
                {
                    _order.Remove(node);
                    _order.AddLast(node);
                    value = node.Value.Value;
                    return true;
                }
                value = default!;
                return false;
            }
        }

        public void Set(TKey key, TValue value)
        {
            lock (_lock)
            {
                if (_map.TryGetValue(key, out var existing))
                {
                    _order.Remove(existing);
                    _map.Remove(key);
                }
                var node = new LinkedListNode<(TKey Key, TValue Value)>((key, value));
                _order.AddLast(node);
                _map[key] = node;
                while (_map.Count > _capacity)
                {
                    var oldest = _order.First;
                    if (oldest == null)
                        break;
                    _order.RemoveFirst();
                    _map.Remove(oldest.Value.Key);
                }
            }
        }
    }

    // Level 1: process identity (pid + create time avoids PID-reuse collisions).
    private static readonly BoundedCache<(int Pid, long CreateTimeTicks), ProcessCacheEntry> s_processCache =
        new(CacheCapacity);

    // Level 2: file trust (normalized path + size + mtime prevents stale trust after modification).
    private static readonly BoundedCache<(string NormalizedExePath, long FileSize, long LastWriteTimeUtcTicks), FileTrustCacheEntry> s_fileTrustCache =
        new(CacheCapacity);

    public static string NormalizeExePath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        string s = raw.Trim();
        s = s.Trim('"').Trim();
        if (s.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            s = @"\\" + s[8..];
        else if (s.StartsWith(@"\\?\", StringComparison.Ordinal))
            s = s[4..];

        s = s.Replace('/', '\\');

        try
        {
            if (Path.IsPathRooted(s))
                s = Path.GetFullPath(s);
        }
        catch
        {
            // Keep the normalized form we already have.
        }

        s = s.Replace('/', '\\');
        return s.ToLowerInvariant();
    }

    public static AppIdentityDto ResolveForWindow(IntPtr hwnd)
    {
        uint pid = 0;
        if (hwnd != IntPtr.Zero)
            _ = Win32Native.GetWindowThreadProcessId(hwnd, out pid);
        if (pid == 0)
            return UnavailableProcessIdentity(0);

        var identity = ResolveForPid((int)pid);
        if (IsApplicationFrameHost(identity.ProcessName))
        {
            int hostPid = (int)pid;
            int childPid = FindUwpChildPid(hwnd, hostPid);
            if (childPid > 0 && childPid != hostPid)
            {
                var child = ResolveForPid(childPid);
                return child with { HostPid = hostPid };
            }
        }
        return identity;
    }

    public static AppIdentityDto ResolveForPid(int pid)
    {
        if (pid <= 0)
            return UnavailableProcessIdentity(pid);
        if (!Win32Native.TryQueryProcessBasics(pid, out string exePath, out long createTimeTicks, out string? aumid))
            return UnavailableProcessIdentity(pid);

        var key = (pid, createTimeTicks);
        ProcessCacheEntry entry;
        if (!s_processCache.TryGet(key, out ProcessCacheEntry? cached) || cached == null)
        {
            int parentPid = Win32Native.TryGetVerifiedParentPid(pid, createTimeTicks, out int verifiedParent)
                ? verifiedParent
                : 0;
            entry = new ProcessCacheEntry(exePath, aumid, parentPid);
            s_processCache.Set(key, entry);
        }
        else
        {
            entry = cached;
        }

        string processName = string.Empty;
        try
        {
            processName = Path.GetFileName(entry.ExePath);
        }
        catch
        {
            processName = string.Empty;
        }
        if (string.IsNullOrWhiteSpace(processName))
            processName = Win32Native.SafeGetProcessName(pid);

        var fileIdentity = ResolveForExePath(entry.ExePath);
        return fileIdentity with
        {
            Pid = pid,
            CreateTimeTicks = createTimeTicks,
            ExePath = entry.ExePath,
            NormalizedExePath = NormalizeExePath(entry.ExePath),
            ProcessName = processName,
            Aumid = entry.Aumid,
            ParentPid = entry.ParentPid
        };
    }

    public static AppIdentityDto ResolveForExePath(string exePath)
    {
        string rawPath = (exePath ?? string.Empty).Trim();
        string normalized = NormalizeExePath(rawPath);

        string fallbackProcessName = "unknown.exe";
        try
        {
            string fileName = Path.GetFileName(rawPath);
            if (!string.IsNullOrWhiteSpace(fileName))
                fallbackProcessName = fileName;
        }
        catch
        {
            // keep fallback
        }

        string fallbackDisplay = fallbackProcessName;
        try
        {
            string stem = Path.GetFileNameWithoutExtension(rawPath);
            if (!string.IsNullOrWhiteSpace(stem))
                fallbackDisplay = stem;
        }
        catch
        {
            // keep fallback
        }

        if (string.IsNullOrWhiteSpace(rawPath) || !File.Exists(rawPath))
            return UnavailableFileIdentity(rawPath, normalized, fallbackProcessName, fallbackDisplay);

        long fileSize;
        long mtimeTicks;
        try
        {
            var fi = new FileInfo(rawPath);
            fileSize = fi.Length;
            mtimeTicks = fi.LastWriteTimeUtc.Ticks;
        }
        catch
        {
            return UnavailableFileIdentity(rawPath, normalized, fallbackProcessName, fallbackDisplay);
        }

        var key = (normalized, fileSize, mtimeTicks);
        FileTrustCacheEntry entry;
        if (!s_fileTrustCache.TryGet(key, out FileTrustCacheEntry? cached) || cached == null)
        {
            string sha256;
            try
            {
                sha256 = ComputeFileSha256Hex(rawPath);
            }
            catch
            {
                return UnavailableFileIdentity(rawPath, normalized, fallbackProcessName, fallbackDisplay);
            }
            if (string.IsNullOrWhiteSpace(sha256) || sha256.Length != 64)
                return UnavailableFileIdentity(rawPath, normalized, fallbackProcessName, fallbackDisplay);

            WinTrustSignatureInfo trust = Win32Native.VerifyAuthenticodeOffline(rawPath);
            bool signed = trust.Signed;
            string? publisher = null;
            string? productName = null;
            string? thumbprint = null;
            string? trustStatusHex = null;
            string signatureSource;

            string? fileDescription = null;
            string? versionProductName = null;
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(rawPath);
                if (!string.IsNullOrWhiteSpace(vi.FileDescription))
                    fileDescription = vi.FileDescription.Trim();
                if (!string.IsNullOrWhiteSpace(vi.ProductName))
                    versionProductName = vi.ProductName.Trim();
            }
            catch
            {
                // Version metadata is optional display metadata only.
            }

            if (signed)
            {
                signatureSource = trust.SignatureSource is "embedded" or "catalog" ? trust.SignatureSource : "embedded";
                publisher = string.IsNullOrWhiteSpace(trust.Publisher) ? null : trust.Publisher.Trim();
                thumbprint = string.IsNullOrWhiteSpace(trust.SignerThumbprint) ? null : trust.SignerThumbprint.Trim();
                // Fail-closed: only trust VersionInfo metadata when Authenticode verification succeeded.
                productName = versionProductName;
            }
            else
            {
                signatureSource = string.Equals(trust.SignatureSource, "invalid", StringComparison.OrdinalIgnoreCase)
                    ? "invalid"
                    : "unsigned";
                trustStatusHex = trust.TrustStatusHex;
                publisher = null;
                productName = null;
                thumbprint = null;
            }

            string displayName = !string.IsNullOrWhiteSpace(productName)
                ? productName!
                : (!string.IsNullOrWhiteSpace(fileDescription) ? fileDescription! : fallbackDisplay);

            entry = new FileTrustCacheEntry(
                sha256,
                signed,
                signatureSource,
                publisher,
                productName,
                thumbprint,
                trustStatusHex,
                displayName);
            s_fileTrustCache.Set(key, entry);
        }
        else
        {
            entry = cached;
        }

        return new AppIdentityDto(
            Pid: 0,
            CreateTimeTicks: 0,
            ExePath: rawPath,
            NormalizedExePath: normalized,
            ProcessName: fallbackProcessName,
            DisplayName: entry.DisplayName,
            Sha256: entry.Sha256,
            Signed: entry.Signed,
            SignatureSource: entry.SignatureSource,
            Publisher: entry.Publisher,
            ProductName: entry.ProductName,
            SignerThumbprint: entry.SignerThumbprint,
            Aumid: null,
            TrustStatusHex: entry.TrustStatusHex,
            ParentPid: 0,
            HostPid: null);
    }

    public static (string Decision, string? RuleId, string? Reason) EvaluateAppRules(
        AppRulesPolicySettings settings,
        AppIdentityDto identity,
        bool isLaunch = false)
    {
        if (settings is null || settings.Rules is null || identity is null)
            return ("none", null, null);

        int bestSpecificity = -1;
        (string Decision, string? RuleId, string? Reason)? best = null;

        foreach (var rule in settings.Rules)
        {
            if (rule is null)
                continue;
            if (!RuleMatches(rule, identity, out int specificity))
                continue;

            string access = NormalizeRuleAccess(rule.Access);
            bool launchBlocked = isLaunch && rule.Launch == false;
            string effective = launchBlocked ? "deny" : access;
            string? ruleId = string.IsNullOrWhiteSpace(rule.Id) ? null : rule.Id.Trim();
            string reason = launchBlocked
                ? "launch_denied_by_rule"
                : effective switch
                {
                    "deny" => "matched_deny_rule",
                    "prompt" => "matched_prompt_rule",
                    _ => "matched_allow_rule"
                };

            // Global deny override: any matching deny wins immediately.
            if (effective == "deny")
                return ("deny", ruleId, reason);

            // Highest specificity wins; on ties, prompt beats allow (fail-closed).
            bool better = best == null
                || specificity > bestSpecificity
                || (specificity == bestSpecificity && effective == "prompt" && best.Value.Decision == "allow");
            if (better)
            {
                bestSpecificity = specificity;
                best = (effective, ruleId, reason);
            }
        }

        if (best == null)
            return ("none", null, null);
        return best.Value;
    }

    private static string NormalizeRuleAccess(string? raw)
    {
        string value = (raw ?? string.Empty).Trim().ToLowerInvariant();
        return value is "allow" or "deny" or "prompt" ? value : "prompt";
    }

    private static bool RuleMatches(AppRuleEntryDto rule, AppIdentityDto identity, out int specificity)
    {
        specificity = 0;
        var match = rule.Match;
        if (match is null)
            return false;

        bool hasAumid = !string.IsNullOrWhiteSpace(match.Aumid);
        bool hasExe = !string.IsNullOrWhiteSpace(match.Exe);
        bool hasPublisher = !string.IsNullOrWhiteSpace(match.Publisher);
        bool hasProduct = !string.IsNullOrWhiteSpace(match.Product);
        bool hasSha256 = !string.IsNullOrWhiteSpace(match.Sha256);
        if (!hasAumid && !hasExe && !hasPublisher && !hasProduct && !hasSha256)
            return false;

        if (hasAumid)
        {
            if (!string.Equals(identity.Aumid?.Trim(), match.Aumid!.Trim(), StringComparison.OrdinalIgnoreCase))
                return false;
            specificity += 3;
        }

        if (hasExe)
        {
            string ruleExe = NormalizeExePath(match.Exe);
            if (ruleExe.Length == 0 ||
                !string.Equals(ruleExe, identity.NormalizedExePath, StringComparison.OrdinalIgnoreCase))
                return false;
            specificity += 2;
        }

        if (hasSha256)
        {
            if (!string.Equals(identity.Sha256.Trim(), match.Sha256!.Trim(), StringComparison.OrdinalIgnoreCase))
                return false;
            specificity += 4;
        }

        if (hasPublisher)
        {
            if (!identity.Signed ||
                !string.Equals(identity.Publisher?.Trim(), match.Publisher!.Trim(), StringComparison.OrdinalIgnoreCase))
                return false;
            specificity += 2;
        }

        if (hasProduct)
        {
            if (!identity.Signed ||
                !string.Equals(identity.ProductName?.Trim(), match.Product!.Trim(), StringComparison.OrdinalIgnoreCase))
                return false;
            specificity += 1;
        }

        return true;
    }

    public static AppIdentitySelfTestReport RunSelfTest()
    {
        var checks = new Dictionary<string, bool>
        {
            ["notepadSigned"] = false,
            ["unsignedTempBinary"] = false,
            ["cacheInvalidatesOnModify"] = false,
            ["currentProcessIdentity"] = false,
            ["ruleEmptyMatchIgnored"] = false,
            ["ruleUnsignedCannotMatchPublisherOrProduct"] = false,
            ["ruleDenyBeatsAllow"] = false,
            ["ruleSpecificityAndPromptTieBreak"] = false,
            ["ruleLaunchFalseBlocksLaunch"] = false
        };

        AppIdentityDto? notepadSample = null;
        AppIdentityDto? unsignedSample = null;
        string tempExe = string.Empty;

        try
        {
            string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string notepadPath = string.IsNullOrWhiteSpace(systemDir)
                ? @"C:\Windows\System32\notepad.exe"
                : Path.Combine(systemDir, "notepad.exe");
            if (!File.Exists(notepadPath))
                notepadPath = @"C:\Windows\System32\notepad.exe";

            AppIdentityDto notepadId = ResolveForExePath(notepadPath);
            notepadSample = notepadId;
            checks["notepadSigned"] = notepadId.Signed
                && (notepadId.SignatureSource is "catalog" or "embedded")
                && !string.IsNullOrWhiteSpace(notepadId.Publisher)
                && notepadId.Sha256.Length == 64;

            tempExe = Path.Combine(
                Path.GetTempPath(),
                $"cu_app_identity_selftest_{Guid.NewGuid():N}.exe");
            byte[] dummy = new byte[256];
            for (int i = 0; i < dummy.Length; i++)
                dummy[i] = (byte)(i & 0xFF);
            dummy[0] = (byte)'M';
            dummy[1] = (byte)'Z';
            File.WriteAllBytes(tempExe, dummy);

            AppIdentityDto unsignedId = ResolveForExePath(tempExe);
            unsignedSample = unsignedId;
            string initialSha = unsignedId.Sha256;
            checks["unsignedTempBinary"] = !unsignedId.Signed
                && unsignedId.Publisher == null
                && unsignedId.ProductName == null
                && unsignedId.Sha256.Length == 64;

            using (var fs = new FileStream(
                tempExe,
                FileMode.Append,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete))
            {
                fs.Write(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, 0, 4);
            }
            AppIdentityDto modifiedId = ResolveForExePath(tempExe);
            checks["cacheInvalidatesOnModify"] = !modifiedId.Signed
                && modifiedId.Sha256.Length == 64
                && !string.Equals(modifiedId.Sha256, initialSha, StringComparison.OrdinalIgnoreCase);

            AppIdentityDto selfId = ResolveForPid(Environment.ProcessId);
            checks["currentProcessIdentity"] = !string.IsNullOrEmpty(selfId.NormalizedExePath)
                && selfId.CreateTimeTicks > 0
                && selfId.Sha256.Length == 64;

            var emptyMatchSettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new() { Id = "empty-match", Match = new AppRuleMatchDto(), Access = "deny" },
                    new()
                    {
                        Id = "whitespace-match",
                        Match = new AppRuleMatchDto(Aumid: " ", Exe: "", Publisher: "  ", Product: "\t", Sha256: ""),
                        Access = "deny"
                    },
                    new() { Id = "null-match", Match = null, Access = "deny" }
                }
            };
            var emptyMatchEval = EvaluateAppRules(emptyMatchSettings, notepadId);
            checks["ruleEmptyMatchIgnored"] = emptyMatchEval.Decision == "none";

            var unsignedMatchSettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new()
                    {
                        Id = "publisher-rule",
                        Match = new AppRuleMatchDto(Publisher: notepadId.Publisher ?? "Microsoft Corporation"),
                        Access = "allow"
                    },
                    new()
                    {
                        Id = "product-rule",
                        Match = new AppRuleMatchDto(Product: notepadId.ProductName ?? "Notepad"),
                        Access = "allow"
                    }
                }
            };
            var unsignedMatchEval = EvaluateAppRules(unsignedMatchSettings, unsignedId);
            checks["ruleUnsignedCannotMatchPublisherOrProduct"] = unsignedMatchEval.Decision == "none";

            string notepadExeForRule = notepadId.ExePath;
            string notepadShaForRule = notepadId.Sha256;

            var denySettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new()
                    {
                        Id = "allow-higher",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule, Sha256: notepadShaForRule),
                        Access = "allow"
                    },
                    new()
                    {
                        Id = "deny-lower",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule),
                        Access = "deny"
                    }
                }
            };
            var denyEval = EvaluateAppRules(denySettings, notepadId);
            checks["ruleDenyBeatsAllow"] = denyEval.Decision == "deny" && denyEval.RuleId == "deny-lower";

            var specificitySettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new()
                    {
                        Id = "prompt-low",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule),
                        Access = "prompt"
                    },
                    new()
                    {
                        Id = "allow-high",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule, Sha256: notepadShaForRule),
                        Access = "allow"
                    }
                }
            };
            var specificityEval = EvaluateAppRules(specificitySettings, notepadId);

            var tieSettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new()
                    {
                        Id = "allow-tie",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule),
                        Access = "allow"
                    },
                    new()
                    {
                        Id = "prompt-tie",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule),
                        Access = "prompt"
                    }
                }
            };
            var tieEval = EvaluateAppRules(tieSettings, notepadId);
            checks["ruleSpecificityAndPromptTieBreak"] =
                specificityEval.Decision == "allow" && tieEval.Decision == "prompt";

            var launchSettings = new AppRulesPolicySettings
            {
                Rules = new List<AppRuleEntryDto>
                {
                    new()
                    {
                        Id = "allow-no-launch",
                        Match = new AppRuleMatchDto(Exe: notepadExeForRule),
                        Access = "allow",
                        Launch = false
                    }
                }
            };
            var nonLaunchEval = EvaluateAppRules(launchSettings, notepadId, isLaunch: false);
            var launchEval = EvaluateAppRules(launchSettings, notepadId, isLaunch: true);
            checks["ruleLaunchFalseBlocksLaunch"] =
                nonLaunchEval.Decision == "allow" && launchEval.Decision == "deny";
        }
        catch
        {
            // Keep any checks that ran and report ok=false below.
        }
        finally
        {
            if (!string.IsNullOrWhiteSpace(tempExe))
            {
                try
                {
                    if (File.Exists(tempExe))
                        File.Delete(tempExe);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }

        bool ok = checks.Values.All(v => v);
        return new AppIdentitySelfTestReport(ok, checks, notepadSample, unsignedSample);
    }

    private static string ComputeFileSha256Hex(string path)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 81920,
            FileOptions.SequentialScan);
        using var sha = SHA256.Create();
        byte[] hash = sha.ComputeHash(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool IsApplicationFrameHost(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return false;
        string name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            name = name[..^4];
        return string.Equals(name, "applicationframehost", StringComparison.OrdinalIgnoreCase);
    }

    private static int FindUwpChildPid(IntPtr parentHwnd, int hostPid)
    {
        if (parentHwnd == IntPtr.Zero)
            return 0;
        int preferredPid = 0;
        int fallbackPid = 0;
        Win32Native.EnumChildWindows(parentHwnd, (child, lParam) =>
        {
            uint childPid = 0;
            _ = Win32Native.GetWindowThreadProcessId(child, out childPid);
            if (childPid == 0 || (int)childPid == hostPid)
                return true;
            string className = Win32Native.SafeGetClassName(child);
            if (string.Equals(className, "Windows.UI.Core.CoreWindow", StringComparison.OrdinalIgnoreCase))
            {
                preferredPid = (int)childPid;
                return false;
            }
            if (fallbackPid == 0)
                fallbackPid = (int)childPid;
            return true;
        }, IntPtr.Zero);
        return preferredPid != 0 ? preferredPid : fallbackPid;
    }

    private static AppIdentityDto UnavailableProcessIdentity(int pid)
    {
        string processName = pid > 0 ? Win32Native.SafeGetProcessName(pid) : "unknown.exe";
        return new AppIdentityDto(
            Pid: pid,
            CreateTimeTicks: 0,
            ExePath: string.Empty,
            NormalizedExePath: string.Empty,
            ProcessName: processName,
            DisplayName: processName,
            Sha256: string.Empty,
            Signed: false,
            SignatureSource: "unavailable",
            Publisher: null,
            ProductName: null,
            SignerThumbprint: null,
            Aumid: null,
            TrustStatusHex: null,
            ParentPid: 0,
            HostPid: null);
    }

    private static AppIdentityDto UnavailableFileIdentity(
        string exePath,
        string normalizedExePath,
        string processName,
        string displayName)
    {
        return new AppIdentityDto(
            Pid: 0,
            CreateTimeTicks: 0,
            ExePath: exePath,
            NormalizedExePath: normalizedExePath,
            ProcessName: processName,
            DisplayName: displayName,
            Sha256: string.Empty,
            Signed: false,
            SignatureSource: "unavailable",
            Publisher: null,
            ProductName: null,
            SignerThumbprint: null,
            Aumid: null,
            TrustStatusHex: null,
            ParentPid: 0,
            HostPid: null);
    }
}

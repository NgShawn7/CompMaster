using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Automation;

namespace CmEngine;

internal static class UiaService
{
    private static readonly HashSet<string> NoiseContainers = new(StringComparer.OrdinalIgnoreCase)
    {
        "Pane", "Group", "Custom", "ScrollBar", "Thumb", "Separator", "Image", "List", "Table", "DataItem"
    };

    private static readonly HashSet<string> InteractivePatterns = new(StringComparer.OrdinalIgnoreCase)
    {
        "invoke", "value", "toggle", "select", "expand"
    };

    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe",
        "chrome", "msedge", "brave", "firefox", "opera"
    };

    internal static bool IsBrowserProcess(string? processName) =>
        !string.IsNullOrWhiteSpace(processName) && BrowserProcessNames.Contains(processName.Trim());

    private static readonly HashSet<string> ChromiumBrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "brave", "opera", "vivaldi"
    };

    internal static bool IsChromiumBrowserProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
            return false;
        string name = processName.Trim();
        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            name = name[..^4];
        return ChromiumBrowserProcessNames.Contains(name);
    }

    internal static bool HasInteractivePattern(IReadOnlyCollection<string> patterns)
    {
        foreach (string p in patterns)
        {
            if (InteractivePatterns.Contains(p))
                return true;
        }
        return false;
    }

    private static bool HasNonInformationalPattern(IReadOnlyCollection<string> patterns)
    {
        foreach (string p in patterns)
        {
            if (!string.Equals(p, "grid", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(p, "table", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(p, "text", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsPrunableElement(string role, string name, List<string> patterns, string valPreview)
    {
        if (string.Equals(role, "Text", StringComparison.OrdinalIgnoreCase))
            return string.IsNullOrWhiteSpace(name);
        if (NoiseContainers.Contains(role))
            return string.IsNullOrWhiteSpace(name) && !HasInteractivePattern(patterns) && string.IsNullOrWhiteSpace(valPreview);
        return false;
    }

    private static bool BoundsNearEqual(RectDto a, RectDto b, double tol = 2.5)
    {
        return Math.Abs(a.X - b.X) <= tol &&
               Math.Abs(a.Y - b.Y) <= tol &&
               Math.Abs(a.W - b.W) <= tol &&
               Math.Abs(a.H - b.H) <= tol;
    }

    private static (AutomationElement Root, string Url) ResolveBrowserContentRoot(AutomationElement window)
    {
        try
        {
            // Mode.Full keeps the returned Document elements live so one can be
            // used as the scan root; only Document nodes receive the cache.
            AutomationElement? best = null;
            double bestArea = -1.0;
            bool bestIsRootWebArea = false;
            using (GetDocumentCacheRequest().Activate())
            {
                var docs = window.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Document));
                for (int i = 0; i < docs.Count; i++)
                {
                    try
                    {
                        var d = docs[i];
                        var c = d.Cached;
                        if (c.IsOffscreen) continue;
                        var r = ToRectDto(c.BoundingRectangle);
                        if (r.W <= 0 || r.H <= 0) continue;
                        bool isRootWeb = string.Equals(c.AutomationId, "RootWebArea", StringComparison.OrdinalIgnoreCase);
                        double area = r.W * r.H;
                        if (best == null || (isRootWeb && !bestIsRootWebArea) || (isRootWeb == bestIsRootWebArea && area > bestArea))
                        {
                            best = d;
                            bestArea = area;
                            bestIsRootWebArea = isRootWeb;
                        }
                    }
                    catch { }
                }
            }

            if (best != null)
            {
                string url = string.Empty;
                try
                {
                    if (best.TryGetCurrentPattern(ValuePattern.Pattern, out object? vpObj) && vpObj is ValuePattern vp)
                        url = vp.Current.Value ?? string.Empty;
                }
                catch { }
                return (best, url);
            }
        }
        catch { }
        return (window, string.Empty);
    }

    internal static string NormalizeControlType(ControlType? ct)
    {
        if (ct == null) return "Unknown";
        string name = ct.ProgrammaticName ?? "Unknown";
        return name.StartsWith("ControlType.", StringComparison.Ordinal)
            ? name["ControlType.".Length..]
            : name;
    }

    internal static RectDto ToRectDto(Rect r)
    {
        if (r.IsEmpty || double.IsInfinity(r.Width) || double.IsInfinity(r.Height))
            return new RectDto(0, 0, 0, 0);
        return new RectDto(Math.Round(r.X, 1), Math.Round(r.Y, 1), Math.Round(r.Width, 1), Math.Round(r.Height, 1));
    }

    [ThreadStatic]
    private static CacheRequest? t_scanCacheRequest;
    [ThreadStatic]
    private static CacheRequest? t_windowCacheRequest;
    [ThreadStatic]
    private static CacheRequest? t_targetCacheRequest;
    [ThreadStatic]
    private static CacheRequest? t_documentCacheRequest;

    private static CacheRequest GetScanCacheRequest() => t_scanCacheRequest ??= BuildScanCacheRequest();
    private static CacheRequest GetWindowCacheRequest() => t_windowCacheRequest ??= BuildWindowCacheRequest();
    internal static CacheRequest GetTargetCacheRequest() => t_targetCacheRequest ??= BuildTargetCacheRequest();
    private static CacheRequest GetDocumentCacheRequest() => t_documentCacheRequest ??= BuildDocumentCacheRequest();

    private static CacheRequest BuildDocumentCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.Full
        };
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsOffscreenProperty);
        return req;
    }

    private static CacheRequest BuildScanCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.None
        };
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsOffscreenProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        req.Add(AutomationElement.ClassNameProperty);
        req.Add(AutomationElement.IsPasswordProperty);
        req.Add(AutomationElement.IsInvokePatternAvailableProperty);
        req.Add(AutomationElement.IsValuePatternAvailableProperty);
        req.Add(AutomationElement.IsTogglePatternAvailableProperty);
        req.Add(AutomationElement.IsSelectionItemPatternAvailableProperty);
        req.Add(AutomationElement.IsExpandCollapsePatternAvailableProperty);
        req.Add(AutomationElement.IsScrollPatternAvailableProperty);
        req.Add(AutomationElement.IsScrollItemPatternAvailableProperty);
        req.Add(AutomationElement.IsGridPatternAvailableProperty);
        req.Add(AutomationElement.IsTablePatternAvailableProperty);
        req.Add(AutomationElement.IsTextPatternAvailableProperty);
        req.Add(ValuePattern.ValueProperty);
        req.Add(TogglePattern.ToggleStateProperty);
        return req;
    }

    private static CacheRequest BuildWindowCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.None
        };
        req.Add(AutomationElement.NativeWindowHandleProperty);
        req.Add(AutomationElement.ProcessIdProperty);
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        return req;
    }

    private static CacheRequest BuildTargetCacheRequest()
    {
        var req = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            AutomationElementMode = AutomationElementMode.Full
        };
        req.Add(AutomationElement.ControlTypeProperty);
        req.Add(AutomationElement.AutomationIdProperty);
        req.Add(AutomationElement.NameProperty);
        req.Add(AutomationElement.BoundingRectangleProperty);
        req.Add(AutomationElement.IsEnabledProperty);
        req.Add(AutomationElement.IsPasswordProperty);
        return req;
    }

    public static List<WindowDto> ListTopWindows(bool includeShell = false)
    {
        var result = new List<WindowDto>();
        var seenHwnds = new HashSet<long>();
        var root = AutomationElement.RootElement;
        var cache = new CacheRequest { TreeScope = TreeScope.Element | TreeScope.Children };
        cache.Add(AutomationElement.NameProperty);
        cache.Add(AutomationElement.ProcessIdProperty);
        cache.Add(AutomationElement.NativeWindowHandleProperty);
        cache.Add(AutomationElement.BoundingRectangleProperty);
        cache.Add(AutomationElement.IsOffscreenProperty);

        using (cache.Activate())
        {
            var children = root.FindAll(TreeScope.Children, System.Windows.Automation.Condition.TrueCondition);
            for (int i = 0; i < children.Count; i++)
            {
                try
                {
                    var c = children[i].Cached;
                    if (c.IsOffscreen) continue;
                    int hwndInt = c.NativeWindowHandle;
                    if (hwndInt == 0) continue;
                    var bounds = ToRectDto(c.BoundingRectangle);
                    if (bounds.W <= 0 || bounds.H <= 0) continue;

                    int pid = c.ProcessId;
                    string titleStr = c.Name ?? string.Empty;
                    string procStr = Win32Native.SafeGetProcessName(pid);
                    if (titleStr.StartsWith("__CmStatusOverlay", StringComparison.Ordinal) || titleStr.StartsWith("__CuAura", StringComparison.Ordinal))
                        continue;
                    uint dpi = Win32Native.GetDpiForWindow(new IntPtr(hwndInt));
                    if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
                    int rid = Win32Native.GetProcessIntegrityRid(pid);

                    seenHwnds.Add(hwndInt);
                    result.Add(new WindowDto(
                        $"0x{hwndInt:X8}",
                        pid,
                        procStr,
                        titleStr,
                        dpi,
                        Win32Native.IntegrityRidToName(rid),
                        bounds
                    ));
                }
                catch
                {
                    // Skip transient windows during enumeration.
                }
            }
        }
        if (result.Count == 0 || includeShell)
        {
            Win32Native.EnumWindows((h, lParam) =>
            {
                try
                {
                    if (seenHwnds.Contains(h.ToInt64())) return true;
                    if (!Win32Native.IsWindowVisible(h)) return true;
                    if (!Win32Native.GetWindowRect(h, out var r)) return true;
                    double w = r.Right - r.Left;
                    double hh = r.Bottom - r.Top;
                    if (w <= 0 || hh <= 0) return true;
                    _ = Win32Native.GetWindowThreadProcessId(h, out uint pidU);
                    int pid = (int)pidU;
                    if (pid <= 0) return true;
                    uint dpi = Win32Native.GetDpiForWindow(h);
                    if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
                    int rid = Win32Native.GetProcessIntegrityRid(pid);
                    string titleStr = Win32Native.SafeGetWindowText(h);
                    if (titleStr.StartsWith("__CmStatusOverlay", StringComparison.Ordinal) || titleStr.StartsWith("__CuAura", StringComparison.Ordinal))
                        return true;
                    seenHwnds.Add(h.ToInt64());
                    result.Add(new WindowDto(
                        $"0x{h.ToInt64():X8}",
                        pid,
                        Win32Native.SafeGetProcessName(pid),
                        titleStr,
                        dpi,
                        Win32Native.IntegrityRidToName(rid),
                        new RectDto(r.Left, r.Top, w, hh)
                    ));
                }
                catch { }
                return true;
            }, IntPtr.Zero);
        }
        return result;
    }

    public static IntPtr ParseHwnd(string hwndStr)
    {
        string s = hwndStr.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return new IntPtr(long.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        return new IntPtr(long.Parse(s, CultureInfo.InvariantCulture));
    }

    public static AutomationElement? ResolveWindow(string? hwndHex, string? appFilter)
    {
        if (!string.IsNullOrWhiteSpace(hwndHex))
        {
            IntPtr h = ParseHwnd(hwndHex);
            if (Win32Native.IsWindow(h))
                return AutomationElement.FromHandle(h);
            return null;
        }

        if (!string.IsNullOrWhiteSpace(appFilter))
        {
            var terms = BuildAppMatchTerms(appFilter);

            // Fast path: resolve by plain Win32 enumeration instead of a UIA
            // top-window walk. Falls back to ListTopWindows if nothing matches.
            IntPtr fastHwnd = IntPtr.Zero;
            IntPtr emptyTitleHwnd = IntPtr.Zero;
            try
            {
                Win32Native.EnumWindows((h, lParam) =>
                {
                    try
                    {
                        if (!Win32Native.IsWindowVisible(h)) return true;
                        if (Win32Native.IsIconic(h)) return true;
                        if (Win32Native.IsWindowCloaked(h)) return true;
                        if (!Win32Native.GetWindowRect(h, out var r)) return true;
                        if (r.Right - r.Left <= 0 || r.Bottom - r.Top <= 0) return true;
                        string titleStr = Win32Native.SafeGetWindowText(h);
                        if (titleStr.StartsWith("__CmStatusOverlay", StringComparison.Ordinal) || titleStr.StartsWith("__CuAura", StringComparison.Ordinal)) return true;
                        _ = Win32Native.GetWindowThreadProcessId(h, out uint pidU);
                        int pid = (int)pidU;
                        if (pid <= 0) return true;
                        string procStr = Win32Native.SafeGetProcessName(pid);
                        foreach (string term in terms)
                        {
                            if (procStr.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                                titleStr.Contains(term, StringComparison.OrdinalIgnoreCase))
                            {
                                if (!string.IsNullOrWhiteSpace(titleStr))
                                {
                                    fastHwnd = h;
                                    return false;
                                }
                                if (emptyTitleHwnd == IntPtr.Zero)
                                    emptyTitleHwnd = h;
                            }
                        }
                    }
                    catch { }
                    return true;
                }, IntPtr.Zero);
            }
            catch { }
            if (fastHwnd == IntPtr.Zero)
                fastHwnd = emptyTitleHwnd;
            if (fastHwnd != IntPtr.Zero && Win32Native.IsWindow(fastHwnd))
                return AutomationElement.FromHandle(fastHwnd);

            var windows = ListTopWindows();
            var match = windows.FirstOrDefault(w =>
                terms.Any(t =>
                    w.ProcessName.Contains(t, StringComparison.OrdinalIgnoreCase) ||
                    w.Title.Contains(t, StringComparison.OrdinalIgnoreCase)));
            if (match != null)
                return AutomationElement.FromHandle(ParseHwnd(match.Hwnd));
        }

        IntPtr fg = Win32Native.GetForegroundWindow();
        if (fg != IntPtr.Zero && Win32Native.IsWindow(fg))
            return AutomationElement.FromHandle(fg);

        return null;
    }

    private static List<string> BuildAppMatchTerms(string appFilter)
    {
        string raw = appFilter.Trim().Trim('"', '\'');
        string stem = raw.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? raw[..^4]
            : raw;
        var terms = new List<string>();
        if (!string.IsNullOrWhiteSpace(stem)) terms.Add(stem);
        if (!string.Equals(raw, stem, StringComparison.OrdinalIgnoreCase)) terms.Add(raw);
        if (stem.Equals("calc", StringComparison.OrdinalIgnoreCase)) terms.Add("calculator");
        else if (stem.Equals("mspaint", StringComparison.OrdinalIgnoreCase)) terms.Add("paint");
        else if (stem.Equals("msedge", StringComparison.OrdinalIgnoreCase)) terms.Add("edge");
        else if (stem.Equals("code", StringComparison.OrdinalIgnoreCase)) terms.Add("visual studio code");
        return terms;
    }

    internal static WindowDto BuildWindowDto(AutomationElement window)
    {
        var updated = window.GetUpdatedCache(GetWindowCacheRequest());
        var c = updated.Cached;
        IntPtr hwnd = new IntPtr(c.NativeWindowHandle);
        int pid = c.ProcessId;
        uint dpi = hwnd != IntPtr.Zero ? Win32Native.GetDpiForWindow(hwnd) : Win32Native.GetDpiForSystem();
        if (dpi == 0) dpi = Win32Native.GetDpiForSystem();
        int rid = Win32Native.GetProcessIntegrityRid(pid);
        return new WindowDto(
            $"0x{c.NativeWindowHandle:X8}",
            pid,
            Win32Native.SafeGetProcessName(pid),
            c.Name ?? string.Empty,
            dpi,
            Win32Native.IntegrityRidToName(rid),
            ToRectDto(c.BoundingRectangle)
        );
    }

    private static double ComputeMaxEmptyContainerRatio(
        RectDto winBounds,
        List<RectDto> containers,
        List<ElementDto> elements)
    {
        double winArea = Math.Max(1.0, winBounds.W * winBounds.H);
        double maxRatio = 0.0;
        double titleCutoffY = winBounds.Y + 32.0;

        foreach (var c in containers)
        {
            bool hasInteractiveChild = false;
            foreach (var e in elements)
            {
                if (!HasNonInformationalPattern(e.Patterns) || e.Bounds.Y < titleCutoffY)
                    continue;
                double cx = e.Bounds.X + e.Bounds.W * 0.5;
                double cy = e.Bounds.Y + e.Bounds.H * 0.5;
                if (cx >= c.X && cx <= c.X + c.W && cy >= c.Y && cy <= c.Y + c.H)
                {
                    hasInteractiveChild = true;
                    break;
                }
            }
            if (!hasInteractiveChild)
            {
                double ratio = Math.Clamp((c.W * c.H) / winArea, 0.0, 1.0);
                if (ratio > maxRatio)
                    maxRatio = ratio;
            }
        }
        return Math.Round(maxRatio, 3);
    }

    public static SnapshotDto ScanWindowCached(AutomationElement window, int maxElements = 250, string scope = "content", bool profile = false)
    {
        var sw = Stopwatch.StartNew();
        long t0 = Stopwatch.GetTimestamp();
        double Ms(long a, long b) => (b - a) * 1000.0 / Stopwatch.Frequency;
        WindowDto winDto = BuildWindowDto(window);
        long tWindow = Stopwatch.GetTimestamp();
        AutomationElement scanRoot = window;
        if (IsBrowserProcess(winDto.ProcessName) && !string.Equals(scope, "window", StringComparison.OrdinalIgnoreCase))
        {
            var (contentRoot, docUrl) = ResolveBrowserContentRoot(window);
            scanRoot = contentRoot;
            if (!string.IsNullOrWhiteSpace(docUrl))
                winDto = winDto with { Url = docUrl };
        }
        long tBrowser = Stopwatch.GetTimestamp();

        bool retryEmptyChromiumContent =
            string.Equals(scope, "content", StringComparison.OrdinalIgnoreCase) &&
            IsChromiumBrowserProcess(winDto.ProcessName);

        var elements = new List<ElementDto>();
        var containers = new List<RectDto>();
        int rawCount = 0;
        long tFind = tBrowser;
        long tExtract = tBrowser;

        void ScanOnce()
        {
            elements.Clear();
            containers.Clear();
            rawCount = 0;
            tFind = tBrowser;
            tExtract = tBrowser;
            using (GetScanCacheRequest().Activate())
            {
                var all = scanRoot.FindAll(TreeScope.Descendants, System.Windows.Automation.Condition.TrueCondition);
                rawCount = all.Count;
                tFind = Stopwatch.GetTimestamp();
                int idx = 1;
                for (int i = 0; i < all.Count; i++)
                {
                    try
                    {
                        var el = all[i];
                        var c = el.Cached;
                        if (c.IsOffscreen) continue;

                    var bounds = ToRectDto(c.BoundingRectangle);
                    if (bounds.W <= 0 || bounds.H <= 0) continue;

                    string role = NormalizeControlType(c.ControlType);
                    string name = c.Name ?? string.Empty;
                    string autoId = c.AutomationId ?? string.Empty;
                    string className = c.ClassName ?? string.Empty;

                    if (role is "Pane" or "Custom" or "Document" && bounds.W >= 80 && bounds.H >= 80)
                    {
                        containers.Add(bounds);
                    }

                    var patterns = new List<string>();
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsInvokePatternAvailableProperty), true))
                        patterns.Add("invoke");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsValuePatternAvailableProperty), true))
                        patterns.Add("value");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsTogglePatternAvailableProperty), true))
                        patterns.Add("toggle");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsSelectionItemPatternAvailableProperty), true))
                        patterns.Add("select");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsExpandCollapsePatternAvailableProperty), true))
                        patterns.Add("expand");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsScrollPatternAvailableProperty), true))
                        patterns.Add("scroll");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsScrollItemPatternAvailableProperty), true))
                        patterns.Add("scroll_item");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsGridPatternAvailableProperty), true))
                        patterns.Add("grid");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsTablePatternAvailableProperty), true))
                        patterns.Add("table");
                    if (Equals(el.GetCachedPropertyValue(AutomationElement.IsTextPatternAvailableProperty), true))
                        patterns.Add("text");

                    bool isPassword = Equals(el.GetCachedPropertyValue(AutomationElement.IsPasswordProperty), true);
                    string valPreview = string.Empty;
                    if (!isPassword && patterns.Contains("value"))
                    {
                        try
                        {
                            if (el.GetCachedPropertyValue(ValuePattern.ValueProperty) is string s && !string.IsNullOrEmpty(s))
                                valPreview = s.Length > 48 ? s[..48] + "..." : s;
                        }
                        catch { }
                    }

                    if (IsPrunableElement(role, name, patterns, valPreview))
                    {
                        continue;
                    }

                    string toggleState = string.Empty;
                    if (patterns.Contains("toggle"))
                    {
                        try
                        {
                            if (el.GetCachedPropertyValue(TogglePattern.ToggleStateProperty) is ToggleState ts)
                                toggleState = ts.ToString();
                        }
                        catch { }
                    }

                    if (elements.Count > 0 && !string.IsNullOrWhiteSpace(name))
                    {
                        var prev = elements[^1];
                        if (string.Equals(prev.Name, name, StringComparison.Ordinal) && BoundsNearEqual(prev.Bounds, bounds))
                        {
                            bool prevInteractive = HasInteractivePattern(prev.Patterns);
                            bool curInteractive = HasInteractivePattern(patterns);
                            if (!prevInteractive && curInteractive)
                            {
                                elements[^1] = new ElementDto(
                                    prev.RefId,
                                    role,
                                    name,
                                    autoId,
                                    className,
                                    bounds,
                                    c.IsEnabled,
                                    patterns,
                                    valPreview,
                                    0,
                                    toggleState,
                                    IsPassword: isPassword
                                );
                                continue;
                            }
                            if (prevInteractive && !curInteractive)
                            {
                                continue;
                            }
                        }
                    }

                    if (elements.Count < maxElements)
                    {
                        elements.Add(new ElementDto(
                            $"e{idx++}",
                            role,
                            name,
                            autoId,
                            className,
                            bounds,
                            c.IsEnabled,
                            patterns,
                            valPreview,
                            0,
                            toggleState,
                            IsPassword: isPassword
                        ));
                    }
                }
                catch
                {
                    // Element became unavailable mid-scan.
                }
            }
            tExtract = Stopwatch.GetTimestamp();
        }
        }

        ScanOnce();
        if (retryEmptyChromiumContent && elements.Count == 0)
        {
            // Chromium/Edge can expose an empty RootWebArea immediately after navigation/launch.
            // Bounded to one retry so warm non-empty snapshots pay zero delay.
            Thread.Sleep(250);
            ScanOnce();
        }

        sw.Stop();
        string hash = ComputeTreeHash(winDto, elements);
        long tHash = Stopwatch.GetTimestamp();
        double maxEmptyRatio = ComputeMaxEmptyContainerRatio(winDto.Bounds, containers, elements);
        long tEnd = Stopwatch.GetTimestamp();
        Dictionary<string, double>? prof = null;
        if (profile)
        {
            prof = new Dictionary<string, double>
            {
                ["windowDtoMs"] = Math.Round(Ms(t0, tWindow), 3),
                ["browserRootMs"] = Math.Round(Ms(tWindow, tBrowser), 3),
                ["findAllMs"] = Math.Round(Ms(tBrowser, tFind), 3),
                ["extractMs"] = Math.Round(Ms(tFind, tExtract), 3),
                ["hashMs"] = Math.Round(Ms(tExtract, tHash), 3),
                ["containerRatioMs"] = Math.Round(Ms(tHash, tEnd), 3),
                ["totalMs"] = Math.Round(Ms(t0, tEnd), 3)
            };
        }
        return new SnapshotDto(winDto, rawCount, elements.Count, Math.Round(sw.Elapsed.TotalMilliseconds, 2), true, hash, elements, null, maxEmptyRatio, prof);
    }

    public static SnapshotDto ScanWindowUncached(AutomationElement window, int maxElements = 250)
    {
        var sw = Stopwatch.StartNew();
        WindowDto winDto = BuildWindowDto(window);
        var elements = new List<ElementDto>();
        var containers = new List<RectDto>();
        int rawCount = 0;
        int idx = 1;

        var walker = TreeWalker.ControlViewWalker;
        void Walk(AutomationElement node, int depth)
        {
            if (depth > 16) return;
            AutomationElement? child;
            try { child = walker.GetFirstChild(node); }
            catch { return; }

            while (child != null)
            {
                rawCount++;
                try
                {
                    var c = child.Current;
                    bool isPassword = c.IsPassword;
                    var bounds = ToRectDto(c.BoundingRectangle);
                    string role = NormalizeControlType(c.ControlType);
                    string name = c.Name ?? string.Empty;
                    string autoId = c.AutomationId ?? string.Empty;
                    string className = c.ClassName ?? string.Empty;

                    if (role is "Pane" or "Custom" or "Document" && bounds.W >= 80 && bounds.H >= 80)
                    {
                        containers.Add(bounds);
                    }

                    if (!c.IsOffscreen && bounds.W > 0 && bounds.H > 0)
                    {
                        var patterns = new List<string>();
                        foreach (var p in child.GetSupportedPatterns())
                        {
                            if (p == InvokePattern.Pattern) patterns.Add("invoke");
                            else if (p == ValuePattern.Pattern) patterns.Add("value");
                            else if (p == TogglePattern.Pattern) patterns.Add("toggle");
                            else if (p == SelectionItemPattern.Pattern) patterns.Add("select");
                            else if (p == ExpandCollapsePattern.Pattern) patterns.Add("expand");
                            else if (p == ScrollPattern.Pattern) patterns.Add("scroll");
                            else if (p == ScrollItemPattern.Pattern) patterns.Add("scroll_item");
                            else if (p == GridPattern.Pattern) patterns.Add("grid");
                            else if (p == TablePattern.Pattern) patterns.Add("table");
                            else if (p == TextPattern.Pattern) patterns.Add("text");
                        }

                        if (!IsPrunableElement(role, name, patterns, ""))
                        {
                            if (elements.Count < maxElements)
                            {
                                elements.Add(new ElementDto(
                                    $"e{idx++}",
                                    role,
                                    name,
                                    autoId,
                                    className,
                                    bounds,
                                    c.IsEnabled,
                                    patterns,
                                    "",
                                    depth,
                                    IsPassword: isPassword
                                ));
                            }
                        }
                    }
                    Walk(child, depth + 1);
                }
                catch { }

                try { child = walker.GetNextSibling(child); }
                catch { break; }
            }
        }

        Walk(window, 0);
        sw.Stop();
        string hash = ComputeTreeHash(winDto, elements);
        double maxEmptyRatio = ComputeMaxEmptyContainerRatio(winDto.Bounds, containers, elements);
        return new SnapshotDto(winDto, rawCount, elements.Count, Math.Round(sw.Elapsed.TotalMilliseconds, 2), false, hash, elements, null, maxEmptyRatio);
    }

    public static string ComputeTreeHash(WindowDto win, List<ElementDto> elements)
    {
        var sb = new StringBuilder();
        sb.Append(win.Hwnd).Append('|').Append(win.Title).Append('\n');
        foreach (var e in elements)
        {
            sb.Append(e.ControlType).Append('|')
              .Append(e.AutomationId).Append('|')
              .Append(e.Name).Append('|')
              .Append(e.IsEnabled).Append('|')
              .Append(e.ValuePreview).Append('|')
              .Append(e.ToggleState).Append('|')
              .Append(e.Bounds.X).Append(',').Append(e.Bounds.Y).Append('\n');
        }
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(digest).ToLowerInvariant()[..16];
    }

    internal static ControlType? TryParseControlType(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        return name.Trim().ToLowerInvariant() switch
        {
            "button" => ControlType.Button,
            "calendar" => ControlType.Calendar,
            "checkbox" => ControlType.CheckBox,
            "combobox" => ControlType.ComboBox,
            "custom" => ControlType.Custom,
            "datagrid" => ControlType.DataGrid,
            "dataitem" => ControlType.DataItem,
            "document" => ControlType.Document,
            "edit" => ControlType.Edit,
            "group" => ControlType.Group,
            "header" => ControlType.Header,
            "headeritem" => ControlType.HeaderItem,
            "hyperlink" => ControlType.Hyperlink,
            "image" => ControlType.Image,
            "list" => ControlType.List,
            "listitem" => ControlType.ListItem,
            "menu" => ControlType.Menu,
            "menubar" => ControlType.MenuBar,
            "menuitem" => ControlType.MenuItem,
            "pane" => ControlType.Pane,
            "progressbar" => ControlType.ProgressBar,
            "radiobutton" => ControlType.RadioButton,
            "scrollbar" => ControlType.ScrollBar,
            "separator" => ControlType.Separator,
            "slider" => ControlType.Slider,
            "spinner" => ControlType.Spinner,
            "splitbutton" => ControlType.SplitButton,
            "statusbar" => ControlType.StatusBar,
            "tab" => ControlType.Tab,
            "tabitem" => ControlType.TabItem,
            "table" => ControlType.Table,
            "text" => ControlType.Text,
            "thumb" => ControlType.Thumb,
            "titlebar" => ControlType.TitleBar,
            "toolbar" => ControlType.ToolBar,
            "tooltip" => ControlType.ToolTip,
            "tree" => ControlType.Tree,
            "treeitem" => ControlType.TreeItem,
            "window" => ControlType.Window,
            _ => null
        };
    }

    private static AutomationElement? FindTargetElement(AutomationElement window, ActionRequest req)
    {
        using (GetTargetCacheRequest().Activate())
        {
            var expectedCt = TryParseControlType(req.ExpectedControlType);

            if (!string.IsNullOrWhiteSpace(req.ExpectedAutomationId))
            {
                System.Windows.Automation.Condition cond = new PropertyCondition(AutomationElement.AutomationIdProperty, req.ExpectedAutomationId);
                if (expectedCt != null)
                {
                    cond = new AndCondition(cond, new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
                }
                var byId = window.FindFirst(TreeScope.Descendants, cond);
                if (byId != null) return byId;
            }

            System.Windows.Automation.Condition searchCond = System.Windows.Automation.Condition.TrueCondition;
            if (!string.IsNullOrWhiteSpace(req.ExpectedName) && expectedCt != null)
            {
                searchCond = new AndCondition(
                    new PropertyCondition(AutomationElement.NameProperty, req.ExpectedName),
                    new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt));
            }
            else if (!string.IsNullOrWhiteSpace(req.ExpectedName))
            {
                searchCond = new PropertyCondition(AutomationElement.NameProperty, req.ExpectedName);
            }
            else if (expectedCt != null)
            {
                searchCond = new PropertyCondition(AutomationElement.ControlTypeProperty, expectedCt);
            }

            var all = window.FindAll(TreeScope.Descendants, searchCond);
            for (int i = 0; i < all.Count; i++)
            {
                try
                {
                    var el = all[i];
                    var c = el.Cached;
                    string role = NormalizeControlType(c.ControlType);
                    if (!string.Equals(role, req.ExpectedControlType, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!string.IsNullOrEmpty(req.ExpectedName) &&
                        !string.Equals(c.Name ?? string.Empty, req.ExpectedName, StringComparison.Ordinal))
                        continue;

                    var b = ToRectDto(c.BoundingRectangle);
                    if (Math.Abs(b.X - req.ExpectedBounds.X) <= 30 && Math.Abs(b.Y - req.ExpectedBounds.Y) <= 30)
                        return el;
                }
                catch { }
            }
        }
        return null;
    }

    private const string NoEscalationReason = "No escalation required.";

    private static double MsBetween(long startTimestamp, long endTimestamp) =>
        (endTimestamp - startTimestamp) * 1000.0 / Stopwatch.Frequency;

    private static EscalationHintDto Hint(string recommended, string reason) => new(recommended, reason);

    private static ActionResult Refused(
        string status,
        string detail,
        double elapsedMs,
        string preHash = "",
        string postHash = "",
        string verifiedBy = "none",
        string escalation = "none",
        string? escalationReason = null,
        SnapshotDto? postSnapshot = null,
        ActionProfileDto? profile = null)
    {
        string resolvedReason = escalationReason ??
            (status == "USER_ACTIVE" && escalation == "none" ? InputGapGuard.UserActiveReason : detail);
        return new ActionResult(
            false, status, preHash, postHash, elapsedMs, detail, postSnapshot, profile,
            "refused", verifiedBy, Hint(escalation, resolvedReason));
    }

    private static ActionResult Confirmed(
        string preHash,
        string postHash,
        double elapsedMs,
        SnapshotDto postSnapshot,
        string verifiedBy,
        ActionProfileDto? profile = null,
        string? detail = null)
    {
        return new ActionResult(
            true, "CHANGED", preHash, postHash, elapsedMs, detail, postSnapshot, profile,
            "confirmed", verifiedBy, Hint("none", NoEscalationReason));
    }

    private static ActionResult Settled(
        bool ok,
        string status,
        string preHash,
        string postHash,
        double elapsedMs,
        string? detail,
        SnapshotDto? postSnapshot,
        ActionProfileDto? profile,
        string effect,
        string verifiedBy,
        string escalation,
        string escalationReason)
    {
        return new ActionResult(
            ok, status, preHash, postHash, elapsedMs, detail, postSnapshot, profile,
            effect, verifiedBy, Hint(escalation, escalationReason));
    }

    private static ActionResult NoEffectVerified(
        string preHash,
        double elapsedMs,
        string detail,
        SnapshotDto preSnapshot,
        string verifiedBy)
    {
        return new ActionResult(
            true, "NO_EFFECT", preHash, preHash, elapsedMs, detail, preSnapshot, null,
            "no_effect", verifiedBy, Hint("none", NoEscalationReason));
    }

    public static ActionResult ExecuteAtomic(ActionRequest req)
    {
        var sw = Stopwatch.StartNew();

        // 1. Check Kill-Switch and PAUSED_FOR_HUMAN state files
        if (!string.IsNullOrWhiteSpace(req.StateDir))
        {
            string killPath = Path.Combine(req.StateDir, "KILL_SWITCH");
            if (File.Exists(killPath))
            {
                return Refused("KILLED_BY_USER", "KILL_SWITCH file is active.", sw.Elapsed.TotalMilliseconds);
            }
            string pausedPath = Path.Combine(req.StateDir, "PAUSED_FOR_HUMAN");
            if (File.Exists(pausedPath))
            {
                return Refused("PAUSED_FOR_HUMAN", "PAUSED_FOR_HUMAN state is active.", sw.Elapsed.TotalMilliseconds);
            }
        }

        // 2. Check HWND + PID
        IntPtr hwnd = ParseHwnd(req.Hwnd);
        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
            return Refused("TOCTOU_WINDOW_SWAPPED", "Target HWND is no longer a valid window.", sw.Elapsed.TotalMilliseconds);

        _ = Win32Native.GetWindowThreadProcessId(hwnd, out uint actualPid);
        if ((int)actualPid != req.ExpectedPid)
            return Refused("TOCTOU_WINDOW_SWAPPED", $"PID mismatch: expected {req.ExpectedPid}, actual {actualPid}.", sw.Elapsed.TotalMilliseconds);

        // 3. UIPI integrity check
        int myRid = Win32Native.GetCurrentIntegrityRid();
        int targetRid = Win32Native.GetProcessIntegrityRid((int)actualPid);
        if (myRid >= 0 && targetRid > myRid)
        {
            return Refused("UIPI_DENIED",
                $"Executor integrity {Win32Native.IntegrityRidToName(myRid)} < target {Win32Native.IntegrityRidToName(targetRid)}.",
                sw.Elapsed.TotalMilliseconds);
        }

        // 3b. PiP Isolation Window/PID Fence
        if (!PipSessionService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, out string pipStatus, out string pipDetail))
        {
            return Refused(pipStatus, pipDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        // 4. Optional foreground lock check
        if (req.RequireForeground)
        {
            IntPtr fg = Win32Native.GetForegroundWindow();
            if (fg != hwnd)
                return Refused("TOCTOU_FOCUS_CHANGED", $"Foreground HWND changed to 0x{fg.ToInt64():X8}.", sw.Elapsed.TotalMilliseconds);
        }

        AutomationElement window;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
        }
        catch (Exception ex)
        {
            return Refused("TOCTOU_WINDOW_SWAPPED", ex.Message, sw.Elapsed.TotalMilliseconds);
        }

        string winProcName = Win32Native.SafeGetProcessName((int)actualPid);
        string winTitle = string.Empty;
        try { winTitle = window.Current.Name ?? string.Empty; } catch { }
        if (PolicyGuard.IsL3Window(winProcName, winTitle, req.StateDir))
        {
            return Refused("DENIED_L3", "L3_SENSITIVE_WINDOW blocked by native engine.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        // 4b. Per-app consent store / appRules enforcement
        if (!AppConsentService.ValidateWindowAccess(req.StateDir, hwnd, (int)actualPid, $"act:{req.Action}", out string consentStatus, out string consentDetail, out _))
        {
            return Refused(consentStatus, consentDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        // 5. Atomic target element re-validation BEFORE full-tree pre-scan (skips wasted scans on drift/disabled)
        var target = FindTargetElement(window, req);
        if (target == null)
            return Refused("TOCTOU_ELEMENT_DRIFTED", "Target element disappeared before commit.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));

        var cur = target.Cached;
        string actualType = NormalizeControlType(cur.ControlType);
        string actualAutoId = cur.AutomationId ?? string.Empty;
        var actualBounds = ToRectDto(cur.BoundingRectangle);

        if (!string.Equals(actualType, req.ExpectedControlType, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(actualAutoId, req.ExpectedAutomationId, StringComparison.Ordinal))
        {
            return Refused("TOCTOU_ELEMENT_DRIFTED", $"Element identity mutated: {actualType}/{actualAutoId}", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        double maxDelta = Math.Max(
            Math.Max(Math.Abs(actualBounds.X - req.ExpectedBounds.X), Math.Abs(actualBounds.Y - req.ExpectedBounds.Y)),
            Math.Max(Math.Abs(actualBounds.W - req.ExpectedBounds.W), Math.Abs(actualBounds.H - req.ExpectedBounds.H)));
        if (maxDelta > 5.0)
        {
            return Refused("TOCTOU_ELEMENT_DRIFTED", $"Element bounding box shifted by {maxDelta:F1}px (> 5.0px threshold).", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        if (!cur.IsEnabled)
        {
            return Refused("NO_EFFECT", "Target control is disabled (IsEnabled=false).", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        // 5b. Native L0-L3 policy enforcement on live element identity
        var (policyLevel, policyReason) = PolicyGuard.ClassifyAction(
            winProcName,
            winTitle,
            actualType,
            cur.Name ?? string.Empty,
            actualAutoId,
            string.Empty,
            req.Action,
            req.Value,
            req.StateDir);
        if (policyLevel == "L3")
        {
            return Refused("DENIED_L3", policyReason, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
        if (policyLevel == "L2" && !req.Approved)
        {
            return Refused("HALTED_L2_CONFIRM_REQUIRED", policyReason, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        long tPreStart = Stopwatch.GetTimestamp();
        var preSnap = ScanWindowCached(window);
        long tPreDone = Stopwatch.GetTimestamp();
        int scanCount = 1;
        string preHash = preSnap.TreeHash;

        // 6. Execute non-intrusive UIA Pattern (0 mouse movement)
        string act = req.Action.Trim().ToLowerInvariant();
        bool dispatchedViaUiaPattern = false;
        bool dispatchedViaPointer = false;
        bool dispatchedViaKeyboard = false;
        bool passwordSetValue = false;
        try
        {
            switch (act)
            {
                case "invoke":
                    if (target.TryGetCurrentPattern(InvokePattern.Pattern, out object invObj))
                    {
                        ((InvokePattern)invObj).Invoke();
                        dispatchedViaUiaPattern = true;
                    }
                    else
                    {
                        return Refused("NO_EFFECT", "Control does not support InvokePattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }
                    break;

                case "set_value":
                {
                    if (!target.TryGetCurrentPattern(ValuePattern.Pattern, out object valObj))
                    {
                        return Refused("NO_EFFECT", "Control does not support ValuePattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }

                    // Fail-closed password check BEFORE any ValuePattern read-back.
                    bool isPassword = cur.IsPassword;
                    if (!isPassword)
                    {
                        try { isPassword = target.Current.IsPassword; }
                        catch { isPassword = true; }
                    }

                    var valPat = (ValuePattern)valObj;
                    bool isReadOnly = false;
                    try { isReadOnly = valPat.Current.IsReadOnly; }
                    catch { isReadOnly = false; }
                    if (isReadOnly)
                    {
                        return Refused("NO_EFFECT", "Control ValuePattern is read-only.", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            preHash, preHash, verifiedBy: "uia_readback", escalation: "foreground");
                    }

                    string desired = req.Value ?? string.Empty;
                    valPat.SetValue(desired);
                    dispatchedViaUiaPattern = true;

                    if (!isPassword)
                    {
                        try
                        {
                            string actual = valPat.Current.Value ?? string.Empty;
                            if (string.Equals(actual, desired, StringComparison.Ordinal))
                            {
                                var confirmedSnap = ScanWindowCached(window);
                                return Confirmed(preHash, confirmedSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                    confirmedSnap, "uia_readback",
                                    req.Profile ? new ActionProfileDto(2, 0, 0.0, Math.Round(MsBetween(tPreStart, tPreDone), 3), "CHANGED") : null);
                            }
                        }
                        catch { }
                    }
                    else
                    {
                        // Fail-closed: never read ValuePattern.Current.Value for password controls.
                        passwordSetValue = true;
                    }
                    break;
                }

                case "toggle":
                {
                    if (!target.TryGetCurrentPattern(TogglePattern.Pattern, out object togObj))
                    {
                        return Refused("NO_EFFECT", "Control does not support TogglePattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }
                    var togglePattern = (TogglePattern)togObj;
                    ToggleState beforeToggle = default;
                    bool hasBeforeToggle = false;
                    try { beforeToggle = togglePattern.Current.ToggleState; hasBeforeToggle = true; }
                    catch { }
                    togglePattern.Toggle();
                    dispatchedViaUiaPattern = true;
                    if (hasBeforeToggle)
                    {
                        try
                        {
                            ToggleState afterToggle = togglePattern.Current.ToggleState;
                            if (afterToggle != beforeToggle)
                            {
                                var confirmedSnap = ScanWindowCached(window);
                                return Confirmed(preHash, confirmedSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                    confirmedSnap, "uia_readback",
                                    req.Profile ? new ActionProfileDto(2, 0, 0.0, Math.Round(MsBetween(tPreStart, tPreDone), 3), "CHANGED") : null);
                            }
                        }
                        catch { }
                    }
                    break;
                }

                case "select":
                {
                    if (!target.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object selObj))
                    {
                        return Refused("NO_EFFECT", "Control does not support SelectionItemPattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }
                    var selPat = (SelectionItemPattern)selObj;
                    bool wasSelected = false;
                    bool hasWasSelected = false;
                    try { wasSelected = selPat.Current.IsSelected; hasWasSelected = true; }
                    catch { }
                    if (hasWasSelected && wasSelected)
                    {
                        return NoEffectVerified(preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Item is already selected.", preSnap, "uia_readback");
                    }
                    selPat.Select();
                    dispatchedViaUiaPattern = true;
                    if (hasWasSelected)
                    {
                        try
                        {
                            if (selPat.Current.IsSelected)
                            {
                                var confirmedSnap = ScanWindowCached(window);
                                return Confirmed(preHash, confirmedSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                    confirmedSnap, "uia_readback",
                                    req.Profile ? new ActionProfileDto(2, 0, 0.0, Math.Round(MsBetween(tPreStart, tPreDone), 3), "CHANGED") : null);
                            }
                        }
                        catch { }
                    }
                    break;
                }

                case "expand":
                {
                    if (!target.TryGetCurrentPattern(ExpandCollapsePattern.Pattern, out object expObj))
                    {
                        return Refused("NO_EFFECT", "Control does not support ExpandCollapsePattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }
                    var ec = (ExpandCollapsePattern)expObj;
                    ExpandCollapseState beforeState = ec.Current.ExpandCollapseState;
                    if (beforeState == ExpandCollapseState.LeafNode)
                    {
                        return NoEffectVerified(preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Control is a leaf node and cannot expand or collapse.", preSnap, "uia_readback");
                    }
                    if (beforeState == ExpandCollapseState.Collapsed) ec.Expand();
                    else ec.Collapse();
                    dispatchedViaUiaPattern = true;
                    try
                    {
                        ExpandCollapseState afterState = ec.Current.ExpandCollapseState;
                        if (afterState != beforeState)
                        {
                            var confirmedSnap = ScanWindowCached(window);
                            return Confirmed(preHash, confirmedSnap.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                confirmedSnap, "uia_readback",
                                req.Profile ? new ActionProfileDto(2, 0, 0.0, Math.Round(MsBetween(tPreStart, tPreDone), 3), "CHANGED") : null);
                        }
                    }
                    catch { }
                    break;
                }

                case "scroll_item":
                    if (target.TryGetCurrentPattern(ScrollItemPattern.Pattern, out object siObj))
                    {
                        ((ScrollItemPattern)siObj).ScrollIntoView();
                        dispatchedViaUiaPattern = true;
                    }
                    else
                    {
                        return Refused("NO_EFFECT", "Control does not support ScrollItemPattern.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash, escalation: "foreground");
                    }
                    break;

                case "scroll":
                {
                    string dir = (req.Value ?? string.Empty).Trim().ToLowerInvariant();
                    if (dir.Length == 0) dir = "down";
                    ScrollAmount hAmt = ScrollAmount.NoAmount;
                    ScrollAmount vAmt = ScrollAmount.NoAmount;
                    bool horizontal = false;
                    switch (dir)
                    {
                        case "down": vAmt = ScrollAmount.SmallIncrement; break;
                        case "up": vAmt = ScrollAmount.SmallDecrement; break;
                        case "left": hAmt = ScrollAmount.SmallDecrement; horizontal = true; break;
                        case "right": hAmt = ScrollAmount.SmallIncrement; horizontal = true; break;
                        case "page_down": vAmt = ScrollAmount.LargeIncrement; break;
                        case "page_up": vAmt = ScrollAmount.LargeDecrement; break;
                        case "page_left": hAmt = ScrollAmount.LargeDecrement; horizontal = true; break;
                        case "page_right": hAmt = ScrollAmount.LargeIncrement; horizontal = true; break;
                        default:
                            return Refused("INVALID_SCROLL_DIRECTION",
                                $"Invalid scroll direction '{req.Value}'. Use down/up/left/right/page_down/page_up/page_left/page_right.",
                                Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash);
                    }
                    if (!target.TryGetCurrentPattern(ScrollPattern.Pattern, out object scrollObj))
                    {
                        return Refused("NO_EFFECT",
                            "Control does not support ScrollPattern. Use cu_mouse scroll if foreground scrolling is acceptable.",
                            Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash, escalation: "mouse");
                    }
                    var scrollPattern = (ScrollPattern)scrollObj;
                    ScrollPattern.ScrollPatternInformation before = scrollPattern.Current;
                    if (horizontal && !before.HorizontallyScrollable)
                    {
                        return Refused("NO_EFFECT", "Control is not horizontally scrollable.",
                            Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash, escalation: "mouse");
                    }
                    if (!horizontal && !before.VerticallyScrollable)
                    {
                        return Refused("NO_EFFECT", "Control is not vertically scrollable.",
                            Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash, escalation: "mouse");
                    }
                    double preV = before.VerticalScrollPercent;
                    double preH = before.HorizontalScrollPercent;
                    bool atBoundary = dir switch
                    {
                        "up" or "page_up" => preV >= 0.0 && preV <= 0.001,
                        "down" or "page_down" => preV >= 100.0,
                        "left" or "page_left" => preH >= 0.0 && preH <= 0.001,
                        "right" or "page_right" => preH >= 100.0,
                        _ => false
                    };
                    if (atBoundary)
                        return NoEffectVerified(preHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Already at scroll boundary.", preSnap, "scroll_percent");
                    scrollPattern.Scroll(hAmt, vAmt);
                    dispatchedViaUiaPattern = true;
                    try
                    {
                        ScrollPattern.ScrollPatternInformation after = scrollPattern.Current;
                        double postV = after.VerticalScrollPercent;
                        double postH = after.HorizontalScrollPercent;
                        if (Math.Abs(postV - preV) > 0.01 || Math.Abs(postH - preH) > 0.01)
                        {
                            var scrollPost = ScanWindowCached(window);
                            return Confirmed(preHash, scrollPost.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                scrollPost, "scroll_percent",
                                req.Profile ? new ActionProfileDto(2, 0, 0.0, Math.Round(MsBetween(tPreStart, tPreDone), 3), "CHANGED") : null);
                        }
                    }
                    catch { }
                    break;
                }

                case "click":
                    if (target.TryGetCurrentPattern(InvokePattern.Pattern, out object clickInvObj))
                    {
                        ((InvokePattern)clickInvObj).Invoke();
                        dispatchedViaUiaPattern = true;
                    }
                    else
                    {
                        var cr = ToRectDto(cur.BoundingRectangle);
                        if (req.BackgroundOnly)
                        {
                            return Refused("NEEDS_FOREGROUND", "click fallback requires foreground input.", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                                preHash, preHash, escalation: "foreground");
                        }
                        if (cr.W <= 0 || cr.H <= 0)
                        {
                            return Refused("NO_EFFECT", "Control has empty bounds for click fallback.", sw.Elapsed.TotalMilliseconds,
                                preHash, preHash);
                        }
                        if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string cfgS, out string cfgD, req.StateDir))
                        {
                            return Refused(cfgS, cfgD, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash,
                                escalation: cfgS == "NEEDS_FOREGROUND" ? "foreground" : "none");
                        }
                        int cx = (int)Math.Round(cr.X + cr.W * 0.5);
                        int cy = (int)Math.Round(cr.Y + cr.H * 0.5);
                        if (!MouseService.DispatchMouseAtPoint(hwnd, "click", cx, cy, 0, 0, 0, false, 0, req.StateDir, out string mS, out string mD))
                        {
                            return Refused(mS, mD, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash);
                        }
                        dispatchedViaPointer = true;
                    }
                    break;

                case "right_click":
                case "double_click":
                case "hover":
                {
                    var mr = ToRectDto(cur.BoundingRectangle);
                    if (req.BackgroundOnly)
                    {
                        return Refused("NEEDS_FOREGROUND", $"{act} requires foreground input.", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            preHash, preHash, escalation: "foreground");
                    }
                    if (mr.W <= 0 || mr.H <= 0)
                    {
                        return Refused("NO_EFFECT", $"Control has empty bounds for {act}.", sw.Elapsed.TotalMilliseconds,
                            preHash, preHash);
                    }
                    if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string mfgS, out string mfgD, req.StateDir))
                    {
                        return Refused(mfgS, mfgD, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash,
                            escalation: mfgS == "NEEDS_FOREGROUND" ? "foreground" : "none");
                    }
                    int mx = (int)Math.Round(mr.X + mr.W * 0.5);
                    int my = (int)Math.Round(mr.Y + mr.H * 0.5);
                    if (!MouseService.DispatchMouseAtPoint(hwnd, act, mx, my, 0, 0, 0, false, 0, req.StateDir, out string mStat, out string mDet))
                    {
                        return Refused(mStat, mDet, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash);
                    }
                    dispatchedViaPointer = true;
                    break;
                }

                case "press_key":
                case "hotkey":
                case "type_text":
                {
                    if (req.BackgroundOnly)
                    {
                        return Refused("NEEDS_FOREGROUND", "Keyboard actions require foreground input.", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            preHash, preHash, escalation: "foreground");
                    }
                    if (!KeyboardService.EnsureTargetForeground(hwnd, req.RequireForeground, !req.RequireForeground, out string fgStatus, out string fgDetail, req.StateDir))
                    {
                        return Refused(fgStatus, fgDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash,
                            escalation: fgStatus == "NEEDS_FOREGROUND" ? "foreground" : "none");
                    }
                    try { target.SetFocus(); } catch { }
                    if (KeyboardService.IsLowIntegritySandboxTarget(hwnd))
                        Win32Native.PostMessageW(hwnd, Win32Native.WM_SETFOCUS, IntPtr.Zero, IntPtr.Zero);
                    Thread.Sleep(10);
                    if (!KeyboardService.SendToFocusedWindow(hwnd, act, req.Value ?? string.Empty, 1, 15, req.StateDir, out string kStatus, out string kDetail))
                    {
                        return Refused(kStatus, kDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 2), preHash, preHash);
                    }
                    dispatchedViaKeyboard = true;
                    break;
                }

                default:
                    return Refused("UNSUPPORTED_ACTION", $"Unsupported action: {req.Action}", sw.Elapsed.TotalMilliseconds, preHash, preHash);
            }
        }
        catch (Exception ex)
        {
            return Refused("NO_EFFECT", ex.Message, sw.Elapsed.TotalMilliseconds, preHash, preHash);
        }

        // 7. Action-Induced Diff Check (poll up to 500ms first, then up to settleTimeoutMs)
        SnapshotDto postSnap = preSnap;
        string postHash = preHash;
        int initialWindowMs = Math.Min(500, Math.Max(150, req.SettleTimeoutMs));
        int maxWaitMs = Math.Max(initialWindowMs, req.SettleTimeoutMs);
        var waitSw = Stopwatch.StartNew();
        int[] pollDelays = { 15, 25, 40, 60, 75 };
        int pollIdx = 0;
        double PMs(long a, long b) => (b - a) * 1000.0 / Stopwatch.Frequency;

        while (waitSw.ElapsedMilliseconds < maxWaitMs)
        {
            int delay = pollDelays[Math.Min(pollIdx, pollDelays.Length - 1)];
            pollIdx++;
            Thread.Sleep(delay);
            try
            {
                if (!Win32Native.IsWindow(hwnd))
                {
                    return Settled(true, "CHANGED", preHash, "WINDOW_CLOSED", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                        "Window closed after action.", null, null, "changed", "window_closed", "none", NoEscalationReason);
                }

                postSnap = ScanWindowCached(window);
                scanCount++;
                postHash = postSnap.TreeHash;
                if (postHash != preHash)
                {
                    // Check if a modal dialog popped up as a child window.
                    var modalCond = new AndCondition(
                        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window),
                        new PropertyCondition(WindowPattern.IsModalProperty, true));
                    var modalEl = window.FindFirst(TreeScope.Children, modalCond);
                    if (modalEl != null)
                    {
                        return Settled(true, "BLOCKED_MODAL", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                            "Modal dialog detected after action.", postSnap,
                            req.Profile ? new ActionProfileDto(scanCount, pollIdx, Math.Round(waitSw.Elapsed.TotalMilliseconds, 3), Math.Round(PMs(tPreStart, tPreDone), 3), "BLOCKED_MODAL") : null,
                            "partial", "tree_hash", "none", NoEscalationReason);
                    }

                    return Settled(true, "CHANGED", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                        null, postSnap,
                        req.Profile ? new ActionProfileDto(scanCount, pollIdx, Math.Round(waitSw.Elapsed.TotalMilliseconds, 3), Math.Round(PMs(tPreStart, tPreDone), 3), "CHANGED") : null,
                        "changed", "tree_hash", "none", NoEscalationReason);
                }
            }
            catch { }
        }

        string noEffectEscalation;
        string noEffectReason;
        if (passwordSetValue)
        {
            noEffectEscalation = "none";
            noEffectReason = "Password controls are never read back; verify the field state without reading the secret value.";
        }
        else if (dispatchedViaPointer)
        {
            noEffectEscalation = "vision";
            noEffectReason = "No UIA tree change after foreground pointer action; use vision/crop to verify visual state.";
        }
        else if (dispatchedViaKeyboard)
        {
            noEffectEscalation = "none";
            noEffectReason = "Keyboard input dispatched without observable UIA tree change; inspect state or continue.";
        }
        else if (dispatchedViaUiaPattern)
        {
            noEffectEscalation = "foreground";
            noEffectReason = "UIA pattern dispatched without observable tree change; retry with foreground input or inspect state.";
        }
        else
        {
            noEffectEscalation = "none";
            noEffectReason = NoEscalationReason;
        }

        return Settled(true, "NO_EFFECT", preHash, postHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            "UIA tree hash unchanged after settle window.", postSnap,
            req.Profile ? new ActionProfileDto(scanCount, pollIdx, Math.Round(waitSw.Elapsed.TotalMilliseconds, 3), Math.Round(PMs(tPreStart, tPreDone), 3), "NO_EFFECT") : null,
            "unverifiable", "none", noEffectEscalation, noEffectReason);
    }

    public static ActionResult WaitForCondition(IntPtr hwnd, WaitForPredicate pred)
    {
        var sw = Stopwatch.StartNew();
        bool wantGone = pred.Disappeared || pred.Gone;
        bool hasElementFilter = !string.IsNullOrWhiteSpace(pred.AutomationId) ||
                                !string.IsNullOrWhiteSpace(pred.ControlType) ||
                                !string.IsNullOrWhiteSpace(pred.NameContains);

        ActionResult GoneSatisfied() => new ActionResult(
            true, "WAIT_SATISFIED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            Detail: "Target window closed / disappeared.", PostSnapshot: null, Profile: null,
            Effect: "confirmed", VerifiedBy: "window_closed",
            Escalation: new EscalationHintDto("none", "No escalation required."));

        if (hwnd == IntPtr.Zero || !Win32Native.IsWindow(hwnd))
        {
            if (wantGone)
                return GoneSatisfied();
            return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", sw.Elapsed.TotalMilliseconds, "Invalid HWND for wait_for.");
        }

        AutomationElement window;
        try
        {
            window = AutomationElement.FromHandle(hwnd);
        }
        catch (Exception ex) when (ex is ElementNotAvailableException || (ex is COMException && !Win32Native.IsWindow(hwnd)))
        {
            if (wantGone && !Win32Native.IsWindow(hwnd))
                return GoneSatisfied();
            throw;
        }

        int timeout = Math.Clamp(pred.TimeoutMs, 100, 15000);
        SnapshotDto? latest = null;
        string stableHash = "";
        long stableSinceMs = 0;

        while (true)
        {
            if (!Win32Native.IsWindow(hwnd))
            {
                if (wantGone)
                    return GoneSatisfied();
                return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Window handle invalidated during wait_for.", latest);
            }

            try
            {
                latest = ScanWindowCached(window);
            }
            catch (ElementNotAvailableException)
            {
                if (wantGone && !Win32Native.IsWindow(hwnd))
                    return GoneSatisfied();
                if (sw.ElapsedMilliseconds >= timeout)
                    break;
                Thread.Sleep(50);
                continue;
            }
            catch (COMException) when (!Win32Native.IsWindow(hwnd))
            {
                if (wantGone)
                    return GoneSatisfied();
                return new ActionResult(false, "TOCTOU_WINDOW_SWAPPED", "", "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Window handle invalidated during wait_for.", latest);
            }

            bool matched;
            if (wantGone && !hasElementFilter && pred.StableMs <= 0 && string.IsNullOrWhiteSpace(pred.TreeHashChangedFrom))
            {
                matched = !Win32Native.IsWindow(hwnd);
            }
            else if (pred.StableMs > 0)
            {
                long nowMs = sw.ElapsedMilliseconds;
                if (string.IsNullOrEmpty(stableHash) || !string.Equals(latest.TreeHash, stableHash, StringComparison.Ordinal))
                {
                    stableHash = latest.TreeHash;
                    stableSinceMs = nowMs;
                    matched = false;
                }
                else
                {
                    matched = (nowMs - stableSinceMs) >= pred.StableMs;
                }
            }
            else if (!string.IsNullOrWhiteSpace(pred.TreeHashChangedFrom))
            {
                matched = !string.Equals(latest.TreeHash, pred.TreeHashChangedFrom, StringComparison.Ordinal);
            }
            else
            {
                bool anyEl = latest.Elements.Any(e =>
                    (string.IsNullOrWhiteSpace(pred.AutomationId) || string.Equals(e.AutomationId, pred.AutomationId, StringComparison.Ordinal)) &&
                    (string.IsNullOrWhiteSpace(pred.ControlType) || string.Equals(e.ControlType, pred.ControlType, StringComparison.OrdinalIgnoreCase)) &&
                    (string.IsNullOrWhiteSpace(pred.NameContains) || e.Name.Contains(pred.NameContains, StringComparison.OrdinalIgnoreCase)));
                matched = wantGone ? !anyEl : anyEl;
            }

            if (matched)
            {
                return new ActionResult(true, "WAIT_SATISFIED", latest.TreeHash, latest.TreeHash, Math.Round(sw.Elapsed.TotalMilliseconds, 2),
                    "Predicate matched.", latest);
            }
            if (sw.ElapsedMilliseconds >= timeout)
                break;
            Thread.Sleep(50);
        }

        return new ActionResult(false, "WAIT_TIMEOUT", latest?.TreeHash ?? "", latest?.TreeHash ?? "", Math.Round(sw.Elapsed.TotalMilliseconds, 2),
            $"wait_for timed out after {timeout}ms.", latest);
    }
}

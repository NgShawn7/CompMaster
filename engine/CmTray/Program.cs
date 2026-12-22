using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using CompMaster.Shared;

namespace CmTray;

internal static class Program
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    private static string? GetArg(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

    [STAThread]
    public static int Main(string[] args)
    {
        if (HasFlag(args, "--self-check"))
        {
            Console.WriteLine("{\"ok\":true,\"component\":\"CmTray\",\"winForms\":true,\"overlaySupported\":true}");
            return 0;
        }

        string? testOverlayStr = GetArg(args, "--test-overlay");
        if (testOverlayStr != null)
        {
            double sec = double.TryParse(testOverlayStr, System.Globalization.CultureInfo.InvariantCulture, out double sv) ? Math.Clamp(sv, 0.4, 15.0) : 2.0;
            string previewDir = Path.Combine(Path.GetTempPath(), $"cm_overlay_preview_{Environment.ProcessId}");
            Directory.CreateDirectory(previewDir);
            ApplicationConfiguration.Initialize();
            using var previewCtrl = new StatusOverlayController(previewDir, initiallyEnabled: true);
            previewCtrl.ForcePreview(StatusOverlayVisualMode.Active, (int)Math.Round(sec * 1000.0));
            using var stopTimer = new System.Windows.Forms.Timer { Interval = (int)Math.Round(sec * 1000.0) + 500 };
            stopTimer.Tick += (_, _) => Application.ExitThread();
            stopTimer.Start();
            Application.Run();
            try { Directory.Delete(previewDir, true); } catch { }
            Console.WriteLine(JsonSerializer.Serialize(new { ok = true, component = "CmTray", testOverlaySeconds = sec }));
            return 0;
        }

        string stateDir = GetArg(args, "--state-dir")
            ?? CmEnv.GetEnv("CM_STATE_DIR", "CU_STATE_DIR")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CompMaster", "state");
        string? explicitUrl = GetArg(args, "--url");
        bool stayOpen = HasFlag(args, "--stay-open");

        Directory.CreateDirectory(stateDir);
        string mutexSuffix = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(stateDir).ToLowerInvariant())))[..12];
        using var mutex = new Mutex(true, $"Local\\CmTray_{mutexSuffix}", out bool createdNew);
        if (!createdNew)
            return 0;

        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, _) => { };
        using var ctx = new TrayAppContext(stateDir, explicitUrl, stayOpen);
        Application.Run(ctx);
        return 0;
    }

    private sealed class TrayAppContext : ApplicationContext
    {
        private readonly string _stateDir;
        private readonly string? _explicitUrl;
        private readonly bool _stayOpen;
        private readonly NotifyIcon _notifyIcon;
        private readonly System.Windows.Forms.Timer _pollTimer;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(2) };

        private readonly ToolStripMenuItem _headerItem;
        private readonly ToolStripMenuItem _openItem;
        private readonly ToolStripMenuItem _skillStudioItem;
        private readonly ToolStripMenuItem _appsItem;
        private readonly ToolStripMenuItem _settingsItem;
        private readonly ToolStripMenuItem _safeItem;
        private readonly ToolStripMenuItem _turboItem;
        private readonly ToolStripMenuItem _unresItem;
        private readonly ToolStripMenuItem _killToggleItem;
        private readonly ToolStripMenuItem _overlayItem;
        private readonly ToolStripMenuItem _exitItem;
        private readonly StatusOverlayController _overlay;
        private static readonly JsonSerializerOptions IndentedJsonOpts = new() { WriteIndented = true };
        private readonly HashSet<string> _notifiedConsentIds = new(StringComparer.OrdinalIgnoreCase);

        private TrayText _text = TrayText.For("en");
        private string _currentMode = "strict";
        private bool _isKilled;
        private int? _remainingSec;
        private string _lastVisualKey = "";
        private int _idleTicks;
        private IntPtr _currentHIcon = IntPtr.Zero;
        private Icon? _currentIcon;
        private bool _balloonOpensApps;

        public TrayAppContext(string stateDir, string? explicitUrl, bool stayOpen)
        {
            _stateDir = stateDir;
            _explicitUrl = explicitUrl;
            _stayOpen = stayOpen;

            var menu = new ContextMenuStrip();
            _headerItem = new ToolStripMenuItem("CompMaster") { Enabled = false };
            _openItem = new ToolStripMenuItem(_text.OpenControlCenter, null, (_, _) => OpenDashboard("overview"));
            _skillStudioItem = new ToolStripMenuItem(_text.Automations, null, (_, _) => OpenDashboard("skills"));
            _appsItem = new ToolStripMenuItem(_text.AppPermissions, null, (_, _) => OpenDashboard("apps"));
            _settingsItem = new ToolStripMenuItem(_text.SystemSettings, null, (_, _) => OpenDashboard("settings"));
            _safeItem = new ToolStripMenuItem(_text.ModeStandard, null, async (_, _) => await PostModeAsync("strict"));
            _turboItem = new ToolStripMenuItem(_text.ModeFast, null, async (_, _) => await PostModeAsync("turbo"));
            _unresItem = new ToolStripMenuItem(_text.ModeExtended, null, async (_, _) => await PostModeAsync("unrestricted", 30));
            _killToggleItem = new ToolStripMenuItem(_text.EmergencyPause, null, async (_, _) => await ToggleKillAsync());
            bool overlayInitEnabled = !string.Equals(
                CmEnv.GetEnv("CM_DISABLE_STATUS_OVERLAY", "CU_DISABLE_AURA"),
                "1",
                StringComparison.Ordinal);
            _overlay = new StatusOverlayController(stateDir, initiallyEnabled: overlayInitEnabled);
            _overlayItem = new ToolStripMenuItem(_text.StatusEdgeIndicator) { Checked = overlayInitEnabled };
            _overlayItem.Click += (_, _) =>
            {
                _overlay.Enabled = !_overlay.Enabled;
                _overlayItem.Checked = _overlay.Enabled;
            };
            _exitItem = new ToolStripMenuItem(_text.ExitTray, null, (_, _) => ExitThread());

            menu.Items.Add(_headerItem);
            menu.Items.Add(_openItem);
            menu.Items.Add(_skillStudioItem);
            menu.Items.Add(_appsItem);
            menu.Items.Add(_settingsItem);
            menu.Items.Add(_overlayItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_safeItem);
            menu.Items.Add(_turboItem);
            menu.Items.Add(_unresItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_killToggleItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(_exitItem);

            _notifyIcon = new NotifyIcon
            {
                Visible = true,
                ContextMenuStrip = menu,
                Text = _text.Tooltip(false, "strict")
            };
            _notifyIcon.MouseClick += (_, e) =>
            {
                if (e.Button == MouseButtons.Left)
                    OpenDashboard("overview");
            };
            _notifyIcon.BalloonTipClicked += (_, _) =>
            {
                if (_balloonOpensApps)
                    OpenDashboard("apps");
            };

            RefreshState();
            _pollTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            _pollTimer.Tick += (_, _) => RefreshState();
            _pollTimer.Start();
        }

        private (string? Url, string? AuthUrl, string? Csrf) ReadControlCenterMeta()
        {
            try
            {
                string infoPath = Path.Combine(_stateDir, "control_center.json");
                if (File.Exists(infoPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(infoPath));
                    string? url = doc.RootElement.TryGetProperty("url", out var u) ? u.GetString() : null;
                    string? authUrl = doc.RootElement.TryGetProperty("authUrl", out var au) ? au.GetString() : null;
                    string? csrf = doc.RootElement.TryGetProperty("csrfToken", out var c) ? c.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(url))
                        return (url.TrimEnd('/'), string.IsNullOrWhiteSpace(authUrl) ? null : authUrl.Trim(), csrf);
                }
            }
            catch { }
            return (_explicitUrl?.TrimEnd('/'), null, null);
        }

        private void OpenDashboard(string? tab = null)
        {
            var (url, authUrl, _) = ReadControlCenterMeta();
            string target;
            if (!string.IsNullOrWhiteSpace(authUrl))
            {
                target = !string.IsNullOrWhiteSpace(tab)
                    ? $"{authUrl}{(authUrl.Contains('?') ? "&" : "?")}next={Uri.EscapeDataString(tab)}"
                    : authUrl;
            }
            else if (!string.IsNullOrWhiteSpace(url))
            {
                target = !string.IsNullOrWhiteSpace(tab) ? $"{url}/#{tab}" : url;
            }
            else
            {
                target = Path.Combine(_stateDir, "token_dashboard.html");
            }
            try
            {
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
            }
            catch { }
        }

        private async Task PostModeAsync(string mode, int? autoRevertMin = null)
        {
            var (url, _, csrf) = ReadControlCenterMeta();
            if (!string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(csrf))
            {
                try
                {
                    var payload = JsonSerializer.Serialize(new
                    {
                        mode,
                        autoRevertMinutes = autoRevertMin,
                        revertOnReboot = true
                    });
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{url}/api/mode")
                    {
                        Content = new StringContent(payload, Encoding.UTF8, "application/json")
                    };
                    req.Headers.Add("X-CM-CSRF", csrf);
                    req.Headers.Add("X-CM-TRAY-AUTH", csrf);
                    await _http.SendAsync(req);
                    RefreshState();
                    return;
                }
                catch { }
            }

            // Direct file fallback if Control Center HTTP is momentarily unreachable
            try
            {
                string path = Path.Combine(_stateDir, "policy_profile.json");
                bool isTurbo = mode == "turbo";
                bool isUnres = mode == "unrestricted";
                long bootMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Environment.TickCount64;
                string? exp = (isUnres && autoRevertMin is > 0)
                    ? DateTime.UtcNow.AddMinutes(autoRevertMin.Value).ToString("O")
                    : null;

                // Preserve existing guard/watchdog, inputGap and appRules properties when rewriting the profile.
                var preserved = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                try
                {
                    if (File.Exists(path))
                    {
                        using var existingDoc = JsonDocument.Parse(File.ReadAllText(path));
                        if (existingDoc.RootElement.ValueKind == JsonValueKind.Object)
                        {
                            foreach (string key in new[] { "guard", "watchdog", "inputGap", "appRules" })
                            {
                                if (existingDoc.RootElement.TryGetProperty(key, out var prop) && prop.ValueKind == JsonValueKind.Object)
                                    preserved[key] = prop.Clone();
                            }
                        }
                    }
                }
                catch { }

                var obj = new Dictionary<string, object?>
                {
                    ["mode"] = mode,
                    ["allowL2WithoutApproval"] = isTurbo || isUnres,
                    ["allowL3Targets"] = isUnres,
                    ["allowUnrestrictedTier0"] = isUnres,
                    ["allowAllBrowserTabs"] = false,
                    ["revertOnReboot"] = true
                };
                foreach (var kv in preserved)
                {
                    obj[kv.Key] = kv.Value;
                }
                if (isUnres)
                {
                    obj["bootSessionMs"] = bootMs;
                    if (exp != null) obj["expiresAtUtc"] = exp;
                }
                File.WriteAllText(path, JsonSerializer.Serialize(obj, IndentedJsonOpts));
                RefreshState();
            }
            catch { }
        }

        private async Task ToggleKillAsync()
        {
            bool resume = _isKilled;
            bool confirmGuardReset = false;
            if (resume)
            {
                try
                {
                    string kfPath = Path.Combine(_stateDir, "KILL_SWITCH");
                    if (File.Exists(kfPath))
                    {
                        string raw = File.ReadAllText(kfPath).Trim();
                        if (raw.StartsWith('{'))
                        {
                            using var doc = JsonDocument.Parse(raw);
                            string src = doc.RootElement.TryGetProperty("source", out var sp) ? (sp.GetString() ?? "") : "";
                            if (string.Equals(src, "guard", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(src, "watchdog", StringComparison.OrdinalIgnoreCase))
                            {
                                var ans = MessageBox.Show(
                                    _text.ConfirmResumeBody,
                                    _text.ConfirmResumeTitle,
                                    MessageBoxButtons.YesNo,
                                    MessageBoxIcon.Warning);
                                if (ans != DialogResult.Yes)
                                    return;
                                confirmGuardReset = true;
                            }
                        }
                    }
                }
                catch { }
            }

            var (url, _, csrf) = ReadControlCenterMeta();
            if (!string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(csrf))
            {
                try
                {
                    string ep = resume ? "/api/resume" : "/api/kill";
                    string jsonBody = (resume && confirmGuardReset) ? "{\"confirmWatchdogReset\":true}" : "{}";
                    using var req = new HttpRequestMessage(HttpMethod.Post, $"{url}{ep}")
                    {
                        Content = new StringContent(jsonBody, Encoding.UTF8, "application/json")
                    };
                    req.Headers.Add("X-CM-CSRF", csrf);
                    req.Headers.Add("X-CM-TRAY-AUTH", csrf);
                    await _http.SendAsync(req);
                    RefreshState();
                    return;
                }
                catch { }
            }

            try
            {
                string kf = Path.Combine(_stateDir, "KILL_SWITCH");
                if (resume)
                {
                    if (File.Exists(kf)) File.Delete(kf);
                }
                else
                {
                    File.WriteAllText(kf, "{\"source\":\"tray\",\"reason\":\"USER_TRAY_KILL\"}");
                }
                RefreshState();
            }
            catch { }
        }

        private List<string> ReadPendingConsentIdsFromFile()
        {
            var ids = new List<string>();
            try
            {
                string consentPath = Path.Combine(_stateDir, "app_consent.json");
                if (!File.Exists(consentPath))
                    return ids;
                using var doc = JsonDocument.Parse(File.ReadAllText(consentPath));
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                    return ids;
                if (doc.RootElement.TryGetProperty("pending", out var pending) && pending.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in pending.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.Object)
                            continue;
                        if (item.TryGetProperty("requestId", out var rid) && rid.ValueKind == JsonValueKind.String)
                        {
                            string? id = rid.GetString();
                            if (!string.IsNullOrWhiteSpace(id))
                                ids.Add(id!.Trim());
                        }
                    }
                }
            }
            catch { }
            return ids;
        }

        private List<string> ReadPendingConsentIds(out string? remoteLanguage)
        {
            remoteLanguage = null;
            List<string>? ids = null;
            try
            {
                var (url, _, csrf) = ReadControlCenterMeta();
                if (!string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(csrf))
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(800));
                    using var req = new HttpRequestMessage(HttpMethod.Get, $"{url}/api/state");
                    req.Headers.Add("X-CM-TRAY-AUTH", csrf);
                    using var resp = _http.Send(req, HttpCompletionOption.ResponseContentRead, cts.Token);
                    if (resp.IsSuccessStatusCode)
                    {
                        string raw = resp.Content.ReadAsStringAsync(cts.Token).GetAwaiter().GetResult();
                        using var doc = JsonDocument.Parse(raw);
                        if (doc.RootElement.ValueKind == JsonValueKind.Object)
                        {
                            if (doc.RootElement.TryGetProperty("uiSettings", out var ui) &&
                                ui.ValueKind == JsonValueKind.Object &&
                                ui.TryGetProperty("language", out var langProp) &&
                                langProp.ValueKind == JsonValueKind.String)
                            {
                                string? lang = langProp.GetString();
                                if (!string.IsNullOrWhiteSpace(lang))
                                    remoteLanguage = lang;
                            }
                            if (doc.RootElement.TryGetProperty("appConsentSummary", out var summary) &&
                                summary.ValueKind == JsonValueKind.Object)
                            {
                                ids = new List<string>();
                                if (summary.TryGetProperty("pendingRequestIds", out var pids) && pids.ValueKind == JsonValueKind.Array)
                                {
                                    foreach (var item in pids.EnumerateArray())
                                    {
                                        if (item.ValueKind == JsonValueKind.String)
                                        {
                                            string? id = item.GetString();
                                            if (!string.IsNullOrWhiteSpace(id))
                                                ids.Add(id!.Trim());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }
            if (ids != null)
                return ids;
            return ReadPendingConsentIdsFromFile();
        }

        private string ReadLanguageFromUiSettingsFile(string? fallback)
        {
            try
            {
                string settingsPath = Path.Combine(_stateDir, "ui_settings.json");
                if (File.Exists(settingsPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(settingsPath));
                    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                        doc.RootElement.TryGetProperty("language", out var langProp) &&
                        langProp.ValueKind == JsonValueKind.String)
                    {
                        string? lang = langProp.GetString();
                        if (!string.IsNullOrWhiteSpace(lang))
                            return TrayText.NormalizeLanguage(lang);
                    }
                }
            }
            catch { }
            return TrayText.NormalizeLanguage(fallback);
        }

        private void ApplyMenuText()
        {
            _openItem.Text = _text.OpenControlCenter;
            _skillStudioItem.Text = _text.Automations;
            _appsItem.Text = _text.AppPermissions;
            _settingsItem.Text = _text.SystemSettings;
            _overlayItem.Text = _text.StatusEdgeIndicator;
            _safeItem.Text = _text.ModeStandard;
            _turboItem.Text = _text.ModeFast;
            _unresItem.Text = _text.ModeExtended;
            _killToggleItem.Text = _isKilled ? _text.ResumeOperation : _text.EmergencyPause;
            _exitItem.Text = _text.ExitTray;
        }

        private void UpdateAppsConsentState(List<string> pendingIds)
        {
            int pendingCount = pendingIds.Count;
            _appsItem.Text = _text.AppPermissionsLabel(pendingCount);

            bool hasNew = false;
            foreach (string id in pendingIds)
            {
                if (!string.IsNullOrWhiteSpace(id) && !_notifiedConsentIds.Contains(id))
                {
                    hasNew = true;
                    break;
                }
            }
            if (!hasNew)
                return;

            foreach (string id in pendingIds)
            {
                if (!string.IsNullOrWhiteSpace(id))
                    _notifiedConsentIds.Add(id);
            }
            _balloonOpensApps = true;
            _notifyIcon.ShowBalloonTip(
                5000,
                _text.BalloonTitle,
                _text.BalloonBody(pendingCount),
                ToolTipIcon.Info);
        }

        private void RefreshState()
        {
            _isKilled = File.Exists(Path.Combine(_stateDir, "KILL_SWITCH"));
            _currentMode = "strict";
            _remainingSec = null;

            try
            {
                string profPath = Path.Combine(_stateDir, "policy_profile.json");
                if (File.Exists(profPath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(profPath));
                    string m = doc.RootElement.TryGetProperty("mode", out var mp) ? (mp.GetString() ?? "strict").ToLowerInvariant() : "strict";
                    _currentMode = m is "turbo" or "unrestricted" ? m : "strict";
                    if (_currentMode == "unrestricted" &&
                        doc.RootElement.TryGetProperty("expiresAtUtc", out var ep) &&
                        DateTime.TryParse(ep.GetString(), null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime expUtc))
                    {
                        int rem = (int)Math.Floor((expUtc.ToUniversalTime() - DateTime.UtcNow).TotalSeconds);
                        if (rem <= 0)
                            _currentMode = "strict";
                        else
                            _remainingSec = rem;
                    }
                }
            }
            catch { }

            List<string> pendingIds = ReadPendingConsentIds(out string? remoteLanguage);
            string language = !string.IsNullOrWhiteSpace(remoteLanguage)
                ? TrayText.NormalizeLanguage(remoteLanguage)
                : ReadLanguageFromUiSettingsFile(null);
            _text = TrayText.For(language);
            ApplyMenuText();

            string tip = _text.Tooltip(_isKilled, _currentMode);

            _headerItem.Text = "CompMaster";
            _safeItem.Checked = !_isKilled && _currentMode == "strict";
            _turboItem.Checked = !_isKilled && _currentMode == "turbo";
            _unresItem.Checked = !_isKilled && _currentMode == "unrestricted";
            _killToggleItem.Text = _isKilled ? _text.ResumeOperation : _text.EmergencyPause;

            _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;

            string visKey = _isKilled ? "killed" : _currentMode;
            if (visKey != _lastVisualKey)
            {
                _lastVisualKey = visKey;
                UpdateBadgeIcon(visKey);
            }

            UpdateAppsConsentState(pendingIds);

            if (!_stayOpen)
            {
                bool hasControlCenter = File.Exists(Path.Combine(_stateDir, "control_center.json"));
                string clientsDir = Path.Combine(_stateDir, "clients");
                bool hasLeases = Directory.Exists(clientsDir) && Directory.EnumerateFiles(clientsDir, "*.lease").Any();
                if (!hasControlCenter && !hasLeases)
                {
                    _idleTicks++;
                    if (_idleTicks >= 10)
                        ExitThread();
                }
                else
                {
                    _idleTicks = 0;
                }
            }
        }

        private void UpdateBadgeIcon(string modeKey)
        {
            Color fill = modeKey switch
            {
                "turbo" => Color.FromArgb(245, 158, 11),
                "unrestricted" => Color.FromArgb(239, 68, 68),
                "killed" => Color.FromArgb(153, 27, 27),
                _ => Color.FromArgb(34, 197, 94)
            };

            using var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using var bgBrush = new SolidBrush(Color.FromArgb(15, 23, 42));
                g.FillEllipse(bgBrush, 1, 1, 30, 30);
                using var ringPen = new Pen(fill, 3.2f);
                g.DrawEllipse(ringPen, 3, 3, 26, 26);

                if (modeKey == "killed")
                {
                    using var xPen = new Pen(Color.White, 3.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                    g.DrawLine(xPen, 10, 10, 22, 22);
                    g.DrawLine(xPen, 22, 10, 10, 22);
                }
                else
                {
                    using var centerBrush = new SolidBrush(fill);
                    g.FillEllipse(centerBrush, 10, 10, 12, 12);
                }
            }

            IntPtr newHIcon = bmp.GetHicon();
            Icon newIcon = (Icon)Icon.FromHandle(newHIcon).Clone();
            DestroyIcon(newHIcon);

            var oldIcon = _currentIcon;
            _currentIcon = newIcon;
            _notifyIcon.Icon = newIcon;
            oldIcon?.Dispose();
            if (_currentHIcon != IntPtr.Zero)
            {
                DestroyIcon(_currentHIcon);
                _currentHIcon = IntPtr.Zero;
            }
        }

        protected override void ExitThreadCore()
        {
            _pollTimer.Stop();
            _pollTimer.Dispose();
            _overlay.Dispose();
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _currentIcon?.Dispose();
            _http.Dispose();
            base.ExitThreadCore();
        }
    }
}

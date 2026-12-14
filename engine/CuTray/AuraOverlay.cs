using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows.Forms;

namespace CuTray;

internal enum AuraVisualMode
{
    Hidden,
    Active,
    Paused,
    KilledFlash
}

internal static class AuraNative
{
    public const int WS_EX_LAYERED = 0x00080000;
    public const int WS_EX_TRANSPARENT = 0x00000020;
    public const int WS_EX_TOPMOST = 0x00000008;
    public const int WS_EX_TOOLWINDOW = 0x00000080;
    public const int WS_EX_NOACTIVATE = 0x08000000;

    public const int WM_NCHITTEST = 0x0084;
    public const int HTTRANSPARENT = -1;

    public const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;
    public const uint WDA_MONITOR = 0x00000001;

    public const byte AC_SRC_OVER = 0x00;
    public const byte AC_SRC_ALPHA = 0x01;
    public const uint ULW_ALPHA = 0x00000002;

    public const int SW_SHOWNOACTIVATE = 4;
    public static readonly IntPtr HWND_TOPMOST = new(-1);
    public const uint SWP_NOACTIVATE = 0x0010;
    public const uint SWP_SHOWWINDOW = 0x0040;

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SIZE
    {
        public int Width;
        public int Height;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool UpdateLayeredWindow(
        IntPtr hwnd,
        IntPtr hdcDst,
        ref POINT pptDst,
        ref SIZE psize,
        IntPtr hdcSrc,
        ref POINT pptSrc,
        uint crKey,
        ref BLENDFUNCTION pblend,
        uint dwFlags);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetWindowPos(
        IntPtr hWnd,
        IntPtr hWndInsertAfter,
        int X,
        int Y,
        int cx,
        int cy,
        uint uFlags);

    [DllImport("user32.dll")]
    public static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    public static extern IntPtr CreateCompatibleDC(IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteDC(IntPtr hDC);

    [DllImport("gdi32.dll")]
    public static extern IntPtr SelectObject(IntPtr hDC, IntPtr hObject);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteObject(IntPtr hObject);
}

internal sealed class AuraOverlayForm : Form
{
    public const string OverlayWindowTitle = "__CuAuraOverlay__";
    private const int GlowThicknessPx = 34;

    private readonly Rectangle _screenBounds;
    private IntPtr _memDc = IntPtr.Zero;
    private IntPtr _hBitmap = IntPtr.Zero;
    private IntPtr _oldBitmap = IntPtr.Zero;
    private AuraVisualMode _cachedColorMode = AuraVisualMode.Hidden;
    private bool _shown;

    public AuraOverlayForm(Rectangle screenBounds)
    {
        _screenBounds = screenBounds;
        Text = OverlayWindowTitle;
        Name = OverlayWindowTitle;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        Bounds = screenBounds;
        TopMost = true;
        Enabled = false;
    }

    protected override bool ShowWithoutActivation => true;

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ExStyle |= AuraNative.WS_EX_LAYERED
                        | AuraNative.WS_EX_TRANSPARENT
                        | AuraNative.WS_EX_TOPMOST
                        | AuraNative.WS_EX_TOOLWINDOW
                        | AuraNative.WS_EX_NOACTIVATE;
            return cp;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        bool allowCapture = string.Equals(
            Environment.GetEnvironmentVariable("CU_AURA_ALLOW_CAPTURE"),
            "1",
            StringComparison.Ordinal);
        if (!allowCapture)
        {
            if (!AuraNative.SetWindowDisplayAffinity(Handle, AuraNative.WDA_EXCLUDEFROMCAPTURE))
            {
                // Fallback on pre-2004 Win10 builds
                AuraNative.SetWindowDisplayAffinity(Handle, AuraNative.WDA_MONITOR);
            }
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == AuraNative.WM_NCHITTEST)
        {
            m.Result = new IntPtr(AuraNative.HTTRANSPARENT);
            return;
        }
        base.WndProc(ref m);
    }

    private void ReleaseCachedSurface()
    {
        if (_memDc != IntPtr.Zero)
        {
            if (_oldBitmap != IntPtr.Zero)
            {
                AuraNative.SelectObject(_memDc, _oldBitmap);
                _oldBitmap = IntPtr.Zero;
            }
            if (_hBitmap != IntPtr.Zero)
            {
                AuraNative.DeleteObject(_hBitmap);
                _hBitmap = IntPtr.Zero;
            }
            AuraNative.DeleteDC(_memDc);
            _memDc = IntPtr.Zero;
        }
    }

    private void EnsureCachedSurface(AuraVisualMode colorMode)
    {
        if (_memDc != IntPtr.Zero && _hBitmap != IntPtr.Zero && _cachedColorMode == colorMode)
            return;

        ReleaseCachedSurface();
        _cachedColorMode = colorMode;

        int w = Math.Max(1, _screenBounds.Width);
        int h = Math.Max(1, _screenBounds.Height);
        int glow = Math.Max(4, Math.Min(GlowThicknessPx, Math.Min(w, h) / 4));

        // Ocean-blue Codex palette by default; amber for paused; crimson for kill flash
        (byte rimR, byte rimG, byte rimB, byte glowR, byte glowG, byte glowB) = colorMode switch
        {
            AuraVisualMode.Paused => ((byte)251, (byte)191, (byte)36, (byte)245, (byte)158, (byte)11),
            AuraVisualMode.KilledFlash => ((byte)248, (byte)113, (byte)113, (byte)239, (byte)68, (byte)68),
            _ => ((byte)125, (byte)211, (byte)252, (byte)14, (byte)165, (byte)233)
        };

        using var bmp = new Bitmap(w, h, PixelFormat.Format32bppPArgb);
        var rect = new Rectangle(0, 0, w, h);
        var bmpData = bmp.LockBits(rect, ImageLockMode.WriteOnly, PixelFormat.Format32bppPArgb);
        try
        {
            int stride = bmpData.Stride;
            byte[] buf = new byte[stride * h];

            byte[] edgeAlpha = new byte[glow];
            byte[] edgeR = new byte[glow];
            byte[] edgeG = new byte[glow];
            byte[] edgeB = new byte[glow];
            for (int d = 0; d < glow; d++)
            {
                double t = (double)d / glow;
                double intensity = d < 2
                    ? (d == 0 ? 0.96 : 0.84)
                    : 0.72 * Math.Pow(1.0 - t, 2.35);
                byte a = (byte)Math.Clamp((int)Math.Round(intensity * 255.0), 0, 255);
                double rimBlend = d < 4 ? (1.0 - d / 4.0) : 0.0;
                double r = rimR * rimBlend + glowR * (1.0 - rimBlend);
                double g = rimG * rimBlend + glowG * (1.0 - rimBlend);
                double b = rimB * rimBlend + glowB * (1.0 - rimBlend);
                double aFactor = a / 255.0;
                edgeAlpha[d] = a;
                edgeR[d] = (byte)Math.Clamp((int)Math.Round(r * aFactor), 0, 255);
                edgeG[d] = (byte)Math.Clamp((int)Math.Round(g * aFactor), 0, 255);
                edgeB[d] = (byte)Math.Clamp((int)Math.Round(b * aFactor), 0, 255);
            }

            for (int y = 0; y < h; y++)
            {
                int dy = Math.Min(y, h - 1 - y);
                bool inYBand = dy < glow;
                int rowOff = y * stride;

                if (inYBand)
                {
                    for (int x = 0; x < w; x++)
                    {
                        int dx = Math.Min(x, w - 1 - x);
                        int d = dx < dy ? dx : dy;
                        int idx = rowOff + x * 4;
                        buf[idx] = edgeB[d];
                        buf[idx + 1] = edgeG[d];
                        buf[idx + 2] = edgeR[d];
                        buf[idx + 3] = edgeAlpha[d];
                    }
                }
                else
                {
                    for (int x = 0; x < glow; x++)
                    {
                        int idx = rowOff + x * 4;
                        buf[idx] = edgeB[x];
                        buf[idx + 1] = edgeG[x];
                        buf[idx + 2] = edgeR[x];
                        buf[idx + 3] = edgeAlpha[x];
                    }
                    int rightStart = w - glow;
                    for (int x = rightStart; x < w; x++)
                    {
                        int d = w - 1 - x;
                        int idx = rowOff + x * 4;
                        buf[idx] = edgeB[d];
                        buf[idx + 1] = edgeG[d];
                        buf[idx + 2] = edgeR[d];
                        buf[idx + 3] = edgeAlpha[d];
                    }
                }
            }

            Marshal.Copy(buf, 0, bmpData.Scan0, buf.Length);
        }
        finally
        {
            bmp.UnlockBits(bmpData);
        }

        IntPtr screenDc = AuraNative.GetDC(IntPtr.Zero);
        try
        {
            _memDc = AuraNative.CreateCompatibleDC(screenDc);
            _hBitmap = bmp.GetHbitmap(Color.FromArgb(0));
            _oldBitmap = AuraNative.SelectObject(_memDc, _hBitmap);
        }
        finally
        {
            AuraNative.ReleaseDC(IntPtr.Zero, screenDc);
        }
    }

    public void RenderFrame(AuraVisualMode colorMode, byte constantAlpha)
    {
        if (constantAlpha == 0 || colorMode == AuraVisualMode.Hidden)
        {
            if (_shown)
            {
                Hide();
                _shown = false;
            }
            return;
        }

        if (!IsHandleCreated)
            CreateHandle();

        EnsureCachedSurface(colorMode);

        if (!_shown)
        {
            AuraNative.ShowWindow(Handle, AuraNative.SW_SHOWNOACTIVATE);
            AuraNative.SetWindowPos(
                Handle,
                AuraNative.HWND_TOPMOST,
                _screenBounds.Left,
                _screenBounds.Top,
                _screenBounds.Width,
                _screenBounds.Height,
                AuraNative.SWP_NOACTIVATE | AuraNative.SWP_SHOWWINDOW);
            _shown = true;
        }

        IntPtr screenDc = AuraNative.GetDC(IntPtr.Zero);
        try
        {
            var ptDst = new AuraNative.POINT { X = _screenBounds.Left, Y = _screenBounds.Top };
            var size = new AuraNative.SIZE { Width = _screenBounds.Width, Height = _screenBounds.Height };
            var ptSrc = new AuraNative.POINT { X = 0, Y = 0 };
            var blend = new AuraNative.BLENDFUNCTION
            {
                BlendOp = AuraNative.AC_SRC_OVER,
                BlendFlags = 0,
                SourceConstantAlpha = constantAlpha,
                AlphaFormat = AuraNative.AC_SRC_ALPHA
            };
            AuraNative.UpdateLayeredWindow(
                Handle,
                screenDc,
                ref ptDst,
                ref size,
                _memDc,
                ref ptSrc,
                0,
                ref blend,
                AuraNative.ULW_ALPHA);
        }
        finally
        {
            AuraNative.ReleaseDC(IntPtr.Zero, screenDc);
        }
    }

    protected override void Dispose(bool disposing)
    {
        ReleaseCachedSurface();
        base.Dispose(disposing);
    }
}

internal sealed class AuraController : IDisposable
{
    private readonly string _stateDir;
    private readonly List<AuraOverlayForm> _overlays = new();
    private readonly System.Windows.Forms.Timer _animTimer;

    private bool _enabled = true;
    private bool _disposed;
    private DateTime _lastStateReadUtc = DateTime.MinValue;
    private DateTime _lastAuraFileMtime = DateTime.MinValue;
    private long _activeUntilMs;
    private bool _wasKilled;
    private long _killFlashUntilMs;

    private AuraVisualMode _targetMode = AuraVisualMode.Hidden;
    private AuraVisualMode _displayMode = AuraVisualMode.Active;
    private double _currentAlpha;
    private double _phaseRad;
    private long _lastTickMs;

    public bool Enabled
    {
        get => _enabled;
        set
        {
            _enabled = value;
            if (!_enabled)
            {
                _targetMode = AuraVisualMode.Hidden;
                _currentAlpha = 0;
                foreach (var ov in _overlays)
                    ov.RenderFrame(AuraVisualMode.Hidden, 0);
            }
        }
    }

    public AuraController(string stateDir, bool initiallyEnabled = true)
    {
        _stateDir = stateDir;
        _enabled = initiallyEnabled;
        _lastTickMs = Environment.TickCount64;

        foreach (var scr in Screen.AllScreens)
        {
            _overlays.Add(new AuraOverlayForm(scr.Bounds));
        }

        _animTimer = new System.Windows.Forms.Timer { Interval = 33 };
        _animTimer.Tick += (_, _) => OnTick();
        _animTimer.Start();
    }

    public void ForcePreview(AuraVisualMode mode, int durationMs)
    {
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        _enabled = true;
        _activeUntilMs = nowMs + Math.Max(200, durationMs);
        _targetMode = mode;
        _displayMode = mode;
    }

    private void PollStateFilesIfDue()
    {
        DateTime nowUtc = DateTime.UtcNow;
        if ((nowUtc - _lastStateReadUtc).TotalMilliseconds < 140)
            return;
        _lastStateReadUtc = nowUtc;

        long nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        bool killed = File.Exists(Path.Combine(_stateDir, "KILL_SWITCH"));
        if (killed && !_wasKilled)
        {
            _killFlashUntilMs = nowUnixMs + 600;
        }
        _wasKilled = killed;

        if (killed)
        {
            _targetMode = nowUnixMs < _killFlashUntilMs ? AuraVisualMode.KilledFlash : AuraVisualMode.Hidden;
            return;
        }

        if (File.Exists(Path.Combine(_stateDir, "PAUSED_FOR_HUMAN")))
        {
            _targetMode = AuraVisualMode.Paused;
            return;
        }

        string auraPath = Path.Combine(_stateDir, "aura_state.json");
        try
        {
            if (File.Exists(auraPath))
            {
                DateTime mtime = File.GetLastWriteTimeUtc(auraPath);
                if (mtime != _lastAuraFileMtime)
                {
                    _lastAuraFileMtime = mtime;
                    using var doc = JsonDocument.Parse(File.ReadAllText(auraPath));
                    var root = doc.RootElement;
                    bool isActive = root.TryGetProperty("active", out var ap) && ap.ValueKind == JsonValueKind.True;
                    long expMs = root.TryGetProperty("expiresAtMs", out var ep) && ep.TryGetInt64(out long ev) ? ev : 0;
                    _activeUntilMs = isActive ? expMs : 0;
                }
            }
        }
        catch
        {
            // Ignore transient write races.
        }

        _targetMode = nowUnixMs < _activeUntilMs ? AuraVisualMode.Active : AuraVisualMode.Hidden;
    }

    private void OnTick()
    {
        if (_disposed)
            return;

        long tickNow = Environment.TickCount64;
        double dtSec = Math.Clamp((tickNow - _lastTickMs) / 1000.0, 0.005, 0.25);
        _lastTickMs = tickNow;

        if (!_enabled)
            return;

        PollStateFilesIfDue();

        if (_targetMode == AuraVisualMode.Hidden)
        {
            if (_currentAlpha <= 0.5)
            {
                _currentAlpha = 0;
                return;
            }
            _currentAlpha = Math.Max(0.0, _currentAlpha - (255.0 / 0.45) * dtSec);
            byte a = (byte)Math.Round(_currentAlpha);
            foreach (var ov in _overlays)
                ov.RenderFrame(a == 0 ? AuraVisualMode.Hidden : _displayMode, a);
            return;
        }

        _displayMode = _targetMode;
        _phaseRad = (_phaseRad + dtSec * 3.1) % (Math.PI * 2.0);
        double breathTarget = _displayMode switch
        {
            AuraVisualMode.KilledFlash => 240.0,
            AuraVisualMode.Paused => 170.0 + 40.0 * Math.Sin(_phaseRad),
            _ => 196.0 + 42.0 * Math.Sin(_phaseRad)
        };

        if (_currentAlpha < breathTarget)
        {
            _currentAlpha = Math.Min(breathTarget, _currentAlpha + (255.0 / 0.22) * dtSec);
        }
        else
        {
            _currentAlpha = breathTarget;
        }

        byte alphaByte = (byte)Math.Clamp((int)Math.Round(_currentAlpha), 1, 255);
        foreach (var ov in _overlays)
            ov.RenderFrame(_displayMode, alphaByte);
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _animTimer.Stop();
        _animTimer.Dispose();
        foreach (var ov in _overlays)
        {
            try { ov.RenderFrame(AuraVisualMode.Hidden, 0); } catch { }
            try { ov.Dispose(); } catch { }
        }
        _overlays.Clear();
    }
}

using System.Globalization;

namespace CmTray;

/// <summary>
/// Localized tray strings for English (default), Vietnamese, and Simplified Chinese.
/// Keep every tooltip at or below 63 characters to respect NotifyIcon.Text limits.
/// </summary>
internal sealed class TrayText
{
    public string OpenControlCenter { get; init; } = "";
    public string AppPermissions { get; init; } = "";
    public string AppPermissionsPendingFormat { get; init; } = "";
    public string Automations { get; init; } = "";
    public string SystemSettings { get; init; } = "";
    public string StatusEdgeIndicator { get; init; } = "";
    public string ModeStandard { get; init; } = "";
    public string ModeFast { get; init; } = "";
    public string ModeExtended { get; init; } = "";
    public string EmergencyPause { get; init; } = "";
    public string ResumeOperation { get; init; } = "";
    public string ExitTray { get; init; } = "";

    public string TooltipPaused { get; init; } = "";
    public string TooltipFast { get; init; } = "";
    public string TooltipExtended { get; init; } = "";
    public string TooltipStandard { get; init; } = "";

    public string BalloonTitle { get; init; } = "";
    public string BalloonBodyFormat { get; init; } = "";

    public string ConfirmResumeTitle { get; init; } = "";
    public string ConfirmResumeBody { get; init; } = "";

    public string AppPermissionsLabel(int pendingCount) =>
        pendingCount > 0
            ? string.Format(CultureInfo.InvariantCulture, AppPermissionsPendingFormat, pendingCount)
            : AppPermissions;

    public string BalloonBody(int pendingCount) =>
        string.Format(CultureInfo.InvariantCulture, BalloonBodyFormat, pendingCount);

    public string Tooltip(bool isKilled, string mode) =>
        isKilled
            ? TooltipPaused
            : mode switch
            {
                "turbo" => TooltipFast,
                "unrestricted" => TooltipExtended,
                _ => TooltipStandard
            };

    public static string NormalizeLanguage(string? raw)
    {
        string s = (raw ?? string.Empty).Trim().ToLowerInvariant();
        if (s.StartsWith("vi", StringComparison.Ordinal)) return "vi";
        if (s.StartsWith("zh", StringComparison.Ordinal)) return "zh";
        if (s.StartsWith("en", StringComparison.Ordinal)) return "en";
        return "en";
    }

    public static TrayText For(string? language) =>
        NormalizeLanguage(language) switch
        {
            "vi" => Vietnamese,
            "zh" => ChineseSimplified,
            _ => English
        };

    private static readonly TrayText English = new()
    {
        OpenControlCenter = "Open Control Center",
        AppPermissions = "App Permissions",
        AppPermissionsPendingFormat = "App Permissions ({0} pending)",
        Automations = "Automations",
        SystemSettings = "System Settings",
        StatusEdgeIndicator = "Status Edge Indicator",
        ModeStandard = "Standard Mode",
        ModeFast = "Fast Mode",
        ModeExtended = "Extended Mode (30 min)",
        EmergencyPause = "Emergency Pause",
        ResumeOperation = "Resume Operation",
        ExitTray = "Exit Tray",
        TooltipPaused = "CompMaster — Paused",
        TooltipFast = "CompMaster — Fast",
        TooltipExtended = "CompMaster — Extended",
        TooltipStandard = "CompMaster — Standard",
        BalloonTitle = "App Permission Request",
        BalloonBodyFormat = "{0} app(s) are waiting for confirmation in the Control Center.",
        ConfirmResumeTitle = "Confirm Resume",
        ConfirmResumeBody = "CmGuard triggered an emergency pause. Confirm the current environment is safe before resuming operation."
    };

    private static readonly TrayText Vietnamese = new()
    {
        OpenControlCenter = "Mở bảng điều khiển",
        AppPermissions = "Quyền ứng dụng",
        AppPermissionsPendingFormat = "Quyền ứng dụng ({0} chờ duyệt)",
        Automations = "Kịch bản tự động",
        SystemSettings = "Cài đặt hệ thống",
        StatusEdgeIndicator = "Viền báo trạng thái",
        ModeStandard = "Chế độ Tiêu chuẩn",
        ModeFast = "Chế độ Nhanh",
        ModeExtended = "Chế độ Mở rộng (30 phút)",
        EmergencyPause = "Tạm dừng khẩn cấp",
        ResumeOperation = "Tiếp tục hoạt động",
        ExitTray = "Đóng khay hệ thống",
        TooltipPaused = "CompMaster — Đang tạm dừng",
        TooltipFast = "CompMaster — Nhanh",
        TooltipExtended = "CompMaster — Mở rộng",
        TooltipStandard = "CompMaster — Tiêu chuẩn",
        BalloonTitle = "Yêu cầu quyền ứng dụng",
        BalloonBodyFormat = "Có {0} ứng dụng đang chờ xác nhận trong bảng điều khiển.",
        ConfirmResumeTitle = "Xác nhận tiếp tục hoạt động",
        ConfirmResumeBody = "CmGuard đã kích hoạt tạm dừng khẩn cấp. Hãy xác nhận môi trường hiện tại đã an toàn trước khi tiếp tục hoạt động."
    };

    private static readonly TrayText ChineseSimplified = new()
    {
        OpenControlCenter = "打开控制中心",
        AppPermissions = "应用权限",
        AppPermissionsPendingFormat = "应用权限（{0} 项待处理）",
        Automations = "自动化",
        SystemSettings = "系统设置",
        StatusEdgeIndicator = "状态边缘指示",
        ModeStandard = "标准模式",
        ModeFast = "快速模式",
        ModeExtended = "扩展模式（30 分钟）",
        EmergencyPause = "紧急暂停",
        ResumeOperation = "恢复运行",
        ExitTray = "退出托盘",
        TooltipPaused = "CompMaster — 已暂停",
        TooltipFast = "CompMaster — 快速",
        TooltipExtended = "CompMaster — 扩展",
        TooltipStandard = "CompMaster — 标准",
        BalloonTitle = "应用权限请求",
        BalloonBodyFormat = "有 {0} 个应用正在控制中心等待确认。",
        ConfirmResumeTitle = "确认恢复运行",
        ConfirmResumeBody = "CmGuard 已触发紧急暂停。请在确认当前环境安全后再恢复运行。"
    };
}

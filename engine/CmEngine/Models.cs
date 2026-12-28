using System.Text.Json.Serialization;

namespace CmEngine;

public sealed record RectDto(double X, double Y, double W, double H);

public sealed record WindowDto(
    string Hwnd,
    int Pid,
    string ProcessName,
    string Title,
    uint Dpi,
    string IntegrityLevel,
    RectDto Bounds,
    string Url = ""
);

public sealed record ElementDto(
    string RefId,
    string ControlType,
    string Name,
    string AutomationId,
    string ClassName,
    RectDto Bounds,
    bool IsEnabled,
    List<string> Patterns,
    string ValuePreview = "",
    int Depth = 0,
    string ToggleState = "",
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool IsPassword = false
);

public sealed record SnapshotDto(
    WindowDto Window,
    int RawNodeCount,
    int FilteredNodeCount,
    double ScanMs,
    bool Cached,
    string TreeHash,
    List<ElementDto> Elements,
    string? Error = null,
    double MaxEmptyContainerRatio = 0.0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Dictionary<string, double>? Profile = null
);

public sealed record ActionProfileDto(
    int ScanCount,
    int PollCount,
    double SettleMs,
    double PreScanMs,
    string SettleStatus
);

public sealed record EscalationHintDto(
    string Recommended,
    string Reason
);

public sealed record WaitForPredicate(
    string? AutomationId = null,
    string? NameContains = null,
    string? ControlType = null,
    int TimeoutMs = 2000,
    string? TreeHashChangedFrom = null,
    bool Disappeared = false,
    int StableMs = 0,
    bool Gone = false
);

public sealed record ActionRequest(
    string Hwnd,
    int ExpectedPid,
    string ExpectedControlType,
    string ExpectedAutomationId,
    string ExpectedName,
    RectDto ExpectedBounds,
    string Action,
    string? Value,
    bool RequireForeground = false,
    string? StateDir = null,
    int SettleTimeoutMs = 1500,
    bool Approved = false,
    bool Profile = false,
    bool BackgroundOnly = false
);

public sealed record ActionResult(
    bool Ok,
    string Status,
    string PreHash,
    string PostHash,
    double ElapsedMs,
    string? Detail = null,
    SnapshotDto? PostSnapshot = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ActionProfileDto? Profile = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Effect = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? VerifiedBy = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] EscalationHintDto? Escalation = null
);

public sealed record BenchStat(
    double MeanMs,
    double P50Ms,
    double P95Ms,
    double MinMs,
    double MaxMs
);

public sealed record Phase0BenchReport(
    string TimestampUtc,
    string Engine,
    bool DpiAwarenessV2,
    uint SystemDpi,
    uint WindowDpi,
    int TargetNodeCount,
    int RawNodesSeen,
    int FilteredNodesKept,
    double NoiseReductionPct,
    int EstimatedRawTokens,
    int EstimatedFilteredTokens,
    double ColdFirstScanMs,
    BenchStat Uia2Uncached,
    BenchStat Uia2Cached,
    BenchStat Uia3Mta,
    BenchStat Uia3Sta,
    double WarmP50Ms,
    double WarmP95Ms,
    double SpeedupUia2VsUncached,
    double SpeedupUia3MtaVsUncached,
    string? Uia3Note = null
);

public sealed record IpcEnvelope(
    string Id,
    string Command,
    string PayloadJson,
    string Nonce,
    string Hmac,
    long? TsMs = null
);

public sealed record IpcResponse(
    string Id,
    bool Ok,
    string ResultJson,
    string? Error = null
);

public sealed record OcrPhraseDto(
    string Text,
    RectDto Bounds,
    double Confidence = 0.92
);

public sealed record CaptureRequest(
    string? Hwnd = null,
    string? App = null,
    string? OutPath = null,
    RectDto? CropRect = null,
    int Pad = 0,
    int MaxDim = 0,
    bool DetectBoxes = true,
    string? StateDir = null,
    bool IncludeOcr = false,
    bool RedactL3Pixels = true,
    bool IncludeOcrWords = false
);

public sealed record DetectedBoxDto(
    RectDto Bounds,
    string Kind,
    double Confidence,
    string PatchHash
);

public sealed record CaptureResultDto(
    bool Ok,
    string Status,
    WindowDto? Window,
    string CaptureBackend,
    bool BorderlessRequested,
    int Width,
    int Height,
    string? ImagePath,
    string WindowHash,
    List<DetectedBoxDto> DetectedBoxes,
    double ElapsedMs,
    string? Detail = null,
    List<OcrPhraseDto>? OcrPhrases = null,
    int ClientTopOffset = 0,
    string? WgcDiagnostic = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<OcrPhraseDto>? OcrWords = null
);

public sealed record VisionActionRequest(
    string Hwnd,
    int ExpectedPid,
    RectDto TargetBounds,
    string ExpectedPatchHash,
    string Action,
    string? Value = null,
    string? ElementName = null,
    bool RequireForeground = false,
    string? StateDir = null,
    int SettleTimeoutMs = 1200,
    bool Approved = false,
    bool AllowSendInputFallback = false
);

public sealed record DurableLocatorDto(
    string AutomationId,
    string ControlType,
    string Name,
    string ClassName,
    double RelX = -1.0,
    double RelY = -1.0,
    string? PatchHash = null
);

public sealed record PostconditionDto(
    string Kind,
    string? AutomationId = null,
    string? ControlType = null,
    string? Expected = null,
    int TimeoutMs = 1500
);

public sealed record ReplayStepRequest(
    string Hwnd,
    int ExpectedPid,
    DurableLocatorDto Locator,
    string Action,
    string? Value = null,
    PostconditionDto? Postcondition = null,
    bool RequireForeground = false,
    string? StateDir = null,
    bool Approved = false
);

public sealed record ReplayStepResult(
    bool Ok,
    string Status,
    string MatchedStrategy,
    bool PostconditionPassed,
    double ElapsedMs,
    string? Detail = null,
    ElementDto? MatchedElement = null
);

public sealed record VerifyPostconditionRequest(
    string Hwnd,
    PostconditionDto Postcondition,
    string? PreHash = null,
    string? StateDir = null
);

public sealed record PipWindowRef(
    string Hwnd,
    int Pid,
    string ProcessName,
    string Title
);

public sealed record PipSessionState(
    bool Active,
    string SessionId,
    string Mode,
    bool DesktopIsolationSupported,
    List<PipWindowRef> AllowedWindows,
    List<int> ManagedPids,
    long UpdatedAtMs,
    string? SessionHmac = null
);

public sealed record PipCommandRequest(
    string Action,
    string? Hwnd = null,
    string? App = null,
    string? Executable = null,
    List<string>? Args = null,
    string? Mode = null,
    bool KillApps = false,
    string? StateDir = null
);

public sealed record PipCommandResult(
    bool Ok,
    string Status,
    PipSessionState? Session = null,
    string? Detail = null,
    bool DesktopProbeOk = false
);

public sealed record KeyActionRequest(
    string Hwnd,
    int ExpectedPid,
    string Mode,
    string KeysOrText,
    int Repeat = 1,
    int IntervalMs = 15,
    bool RequireForeground = false,
    bool AllowActivate = true,
    string? StateDir = null,
    int SettleTimeoutMs = 600,
    bool Approved = false,
    bool AllowGlobal = false,
    bool Profile = false
);

public sealed record MouseActionRequest(
    string Action,
    int X,
    int Y,
    int EndX = 0,
    int EndY = 0,
    int Delta = 0,
    bool Horizontal = false,
    int Steps = 10,
    string? Hwnd = null,
    int ExpectedPid = 0,
    bool RequireForeground = false,
    string? StateDir = null,
    int SettleTimeoutMs = 800,
    bool Approved = false
);

public sealed record LaunchRequest(
    string Target,
    string? Args = null,
    string? WorkingDir = null,
    string? StateDir = null,
    bool Approved = false
);

public sealed record LaunchResult(
    bool Ok,
    string Status,
    int Pid,
    string? Detail = null,
    double ElapsedMs = 0.0
);

#pragma warning disable CA1720 // Wire-format field 'signed' is part of the public JSON contract.
public sealed record AppIdentityDto(
    int Pid,
    long CreateTimeTicks,
    string ExePath,
    string NormalizedExePath,
    string ProcessName,
    string DisplayName,
    string Sha256,
    bool Signed,
    string SignatureSource,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Publisher = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ProductName = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? SignerThumbprint = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Aumid = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TrustStatusHex = null,
    int ParentPid = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? HostPid = null
);
#pragma warning restore CA1720

public sealed record AppRuleMatchDto(
    string? Aumid = null,
    string? Exe = null,
    string? Publisher = null,
    string? Product = null,
    string? Sha256 = null
);

public sealed record AppRuleEntryDto(
    string? Id = null,
    AppRuleMatchDto? Match = null,
    string Access = "prompt",
    bool? Launch = null
);

public sealed record AppRulesPolicySettings
{
    public string DefaultAppAccess { get; init; } = "allow";
    public bool AllowPersistentApproval { get; init; } = true;
    public bool AllowUnsignedPersistent { get; init; }
    public bool RequireInteractiveConsent { get; init; }
    public List<AppRuleEntryDto> Rules { get; init; } = new();
}

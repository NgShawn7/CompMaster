using System.Diagnostics;

namespace CuEngine;

internal static class InputGapGuard
{
    public const int SelfGraceMs = 60;
    public const string UserActiveReason = "User input detected; yield and retry after user is idle.";

    private const int SelfPreSlackMs = 32;
    private const int PollIntervalMs = 25;

    private static readonly object s_selfLock = new();
    private static bool s_hasSelfInput;
    private static uint s_selfPreTick;
    private static uint s_selfPostTick;
    private static bool s_hasSelfObservedDwTime;
    private static uint s_selfObservedDwTime;

    public readonly record struct QuietEvalResult(
        bool IsQuiet,
        bool MatchedSelfInput,
        int IdleMs
    );

    public static QuietEvalResult EvaluateQuietState(
        uint nowTick,
        uint lastInputTick,
        bool hasSelfInput,
        uint selfPreTick,
        uint selfPostTick,
        bool hasSelfObservedDwTime,
        uint selfObservedDwTime,
        int selfGraceMs,
        int quietMs)
    {
        // 1. Treat our own just-sent SendInput as quiet so the engine never blocks on itself.
        if (hasSelfInput)
        {
            if (hasSelfObservedDwTime && lastInputTick == selfObservedDwTime)
                return new QuietEvalResult(true, true, 0);

            int sincePre = unchecked((int)(lastInputTick - selfPreTick));
            int sincePost = unchecked((int)(lastInputTick - selfPostTick));
            if (sincePre >= -SelfPreSlackMs && sincePost <= selfGraceMs)
                return new QuietEvalResult(true, true, 0);
        }

        // 2. Signed 32-bit delta: immune to uint wraparound and negative jitter.
        int deltaMs = unchecked((int)(nowTick - lastInputTick));
        if (deltaMs < 0)
        {
            // lastInputTick is slightly ahead of nowTick due to timing jitter: clamp to 0,
            // never let uint underflow masquerade as a ~49-day idle gap.
            int idleMs = 0;
            return new QuietEvalResult(idleMs >= quietMs, false, idleMs);
        }

        int deltaIdleMs = deltaMs;
        return new QuietEvalResult(deltaIdleMs >= quietMs, false, deltaIdleMs);
    }

    public static void RecordSelfInput(uint preTick, uint postTick)
    {
        bool hasObserved = false;
        uint observed = 0;
        if (Win32Native.TryGetLastInputTick(out uint obs))
        {
            observed = obs;
            hasObserved = unchecked((int)(obs - preTick)) >= -SelfPreSlackMs &&
                          unchecked((int)(obs - postTick)) <= SelfGraceMs;
        }

        lock (s_selfLock)
        {
            s_hasSelfInput = true;
            s_selfPreTick = preTick;
            s_selfPostTick = postTick;
            s_hasSelfObservedDwTime = hasObserved;
            s_selfObservedDwTime = hasObserved ? observed : 0u;
        }
    }

    private readonly record struct SelfInputSnapshot(
        bool HasSelfInput,
        uint PreTick,
        uint PostTick,
        bool HasObservedDwTime,
        uint ObservedDwTime
    );

    private static SelfInputSnapshot SnapshotSelfInput()
    {
        lock (s_selfLock)
        {
            return new SelfInputSnapshot(
                s_hasSelfInput,
                s_selfPreTick,
                s_selfPostTick,
                s_hasSelfObservedDwTime,
                s_selfObservedDwTime);
        }
    }

    public static bool WaitForQuiet(string? stateDir, bool isActivation, out string status, out string detail)
    {
        status = "OK";
        detail = string.Empty;

        var cfg = PolicyProfile.Current(stateDir).EffectiveInputGap;
        if (!cfg.Enabled)
            return true; // 0 overhead default.

        if (!Win32Native.TryGetLastInputTick(out _))
            return true; // Session 0 / headless sandbox: fail-open.

        int quietMs = isActivation ? cfg.ActivateQuietMs : cfg.InputQuietMs;
        int maxWaitMs = isActivation ? cfg.ActivateMaxWaitMs : cfg.InputMaxWaitMs;

        var sw = Stopwatch.StartNew();
        while (true)
        {
            // Never delay Kill Switch / PAUSED: check at the top of every 25ms cycle.
            if (KeyboardService.IsKillOrPauseActive(stateDir, out status, out detail))
                return false;

            if (!Win32Native.TryGetLastInputTick(out uint lastInputTick))
                return true; // Keep fail-open if the query stops working mid-wait.

            uint nowTick = Win32Native.GetTickCount32();
            var self = SnapshotSelfInput();
            var eval = EvaluateQuietState(
                nowTick,
                lastInputTick,
                self.HasSelfInput,
                self.PreTick,
                self.PostTick,
                self.HasObservedDwTime,
                self.ObservedDwTime,
                SelfGraceMs,
                quietMs);
            if (eval.IsQuiet)
            {
                status = "OK";
                detail = string.Empty;
                return true;
            }

            if (sw.ElapsedMilliseconds >= maxWaitMs)
                break;

            Thread.Sleep(PollIntervalMs);
        }

        status = "USER_ACTIVE";
        detail = $"Human input detected within {quietMs}ms quiet window (waited {maxWaitMs}ms); yielding foreground/input.";
        return false;
    }

    public static object RunSelfTest()
    {
        var checks = new Dictionary<string, bool>();

        // 1. idleMs >= quietMs
        var c1 = EvaluateQuietState(100_000u, 99_500u, false, 0u, 0u, false, 0u, SelfGraceMs, 400);
        checks["idleMsAtOrAboveQuiet"] = c1.IsQuiet && !c1.MatchedSelfInput && c1.IdleMs == 500;

        // 2. idleMs < quietMs
        var c2 = EvaluateQuietState(100_000u, 99_700u, false, 0u, 0u, false, 0u, SelfGraceMs, 400);
        checks["idleMsBelowQuiet"] = !c2.IsQuiet && !c2.MatchedSelfInput && c2.IdleMs == 300;

        // 3. exact selfObservedDwTime match
        var c3 = EvaluateQuietState(100_000u, 99_990u, true, 99_890u, 99_900u, true, 99_990u, SelfGraceMs, 400);
        checks["selfInputExactObservedDwTime"] = c3.IsQuiet && c3.MatchedSelfInput && c3.IdleMs == 0;

        // 4. bracket [preTick - 32, postTick + selfGraceMs] match and rejection just outside.
        var c4In = EvaluateQuietState(200_000u, 100_060u, true, 100_000u, 100_050u, false, 0u, SelfGraceMs, 400);
        checks["selfInputBracketInside"] = c4In.IsQuiet && c4In.MatchedSelfInput && c4In.IdleMs == 0;

        var c4LowerEdge = EvaluateQuietState(200_000u, 99_968u, true, 100_000u, 100_050u, false, 0u, SelfGraceMs, 400);
        checks["selfInputBracketLowerEdge"] = c4LowerEdge.IsQuiet && c4LowerEdge.MatchedSelfInput && c4LowerEdge.IdleMs == 0;

        var c4Out = EvaluateQuietState(100_211u, 100_111u, true, 100_000u, 100_050u, false, 0u, SelfGraceMs, 400);
        checks["selfInputBracketOutsidePlus61"] = !c4Out.IsQuiet && !c4Out.MatchedSelfInput && c4Out.IdleMs == 100;

        // 5. Negative delta jitter (lastInputTick 5ms ahead of nowTick): idle 0, never a ~49-day wrap.
        var c5 = EvaluateQuietState(5_000u, 5_005u, false, 0u, 0u, false, 0u, SelfGraceMs, 400);
        checks["negativeDeltaJitterNoWrap"] = !c5.IsQuiet && !c5.MatchedSelfInput && c5.IdleMs == 0;

        // 6. 32-bit uint wraparound around the tick rollover.
        var c6Quiet = EvaluateQuietState(0x0000_0400u, 0xFFFF_FF00u, false, 0u, 0u, false, 0u, SelfGraceMs, 800);
        checks["wraparoundQuiet"] = c6Quiet.IsQuiet && !c6Quiet.MatchedSelfInput && c6Quiet.IdleMs == 0x500;

        var c6NotQuiet = EvaluateQuietState(0x0000_0050u, 0xFFFF_FF00u, false, 0u, 0u, false, 0u, SelfGraceMs, 400);
        checks["wraparoundNotQuiet"] = !c6NotQuiet.IsQuiet && !c6NotQuiet.MatchedSelfInput && c6NotQuiet.IdleMs == 336;

        bool ok = checks.Values.All(v => v);
        return new
        {
            ok,
            caseCount = checks.Count,
            selfGraceMs = SelfGraceMs,
            selfPreSlackMs = SelfPreSlackMs,
            checks
        };
    }
}

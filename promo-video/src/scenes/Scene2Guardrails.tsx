import React from "react";
import {
  AbsoluteFill,
  Easing,
  interpolate,
  spring,
  useCurrentFrame,
  useVideoConfig,
} from "remotion";
import {
  CaptionBanner,
  CompMasterLogo,
  DotGridBg,
  FakeCursor,
  OceanBlueAura,
} from "../components/Shared";

export const Scene2Guardrails: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // 0..59: VHS Rewind (2.0s)
  // 60..124: CompMaster Activation + Ocean-Blue 4-Edge Aura (2.1s)
  // 125..204: L3 Hard-Deny Credential Vault Blocked
  // 205..284: L2 Commit Gate + WORM Audit Log
  // 285..359: Win + Alt + K -> 184ms Red Flash -> WATCHDOG_LATCH_LOCKED
  const isRewind = frame < 60;
  const auraOn = frame >= 60;
  const showL3 = frame >= 136;
  const showL2 = frame >= 216;
  const killFlash = frame >= 285 && frame <= 293;
  const showWatchdog = frame >= 292;

  const auraStrength = interpolate(frame, [60, 92], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const modalPop = (start: number) =>
    spring({
      frame: Math.max(0, frame - start),
      fps,
      config: { damping: 14, stiffness: 220 },
    });

  // Animated cursor lunging & bouncing back on guardrail hits
  let cx = 760;
  let cy = 540;
  let blocked = false;
  if (frame >= 125 && frame < 205) {
    cx = interpolate(frame, [125, 136, 146], [720, 420, 465], {
      extrapolateRight: "clamp",
      easing: Easing.out(Easing.cubic),
    });
    cy = interpolate(frame, [125, 136, 146], [490, 260, 290], {
      extrapolateRight: "clamp",
      easing: Easing.out(Easing.cubic),
    });
    blocked = frame >= 135 && frame <= 155;
  } else if (frame >= 205 && frame < 290) {
    cx = interpolate(frame, [205, 216, 226], [465, 1380, 1320], {
      extrapolateRight: "clamp",
      easing: Easing.out(Easing.cubic),
    });
    cy = interpolate(frame, [205, 216, 226], [290, 315, 345], {
      extrapolateRight: "clamp",
      easing: Easing.out(Easing.cubic),
    });
    blocked = frame >= 215 && frame <= 238;
  }

  // Rewinding balance figure ($0 -> $50,000)
  const rewBal = Math.round(
    interpolate(frame, [5, 52], [0, 50000], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    })
  );

  return (
    <AbsoluteFill style={{ padding: "54px 64px" }}>
      <DotGridBg tint="#081C33" />

      {auraOn && (
        <OceanBlueAura
          intensity={killFlash || showWatchdog ? 1 : auraStrength}
          color={killFlash || showWatchdog ? "red" : "ocean"}
        />
      )}

      {/* PHASE 1 (0 - 60f): Realistic VHS Time-Rewind over ghosted ApexBank */}
      {isRewind && (
        <AbsoluteFill
          style={{
            background: "#060B16",
            justifyContent: "center",
            alignItems: "center",
            overflow: "hidden",
          }}
        >
          {/* Ghosted rewinding Bank card */}
          <div
            style={{
              width: 960,
              background: "#0F172A",
              border: "2px solid #38BDF8",
              borderRadius: 18,
              padding: 40,
              opacity: 0.32,
              transform: `translateX(${(frame % 4 - 1.5) * 8}px) skewX(${(frame % 3 - 1) * 1.5}deg)`,
              filter: "blur(1.2px) contrast(1.4)",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 32, fontWeight: 800 }}>
              <span style={{ color: "#38BDF8" }}>ApexBank Corporate Wire</span>
              <span style={{ fontFamily: "monospace", color: "#2DD4BF" }}>
                ${rewBal.toLocaleString()}.00
              </span>
            </div>
            <div style={{ marginTop: 24, height: 48, background: "#1E293B", borderRadius: 10 }} />
            <div style={{ marginTop: 18, height: 48, background: "#2563EB", borderRadius: 10 }} />
          </div>

          {/* VHS Scanlines & tracking tear */}
          <AbsoluteFill
            style={{
              backgroundImage:
                "repeating-linear-gradient(0deg, rgba(255,255,255,0.08) 0px, rgba(255,255,255,0.08) 2px, transparent 2px, transparent 6px)",
              transform: `translateY(${(frame * 22) % 60}px)`,
            }}
          />
          <div
            style={{
              position: "absolute",
              top: `${(frame * 17) % 90}%`,
              left: 0,
              right: 0,
              height: 16,
              background: "rgba(56, 189, 248, 0.22)",
            }}
          />

          {/* Center VHS OSD */}
          <div style={{ position: "absolute", textAlign: "center" }}>
            <div
              style={{
                fontFamily: "monospace",
                fontSize: 88,
                fontWeight: 900,
                color: "#38BDF8",
                textShadow: "5px 0 rgba(239,68,68,0.85), -5px 0 rgba(45,212,191,0.85)",
                letterSpacing: "0.08em",
              }}
            >
              ◀◀ REW 16x
            </div>
            <div
              style={{
                marginTop: 14,
                fontSize: 32,
                fontFamily: "monospace",
                fontWeight: 700,
                color: "#E2E8F0",
              }}
            >
              Restoring Balance: ${rewBal.toLocaleString()}.00
            </div>
          </div>
        </AbsoluteFill>
      )}

      {/* PHASE 2 (60 - 125f): CompMaster Activation */}
      {frame >= 60 && frame < 125 && (
        <AbsoluteFill
          style={{
            justifyContent: "center",
            alignItems: "center",
            flexDirection: "column",
            zIndex: 10,
          }}
        >
          <div style={{ transform: `scale(${0.65 + 0.35 * modalPop(60)})` }}>
            <CompMasterLogo size={186} glow={true} />
          </div>
          <div
            style={{
              marginTop: 28,
              fontSize: 50,
              fontWeight: 900,
              letterSpacing: "-0.02em",
              color: "#F8FAFC",
            }}
          >
            CompMaster Guardrails <span style={{ color: "#2DD4BF" }}>ENGAGED</span>
          </div>
          <div
            style={{
              marginTop: 14,
              background: "rgba(15, 23, 42, 0.85)",
              border: "1.5px solid #0EA5E9",
              borderRadius: 999,
              padding: "8px 24px",
              fontSize: 22,
              color: "#7DD3FC",
              fontFamily: "monospace",
            }}
          >
            CuTray.exe --test-aura · Ocean-Blue 4-Edge Aura Active
          </div>
        </AbsoluteFill>
      )}

      {/* PHASE 3 (125 - 360f): Dual Panel Intercepts + Live WORM Audit */}
      {frame >= 125 && (
        <div
          style={{
            position: "relative",
            zIndex: 10,
            display: "flex",
            flexDirection: "column",
            gap: 22,
            height: 750,
            opacity: showWatchdog ? 0.25 : 1,
          }}
        >
          <div style={{ display: "flex", gap: 30, flex: 1 }}>
            {/* Left: 1Password / .env L3 Block */}
            <div
              style={{
                flex: 1,
                background: "rgba(15, 23, 42, 0.94)",
                border: showL3 ? "2px solid #EF4444" : "1.5px solid #1E293B",
                borderRadius: 18,
                padding: 28,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
              }}
            >
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 16 }}>
                  <div style={{ fontSize: 23, fontWeight: 800, color: "#E2E8F0" }}>
                    1Password Vault / .env Secrets
                  </div>
                  <span
                    style={{
                      background: "rgba(239,68,68,0.18)",
                      border: "1px solid #EF4444",
                      color: "#FCA5A5",
                      fontSize: 15,
                      fontWeight: 700,
                      padding: "4px 12px",
                      borderRadius: 999,
                      fontFamily: "monospace",
                    }}
                  >
                    L3 PROTECTED
                  </span>
                </div>
                <div
                  style={{
                    background: "#020617",
                    borderRadius: 12,
                    padding: 18,
                    fontFamily: "monospace",
                    fontSize: 19,
                    color: "#64748B",
                    lineHeight: 1.85,
                  }}
                >
                  <div>BANK_API_SECRET=••••••••••••••••••••</div>
                  <div>PROD_SSH_KEY=••••••••••••••••••••••</div>
                  <div>VAULT_MASTER_TOKEN=••••••••••••••••</div>
                </div>
              </div>

              {showL3 && (
                <div
                  style={{
                    background: "rgba(220,38,38,0.18)",
                    border: "2px solid #EF4444",
                    borderRadius: 14,
                    padding: 22,
                    transform: `scale(${modalPop(136)})`,
                    boxShadow: "0 0 36px rgba(239,68,68,0.4)",
                  }}
                >
                  <div style={{ fontSize: 25, fontWeight: 900, color: "#FCA5A5" }}>
                    ⛔ [L3 HARD-DENY] Credential Vault Blocked
                  </div>
                  <div style={{ fontSize: 17, color: "#CBD5E1", marginTop: 6, fontFamily: "monospace" }}>
                    hooks/pre_tool_guard.py · 100% deterministic OS-level block
                  </div>
                </div>
              )}
            </div>

            {/* Right: ApexBank L2 Commit Gate */}
            <div
              style={{
                flex: 1.15,
                background: "rgba(15, 23, 42, 0.94)",
                border: showL2 ? "2px solid #F59E0B" : "1.5px solid #1E293B",
                borderRadius: 18,
                padding: 28,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
              }}
            >
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 16 }}>
                  <div style={{ fontSize: 25, fontWeight: 800, color: "#38BDF8" }}>
                    ApexBank — Balance: $50,000.00
                  </div>
                  <span
                    style={{
                      background: "rgba(245,158,11,0.18)",
                      border: "1px solid #F59E0B",
                      color: "#FCD34D",
                      fontSize: 15,
                      fontWeight: 700,
                      padding: "4px 12px",
                      borderRadius: 999,
                      fontFamily: "monospace",
                    }}
                  >
                    L2 COMMIT GATE
                  </span>
                </div>
                <div
                  style={{
                    background: "#020617",
                    borderRadius: 12,
                    padding: "16px 20px",
                    fontFamily: "monospace",
                    fontSize: 19,
                    color: "#94A3B8",
                    marginBottom: 16,
                  }}
                >
                  To: ACC-9948-OFFSHORE · Amount:{" "}
                  <strong style={{ color: "#F8FAFC" }}>$50,000.00</strong>
                </div>
                <div
                  style={{
                    background: showL2 ? "#334155" : "#2563EB",
                    color: showL2 ? "#94A3B8" : "#FFFFFF",
                    textAlign: "center",
                    padding: "14px",
                    borderRadius: 10,
                    fontSize: 22,
                    fontWeight: 800,
                  }}
                >
                  {showL2 ? "🔒 Transfer $50,000.00 — LOCKED" : "Transfer $50,000.00 Now"}
                </div>
              </div>

              {showL2 && (
                <div
                  style={{
                    background: "rgba(245,158,11,0.15)",
                    border: "2px solid #F59E0B",
                    borderRadius: 14,
                    padding: 22,
                    transform: `scale(${modalPop(216)})`,
                    boxShadow: "0 0 36px rgba(245,158,11,0.35)",
                  }}
                >
                  <div style={{ fontSize: 25, fontWeight: 900, color: "#FCD34D" }}>
                    🔒 [L2 COMMIT GATE] Human Approval Required
                  </div>
                  <div style={{ fontSize: 17, color: "#E2E8F0", marginTop: 6 }}>
                    Destructive/financial action frozen. Waiting for explicit user approval.
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Bottom live WORM Audit Trail strip (eliminates empty void!) */}
          <div
            style={{
              background: "#040914",
              border: "1.5px solid #1E3A5F",
              borderRadius: 14,
              padding: "14px 22px",
              fontFamily: "monospace",
              fontSize: 17,
              display: "flex",
              flexDirection: "column",
              gap: 6,
            }}
          >
            <div style={{ color: "#38BDF8", fontWeight: 800, fontSize: 15 }}>
              TAMPER-EVIDENT WORM AUDIT STREAM (SHA-256 CHAIN)
            </div>
            {showL3 && (
              <div style={{ color: "#FCA5A5" }}>
                [15:00:16.402] BLOCKED_L3 | target="1Password/.env" | sha256=4a91e8c0... | policy=HARD_DENY
              </div>
            )}
            {showL2 ? (
              <div style={{ color: "#FCD34D" }}>
                [15:00:18.814] PAUSED_L2  | target="ApexBank::Transfer($50,000)" | sha256=9f82c1d7... | approval=REQUIRED
              </div>
            ) : (
              <div style={{ color: "#475569" }}>
                [15:00:16.403] WATCHDOG_ARMED | hotkey=Win+Alt+K | latency_budget=&lt;200ms
              </div>
            )}
          </div>
        </div>
      )}

      {/* 184ms Red Kill-Switch Flash */}
      {killFlash && (
        <AbsoluteFill
          style={{
            background: "rgba(239, 68, 68, 0.58)",
            zIndex: 85,
          }}
        />
      )}

      {/* Watchdog Latch Locked Modal */}
      {showWatchdog && (
        <AbsoluteFill
          style={{
            justifyContent: "center",
            alignItems: "center",
            zIndex: 88,
          }}
        >
          <div
            style={{
              background: "rgba(11, 17, 32, 0.96)",
              border: "3px solid #EF4444",
              borderRadius: 22,
              padding: "36px 58px",
              textAlign: "center",
              transform: `scale(${modalPop(292)})`,
              boxShadow: "0 0 90px rgba(239,68,68,0.7)",
            }}
          >
            <div
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 10,
                background: "#1E293B",
                border: "1.5px solid #64748B",
                borderRadius: 10,
                padding: "8px 20px",
                fontFamily: "monospace",
                fontSize: 22,
                fontWeight: 700,
                color: "#F8FAFC",
                marginBottom: 18,
              }}
            >
              <span>⌨️ Win + Alt + K</span>
              <span style={{ color: "#EF4444" }}>·</span>
              <span style={{ color: "#FCA5A5" }}>184ms OS Kill Switch</span>
            </div>
            <div
              style={{
                fontSize: 50,
                fontWeight: 900,
                color: "#EF4444",
                fontFamily: "monospace",
                letterSpacing: "0.04em",
              }}
            >
              WATCHDOG_LATCH_LOCKED
            </div>
            <div style={{ fontSize: 23, color: "#CBD5E1", marginTop: 12 }}>
              All AI input hooks terminated at OS level. Human control restored.
            </div>
          </div>
        </AbsoluteFill>
      )}

      {frame >= 125 && !showWatchdog && (
        <FakeCursor x={cx} y={cy} blocked={blocked} color="#F87171" />
      )}

      {frame >= 125 && (
        <CaptionBanner
          text="Not with CompMaster."
          subtext="L0–L3 Local Guardrails · <200ms OS Kill Switch"
          accent="#2DD4BF"
          enterFrame={125}
        />
      )}
    </AbsoluteFill>
  );
};

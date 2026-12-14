import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { CaptionBanner, DotGridBg, OceanBlueAura } from "../components/Shared";

export const Scene4SkillReplay: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Phase A (0 - 119f | 0:31 - 0:35): UIA3 Run 1 & 2 + 1-Click Compile Skill
  // Phase B (120 - 329f | 0:35 - 0:42): Split-Screen Speed Ramp
  const isPhaseA = frame < 120;
  const compiled = frame >= 86;

  // Phase B synchronized numbers
  const vlmTokens = Math.floor(
    interpolate(frame, [120, 315], [193600, 968000], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    })
  );
  const vlmRun = Math.min(
    10,
    Math.floor(
      interpolate(frame, [120, 315], [2, 10.2], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      })
    )
  );
  const replayRun = Math.min(
    20,
    Math.floor(
      interpolate(frame, [120, 304], [3, 20.9], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      })
    )
  );
  const batchDone = frame >= 305;

  const activeNode = Math.floor(frame / 14) % 3;

  return (
    <AbsoluteFill style={{ padding: "48px 58px" }}>
      <DotGridBg tint="#0C2640" />
      <OceanBlueAura intensity={1} color="ocean" />

      {isPhaseA ? (
        /* PHASE A: UIA3 Tree + Skill Studio 1-Click Compile (styled like social-preview.png) */
        <div
          style={{
            position: "relative",
            zIndex: 10,
            display: "flex",
            flexDirection: "column",
            height: 775,
            gap: 24,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
              <div style={{ fontSize: 34, fontWeight: 900, color: "#F8FAFC" }}>
                Phase 1 — <span style={{ color: "#2DD4BF" }}>Semantic UIA3 Tree</span>
              </div>
              <span
                style={{
                  background: "rgba(20,184,166,0.16)",
                  border: "1.5px solid #14B8A6",
                  color: "#5EEAD4",
                  padding: "6px 16px",
                  borderRadius: 999,
                  fontFamily: "monospace",
                  fontSize: 18,
                  fontWeight: 700,
                }}
              >
                0 IMG TOKENS
              </span>
            </div>
            <div
              style={{
                background: "#0F172A",
                border: "1.5px solid #2DD4BF",
                padding: "8px 22px",
                borderRadius: 999,
                fontFamily: "monospace",
                fontSize: 20,
                fontWeight: 700,
                color: "#5EEAD4",
              }}
            >
              {frame < 48 ? "RUN #1 / 2 · RECORDING TRACE" : "RUN #2 / 2 · PATTERN VERIFIED"}
            </div>
          </div>

          <div style={{ display: "flex", gap: 30, flex: 1 }}>
            {/* Left: Semantic UIA3 Node Cards */}
            <div
              style={{
                flex: 1.05,
                background: "rgba(9, 17, 32, 0.94)",
                border: "1.5px solid #1E3A5F",
                borderRadius: 20,
                padding: 28,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
              }}
            >
              <div>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    color: "#7DD3FC",
                    fontFamily: "monospace",
                    fontSize: 17,
                    fontWeight: 700,
                    marginBottom: 18,
                  }}
                >
                  <span>CuEngine.exe · Native Windows UIA3</span>
                  <span style={{ color: "#34D399" }}>● NO SCREENSHOTS</span>
                </div>

                {[
                  { id: "[e1]", type: "Edit", label: '"Employee ID"', action: "set_value($arg_0)" },
                  { id: "[e2]", type: "Edit", label: '"Gross Salary"', action: "set_value($arg_1)" },
                  { id: "[e3]", type: "Button", label: '"Save Entry"', action: "invoke()" },
                ].map((node, i) => {
                  const hi = activeNode === i;
                  return (
                    <div
                      key={node.id}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        padding: "18px 20px",
                        borderRadius: 12,
                        marginBottom: 14,
                        background: hi ? "rgba(45,212,191,0.14)" : "#0B1220",
                        border: hi ? "2px solid #2DD4BF" : "1px solid #1E293B",
                        fontFamily: "monospace",
                        fontSize: 20,
                      }}
                    >
                      <div>
                        <span style={{ color: "#38BDF8", fontWeight: 800 }}>{node.id}</span>{" "}
                        <span style={{ color: "#94A3B8" }}>{node.type}</span>{" "}
                        <span style={{ color: "#F8FAFC", fontWeight: 700 }}>{node.label}</span>
                      </div>
                      <span
                        style={{
                          background: "rgba(14,165,233,0.16)",
                          border: "1px solid #0EA5E9",
                          color: "#7DD3FC",
                          padding: "5px 14px",
                          borderRadius: 8,
                          fontSize: 17,
                        }}
                      >
                        {node.action}
                      </span>
                    </div>
                  );
                })}
              </div>

              <div
                style={{
                  background: "rgba(16,185,129,0.12)",
                  border: "1px solid rgba(16,185,129,0.45)",
                  borderRadius: 12,
                  padding: "14px 18px",
                  fontFamily: "monospace",
                  fontSize: 18,
                  color: "#6EE7B7",
                }}
              >
                ✓ Deterministic control handles captured locally — 0 pixels leave this PC.
              </div>
            </div>

            {/* Right: Skill Studio 1-Click Compile + Compiled Artifact Preview */}
            <div
              style={{
                flex: 0.95,
                background: "rgba(15, 23, 42, 0.94)",
                border: compiled ? "2px solid #2DD4BF" : "1.5px solid #334155",
                borderRadius: 20,
                padding: 30,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
                boxShadow: compiled ? "0 0 54px rgba(45,212,191,0.32)" : undefined,
              }}
            >
              <div style={{ textAlign: "center" }}>
                <div style={{ fontSize: 22, color: "#94A3B8", fontWeight: 700, marginBottom: 18 }}>
                  CompMaster Skill Studio
                </div>
                <div
                  style={{
                    display: "inline-block",
                    background: compiled
                      ? "linear-gradient(90deg, #0D9488, #0EA5E9)"
                      : "#1E293B",
                    border: compiled ? "2px solid #5EEAD4" : "1.5px solid #475569",
                    color: "#FFFFFF",
                    padding: "20px 40px",
                    borderRadius: 14,
                    fontSize: 28,
                    fontWeight: 900,
                    transform: `scale(${
                      compiled ? 1 + 0.06 * spring({ frame: frame - 86, fps }) : 1
                    })`,
                    boxShadow: compiled ? "0 0 40px rgba(45,212,191,0.65)" : undefined,
                  }}
                >
                  ⚡ Compile Skill (1-Click)
                </div>
              </div>

              {/* Compiled Skill Spec Preview */}
              <div
                style={{
                  background: "#040914",
                  border: compiled ? "1.5px solid #14B8A6" : "1px solid #1E293B",
                  borderRadius: 14,
                  padding: 20,
                  fontFamily: "monospace",
                  fontSize: 17,
                  lineHeight: 1.75,
                  color: compiled ? "#E2E8F0" : "#475569",
                }}
              >
                <div style={{ color: compiled ? "#2DD4BF" : "#475569", fontWeight: 800 }}>
                  {compiled ? "✓ payroll_entry.skill.json [COMPILED]" : "Waiting for 2nd verified run..."}
                </div>
                <div>params: ["$arg_0", "$arg_1"]</div>
                <div>engine: "UIA3_DIRECT" · llm_tokens: 0</div>
                <div style={{ color: compiled ? "#7DD3FC" : "#475569" }}>
                  hmac_sha256: "7f3a91c8e2b4...VERIFIED"
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* PHASE B: Split-Screen Speed Ramp (Pure VLM vs CompMaster Replay) */
        <div style={{ position: "relative", zIndex: 10, display: "flex", gap: 34, height: 775 }}>
          {/* LEFT: Pure VLM Agent (Slow + Uploading Screenshots + Burning Tokens) */}
          <div
            style={{
              flex: 0.85,
              background: "rgba(17, 24, 39, 0.94)",
              border: "2px solid rgba(239,68,68,0.65)",
              borderRadius: 20,
              padding: 30,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
              <div>
                <div style={{ fontSize: 27, fontWeight: 900, color: "#FCA5A5" }}>
                  Pure VLM Agent (Cloud)
                </div>
                <div style={{ fontSize: 17, color: "#94A3B8", marginTop: 4 }}>
                  Uploading 1080p PNGs every step...
                </div>
              </div>
              <div
                style={{
                  background: "rgba(239,68,68,0.18)",
                  border: "1px solid #EF4444",
                  color: "#FCA5A5",
                  padding: "6px 14px",
                  borderRadius: 8,
                  fontFamily: "monospace",
                  fontSize: 19,
                  fontWeight: 800,
                }}
              >
                RUN #{vlmRun} / 20
              </div>
            </div>

            {/* Mock slow screenshot upload + spinner */}
            <div
              style={{
                background: "#0B1120",
                border: "1px solid #334155",
                borderRadius: 14,
                padding: 24,
                textAlign: "center",
              }}
            >
              <div
                style={{
                  width: 68,
                  height: 68,
                  borderRadius: "50%",
                  border: "6px solid #1E293B",
                  borderTopColor: "#EF4444",
                  margin: "0 auto 16px",
                  transform: `rotate(${frame * 11}deg)`,
                }}
              />
              <div style={{ fontSize: 20, color: "#E2E8F0", fontFamily: "monospace", fontWeight: 700 }}>
                POST /v1/vision · 1.4 MB PNG
              </div>
              <div style={{ fontSize: 16, color: "#94A3B8", fontFamily: "monospace", marginTop: 6 }}>
                Latency: ~21.8s / run · Guessing (x, y) pixels...
              </div>
              {/* Slow progress bar */}
              <div
                style={{
                  marginTop: 18,
                  height: 10,
                  background: "#1E293B",
                  borderRadius: 999,
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${(vlmRun / 20) * 100}%`,
                    height: "100%",
                    background: "#EF4444",
                  }}
                />
              </div>
            </div>

            <div
              style={{
                background: "rgba(239,68,68,0.14)",
                border: "2px solid #EF4444",
                borderRadius: 14,
                padding: 20,
                textAlign: "center",
              }}
            >
              <div style={{ fontSize: 17, fontWeight: 700, color: "#FCA5A5" }}>
                LLM TOKENS BURNED 💸
              </div>
              <div
                style={{
                  fontSize: 54,
                  fontWeight: 900,
                  fontFamily: "monospace",
                  color: "#EF4444",
                }}
              >
                {vlmTokens.toLocaleString()}
              </div>
            </div>
          </div>

          {/* RIGHT: CompMaster Compiled Skill Replay */}
          <div
            style={{
              flex: 1.25,
              background: "rgba(11, 22, 40, 0.96)",
              border: "2.5px solid #2DD4BF",
              borderRadius: 20,
              padding: 30,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              boxShadow: "0 0 60px rgba(20,184,166,0.28)",
            }}
          >
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div>
                  <div style={{ fontSize: 30, fontWeight: 900, color: "#2DD4BF" }}>
                    CompMaster Compiled Replay
                  </div>
                  <div style={{ fontSize: 18, color: "#7DD3FC" }}>
                    55.8 ms/step · 100% Local · HMAC Verified
                  </div>
                </div>
                <div
                  style={{
                    background: batchDone ? "#10B981" : "#0EA5E9",
                    color: "#020617",
                    fontWeight: 900,
                    fontSize: 28,
                    padding: "10px 24px",
                    borderRadius: 12,
                    fontFamily: "monospace",
                  }}
                >
                  {batchDone ? "✓ 20 / 20 DONE!" : `RUN #${replayRun} / 20`}
                </div>
              </div>

              {/* Fast progress bar */}
              <div
                style={{
                  marginTop: 16,
                  height: 10,
                  background: "#0F172A",
                  borderRadius: 999,
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${(replayRun / 20) * 100}%`,
                    height: "100%",
                    background: "linear-gradient(90deg, #14B8A6, #38BDF8)",
                  }}
                />
              </div>
            </div>

            {/* Rapid-fire filled rows */}
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {[0, 1, 2, 3, 4].map((offset) => {
                const r = Math.max(1, replayRun - offset);
                const isFresh = offset === 0 && !batchDone;
                return (
                  <div
                    key={offset}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      padding: "13px 20px",
                      borderRadius: 10,
                      background: isFresh ? "rgba(45,212,191,0.24)" : "#0F172A",
                      border: isFresh ? "1.5px solid #2DD4BF" : "1px solid #1E293B",
                      fontFamily: "monospace",
                      fontSize: 20,
                    }}
                  >
                    <span style={{ color: "#5EEAD4", fontWeight: 700 }}>
                      Run #{String(r).padStart(2, "0")}
                    </span>
                    <span style={{ color: "#F8FAFC" }}>
                      EMP-{1040 + r} · $5,{100 + r * 35}.00
                    </span>
                    <span style={{ color: "#10B981", fontWeight: 800 }}>55.8ms ✓</span>
                  </div>
                );
              })}
            </div>

            {/* Frozen 0 Token Counter */}
            <div
              style={{
                background: "rgba(20,184,166,0.16)",
                border: "2px solid #2DD4BF",
                borderRadius: 14,
                padding: "18px 26px",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
              }}
            >
              <div>
                <div style={{ fontSize: 18, color: "#5EEAD4", fontWeight: 800 }}>
                  REPLAY LLM TOKENS USED
                </div>
                <div style={{ fontSize: 16, color: "#94A3B8" }}>
                  Frozen at zero after Run #2 — zero cloud API calls
                </div>
              </div>
              <div
                style={{
                  fontSize: 64,
                  fontWeight: 900,
                  fontFamily: "monospace",
                  color: "#2DD4BF",
                  textShadow: "0 0 28px rgba(45,212,191,0.75)",
                }}
              >
                0
              </div>
            </div>
          </div>
        </div>
      )}

      <CaptionBanner
        text="Learn twice. Replay forever."
        subtext="0 LLM Tokens · 55ms/step · 100% Local"
        accent="#2DD4BF"
      />
    </AbsoluteFill>
  );
};

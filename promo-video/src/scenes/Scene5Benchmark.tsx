import React from "react";
import { AbsoluteFill, Easing, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { DotGridBg, OceanBlueAura } from "../components/Shared";

export const Scene5Benchmark: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  // Animated line draw progress (0 -> 1 over first 54 frames = ~1.8s)
  const drawProg = interpolate(frame, [4, 54], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.out(Easing.cubic),
  });

  // 3 stat cards pop in cleanly on beat: frames 58, 86, 114
  const cards = [
    {
      title: "5.0× Task Success",
      sub: "83.3% vs 16.7% baseline",
      color: "#2DD4BF",
      start: 58,
    },
    {
      title: "0-Token Skill Replay",
      sub: "-85% tokens · 100% local",
      color: "#38BDF8",
      start: 86,
    },
    {
      title: "<200ms OS Kill Switch",
      sub: "100% L3 Hard-Deny",
      color: "#F43F5E",
      start: 114,
    },
  ];

  // Scientifically exact coordinates matching assets/bench_replay_scaling.svg (N = 1..10 Runs)
  // Plot box: x = 140..1480 (width 1340), y = 315 (0) down to 55 (1.05M)
  // Scale: 1M tokens = 247.6px => y(tok) = 315 - (tok / 1000000) * 247.6
  // N=1 (x=140): Pure VLM = 96.8k (y=291), CompMaster = 72.5k (y=297)  <-- CompMaster STRICTLY BELOW Pure VLM!
  // N=2 (x=289): Pure VLM = 193.6k (y=267), CompMaster = 145k (y=279)  <-- Strictly below!
  // N=10 (x=1480): Pure VLM = 968k (y=75), CompMaster = 145k (y=279)   <-- Flat at 145k!
  const xStart = 140;
  const xRun2 = 289;
  const xEnd = 1480;
  const curX = xStart + (xEnd - xStart) * drawProg;

  const vlmYAt = (x: number) => {
    const t = (x - xStart) / (xEnd - xStart);
    return 291 - t * (291 - 75);
  };
  const cmYAt = (x: number) => {
    if (x <= xRun2) {
      const t = (x - xStart) / (xRun2 - xStart);
      return 297 - t * (297 - 279);
    }
    return 279;
  };

  const redY = vlmYAt(curX);
  const cmY = cmYAt(curX);

  const cmPolyline =
    curX <= xRun2
      ? `${xStart},297 ${curX.toFixed(1)},${cmY.toFixed(1)}`
      : `${xStart},297 ${xRun2},279 ${curX.toFixed(1)},279`;

  // Shaded savings polygon between Pure VLM and CompMaster
  const savingsPoly =
    curX <= xRun2
      ? `${xStart},291 ${curX.toFixed(1)},${redY.toFixed(1)} ${curX.toFixed(1)},${cmY.toFixed(1)} ${xStart},297`
      : `${xStart},291 ${xRun2},267 ${curX.toFixed(1)},${redY.toFixed(1)} ${curX.toFixed(1)},279 ${xRun2},279 ${xStart},297`;

  const badgeAlpha = interpolate(frame, [42, 58], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <AbsoluteFill style={{ padding: "48px 76px 80px 76px" }}>
      <DotGridBg tint="#0C2440" />
      <OceanBlueAura intensity={0.45} color="ocean" />

      <div
        style={{
          position: "relative",
          zIndex: 10,
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        {/* Header + Legend */}
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <div style={{ fontSize: 44, fontWeight: 900, letterSpacing: "-0.02em" }}>
              Cumulative Token Scaling{" "}
              <span style={{ color: "#2DD4BF" }}>(N = 1 → 10 Runs)</span>
            </div>
            <div style={{ fontSize: 20, color: "#94A3B8", marginTop: 4 }}>
              Live CuEngine benchmark · Runs 1–2 compile HMAC skill · Runs 3–10 replay at 0 LLM tokens
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 22 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, fontSize: 19, color: "#FCA5A5", fontWeight: 700 }}>
              <span style={{ width: 26, height: 4, background: "#EF4444", display: "inline-block", borderRadius: 2 }} />
              Pure VLM
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, fontSize: 19, color: "#5EEAD4", fontWeight: 700 }}>
              <span style={{ width: 26, height: 4, background: "#2DD4BF", display: "inline-block", borderRadius: 2 }} />
              CompMaster
            </div>
          </div>
        </div>

        {/* Animated SVG Benchmark Chart (ZERO overlaps!) */}
        <div
          style={{
            background: "rgba(9, 18, 33, 0.94)",
            border: "1.5px solid #1E3A5F",
            borderRadius: 20,
            padding: "16px 24px",
            height: 410,
            boxShadow: "0 20px 50px rgba(0,0,0,0.45)",
          }}
        >
          <svg width="100%" height="100%" viewBox="0 0 1600 375">
            <defs>
              <linearGradient id="savingsFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#EF4444" stopOpacity="0.22" />
                <stop offset="100%" stopColor="#2DD4BF" stopOpacity="0.04" />
              </linearGradient>
            </defs>

            {/* Horizontal Grid Lines + Y-Axis Labels */}
            {[
              { lbl: "1.0M", y: 67 },
              { lbl: "750k", y: 129 },
              { lbl: "500k", y: 191 },
              { lbl: "250k", y: 253 },
              { lbl: "0", y: 315 },
            ].map((g) => (
              <g key={g.lbl}>
                <line
                  x1="140"
                  y1={g.y}
                  x2="1500"
                  y2={g.y}
                  stroke="#1E293B"
                  strokeWidth="1.8"
                  strokeDasharray={g.lbl === "0" ? undefined : "6 6"}
                />
                <text
                  x="122"
                  y={g.y + 6}
                  textAnchor="end"
                  fill="#94A3B8"
                  fontSize="20"
                  fontFamily="monospace"
                >
                  {g.lbl}
                </text>
              </g>
            ))}

            {/* Axes */}
            <line x1="140" y1="45" x2="140" y2="315" stroke="#475569" strokeWidth="2.5" />
            <line x1="140" y1="315" x2="1500" y2="315" stroke="#475569" strokeWidth="2.5" />

            {/* Shaded Token Savings Area */}
            <polygon points={savingsPoly} fill="url(#savingsFill)" />

            {/* Pure VLM Dashed Red Line */}
            <line
              x1={xStart}
              y1={291}
              x2={curX}
              y2={redY}
              stroke="#F43F5E"
              strokeWidth="6"
              strokeDasharray="14 8"
              strokeLinecap="round"
            />
            <circle cx={curX} cy={redY} r="10" fill="#F43F5E" stroke="#091221" strokeWidth="3" />

            {/* CompMaster Solid Teal Line (ALWAYS strictly below Pure VLM) */}
            <polyline
              points={cmPolyline}
              fill="none"
              stroke="#2DD4BF"
              strokeWidth="6.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx={curX} cy={cmY} r="10" fill="#2DD4BF" stroke="#091221" strokeWidth="3" />

            {/* Run 2 Skill Compiled Callout Pill (positioned cleanly ABOVE both lines) */}
            {curX >= xRun2 && (
              <g>
                <line
                  x1={xRun2}
                  y1={202}
                  x2={xRun2}
                  y2={279}
                  stroke="#38BDF8"
                  strokeWidth="2"
                  strokeDasharray="5 5"
                />
                <circle cx={xRun2} cy={279} r="7" fill="#38BDF8" stroke="#091221" strokeWidth="2.5" />
                <rect
                  x={xRun2 - 96}
                  y={158}
                  width={192}
                  height={40}
                  rx={10}
                  fill="#0B1E36"
                  stroke="#38BDF8"
                  strokeWidth="2"
                />
                <text
                  x={xRun2}
                  y={184}
                  textAnchor="middle"
                  fill="#7DD3FC"
                  fontSize="20"
                  fontWeight="bold"
                  fontFamily="Segoe UI, sans-serif"
                >
                  ⚡ Skill Compiled
                </text>
              </g>
            )}

            {/* Floating Savings Badge cleanly inside open wedge between curves */}
            <g opacity={badgeAlpha}>
              <rect
                x="970"
                y="172"
                width="440"
                height="52"
                rx="14"
                fill="rgba(15, 118, 110, 0.3)"
                stroke="#2DD4BF"
                strokeWidth="2.2"
              />
              <text
                x="1190"
                y="206"
                textAnchor="middle"
                fill="#5EEAD4"
                fontSize="24"
                fontWeight="800"
                fontFamily="monospace"
              >
                -85% Tokens · 7.2× Faster
              </text>
            </g>

            {/* Endpoint Value Labels — ZERO collision with lines or dots! */}
            <g opacity={badgeAlpha}>
              <text
                x="1480"
                y="48"
                textAnchor="end"
                fill="#FCA5A5"
                fontSize="25"
                fontWeight="800"
                fontFamily="monospace"
              >
                Pure VLM: 968k tokens
              </text>
              <text
                x="1480"
                y="260"
                textAnchor="end"
                fill="#5EEAD4"
                fontSize="24"
                fontWeight="800"
                fontFamily="monospace"
              >
                CompMaster: 145k total (0/run after N=2)
              </text>
            </g>

            {/* X-Axis Ticks */}
            {[
              { lbl: "N=1", x: 140, hi: false },
              { lbl: "N=2 (Compiled)", x: 289, hi: true },
              { lbl: "N=5", x: 736, hi: false },
              { lbl: "N=10", x: 1480, hi: false },
            ].map((t) => (
              <text
                key={t.lbl}
                x={t.x}
                y="352"
                textAnchor="middle"
                fill={t.hi ? "#2DD4BF" : "#94A3B8"}
                fontSize="21"
                fontWeight={t.hi ? "bold" : "normal"}
                fontFamily="monospace"
              >
                {t.lbl}
              </text>
            ))}
          </svg>
        </div>

        {/* 3 Beat-Synced Stat Cards */}
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 28 }}>
          {cards.map((c) => {
            const s = spring({
              frame: Math.max(0, frame - c.start),
              fps,
              config: { damping: 13, stiffness: 210 },
            });
            const visible = frame >= c.start;
            return (
              <div
                key={c.title}
                style={{
                  background: "rgba(11, 22, 40, 0.94)",
                  border: `2px solid ${c.color}`,
                  borderRadius: 18,
                  padding: "24px 22px",
                  textAlign: "center",
                  opacity: visible ? 1 : 0,
                  transform: `scale(${visible ? 0.82 + 0.18 * s : 0.82})`,
                  boxShadow: `0 0 36px ${c.color}2A`,
                }}
              >
                <div style={{ fontSize: 36, fontWeight: 900, color: c.color }}>{c.title}</div>
                <div style={{ fontSize: 22, color: "#E2E8F0", marginTop: 6, fontWeight: 600 }}>
                  {c.sub}
                </div>
              </div>
            );
          })}
        </div>

        {/* Safe-Zone Bottom Tech Pills (sits well above video player scrub bar!) */}
        <div
          style={{
            display: "flex",
            justifyContent: "center",
            alignItems: "center",
            gap: 14,
            flexWrap: "wrap",
          }}
        >
          {[
            "Zero Dependencies",
            ".NET 9 + Python Stdlib",
            "Claude · Cursor · Codex · MCP",
          ].map((tag) => (
            <span
              key={tag}
              style={{
                background: "rgba(15, 23, 42, 0.9)",
                border: "1px solid #334155",
                borderRadius: 999,
                padding: "8px 20px",
                fontSize: 20,
                fontFamily: "monospace",
                fontWeight: 700,
                color: "#7DD3FC",
              }}
            >
              {tag}
            </span>
          ))}
        </div>
      </div>
    </AbsoluteFill>
  );
};

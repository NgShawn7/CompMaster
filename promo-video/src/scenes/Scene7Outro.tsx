import React from "react";
import { AbsoluteFill, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { CompMasterLogo, DotGridBg, OceanBlueAura } from "../components/Shared";

export const Scene7Outro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const logoScale = spring({
    frame,
    fps,
    config: { damping: 12, stiffness: 165 },
  });

  const textOp = interpolate(frame, [12, 30], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const ctaOp = interpolate(frame, [26, 44], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <AbsoluteFill
      style={{
        justifyContent: "center",
        alignItems: "center",
        flexDirection: "column",
        paddingBottom: 56, // Keeps CTA cleanly inside safe zone above player controls
      }}
    >
      <DotGridBg tint="#0E2E4E" />
      <OceanBlueAura intensity={0.92} color="ocean" />

      {/* Subtle radial ocean halo behind logo */}
      <div
        style={{
          position: "absolute",
          width: 480,
          height: 480,
          borderRadius: "50%",
          background:
            "radial-gradient(circle, rgba(45,212,191,0.22) 0%, rgba(14,165,233,0.08) 45%, transparent 72%)",
          pointerEvents: "none",
        }}
      />

      <div style={{ position: "relative", zIndex: 10, transform: `scale(${0.6 + 0.4 * logoScale})` }}>
        <CompMasterLogo size={210} glow={true} />
      </div>

      <div
        style={{
          position: "relative",
          zIndex: 10,
          marginTop: 22,
          textAlign: "center",
          opacity: textOp,
          transform: `translateY(${(1 - textOp) * 16}px)`,
        }}
      >
        <div
          style={{
            fontSize: 76,
            fontWeight: 900,
            letterSpacing: "-0.03em",
            color: "#F8FAFC",
          }}
        >
          CompMaster
        </div>

        {/* Brand pill badges matching social-preview.png */}
        <div
          style={{
            marginTop: 12,
            display: "flex",
            justifyContent: "center",
            gap: 12,
          }}
        >
          {[
            { txt: "v2.5", color: "#2DD4BF" },
            { txt: "OPEN SOURCE", color: "#38BDF8" },
            { txt: "MIT LICENSE", color: "#94A3B8" },
          ].map((b) => (
            <span
              key={b.txt}
              style={{
                background: "rgba(15, 23, 42, 0.85)",
                border: `1.5px solid ${b.color}`,
                color: b.color,
                padding: "5px 16px",
                borderRadius: 999,
                fontFamily: "monospace",
                fontSize: 19,
                fontWeight: 800,
              }}
            >
              {b.txt}
            </span>
          ))}
        </div>

        <div
          style={{
            marginTop: 28,
            display: "inline-block",
            background: "rgba(9, 18, 33, 0.92)",
            border: "2px solid #38BDF8",
            borderRadius: 14,
            padding: "14px 38px",
            fontFamily: "monospace",
            fontSize: 32,
            fontWeight: 700,
            color: "#F8FAFC",
            boxShadow: "0 0 40px rgba(56,189,248,0.38)",
          }}
        >
          github.com/unhuconlon-afk/CompMaster
        </div>

        <div
          style={{
            marginTop: 22,
            fontSize: 28,
            fontWeight: 800,
            color: "#FDE047",
            opacity: ctaOp,
            textShadow: "0 0 20px rgba(253,224,71,0.35)",
          }}
        >
          ⭐ Star on GitHub · Try it in 3 commands
        </div>
      </div>
    </AbsoluteFill>
  );
};

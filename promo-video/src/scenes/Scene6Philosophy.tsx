import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame } from "remotion";
import { DotGridBg, OceanBlueAura } from "../components/Shared";

export const Scene6Philosophy: React.FC = () => {
  const frame = useCurrentFrame();

  const op1 = interpolate(frame, [6, 26], [0, 1], { extrapolateRight: "clamp" });
  const op2 = interpolate(frame, [30, 52], [0, 1], { extrapolateRight: "clamp" });
  const op3 = interpolate(frame, [58, 82], [0, 1], { extrapolateRight: "clamp" });
  const op4 = interpolate(frame, [74, 96], [0, 1], { extrapolateRight: "clamp" });

  return (
    <AbsoluteFill
      style={{
        justifyContent: "center",
        alignItems: "center",
        padding: "80px 100px",
      }}
    >
      <DotGridBg tint="#07192E" />
      <OceanBlueAura intensity={0.7} color="ocean" />

      <div
        style={{
          position: "relative",
          zIndex: 10,
          maxWidth: 1580,
          textAlign: "center",
          display: "flex",
          flexDirection: "column",
          gap: 32,
        }}
      >
        <div
          style={{
            fontSize: 48,
            fontWeight: 700,
            color: "#CBD5E1",
            opacity: op1,
            transform: `translateY(${(1 - op1) * 16}px)`,
          }}
        >
          AI shouldn&apos;t guess pixels blindly.
        </div>

        <div
          style={{
            fontSize: 48,
            fontWeight: 700,
            color: "#E2E8F0",
            opacity: op2,
            transform: `translateY(${(1 - op2) * 16}px)`,
          }}
        >
          It shouldn&apos;t act unchecked on your machine.
        </div>

        {/* Clean 2-line balanced climax — zero awkward orphan words! */}
        <div style={{ marginTop: 12 }}>
          <div
            style={{
              fontSize: 56,
              fontWeight: 900,
              color: "#2DD4BF",
              letterSpacing: "-0.02em",
              textShadow: "0 0 36px rgba(45,212,191,0.52)",
              opacity: op3,
              transform: `translateY(${(1 - op3) * 18}px)`,
            }}
          >
            Local-first. Deterministic.
          </div>
          <div
            style={{
              marginTop: 12,
              fontSize: 56,
              fontWeight: 900,
              color: "#F8FAFC",
              letterSpacing: "-0.02em",
              textShadow: "0 0 36px rgba(56,189,248,0.45)",
              opacity: op4,
              transform: `translateY(${(1 - op4) * 18}px)`,
            }}
          >
            Always under human control.
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

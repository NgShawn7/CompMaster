import React from "react";
import { AbsoluteFill, interpolate, useCurrentFrame } from "remotion";

export const DotGridBg: React.FC<{
  tint?: string;
  vignette?: boolean;
}> = ({ tint = "#0C223B", vignette = true }) => (
  <AbsoluteFill
    style={{
      background: `radial-gradient(circle at 50% 25%, ${tint} 0%, #050A14 78%)`,
      pointerEvents: "none",
    }}
  >
    <AbsoluteFill
      style={{
        backgroundImage:
          "radial-gradient(rgba(148, 163, 184, 0.14) 1.5px, transparent 1.5px)",
        backgroundSize: "32px 32px",
        opacity: 0.75,
      }}
    />
    {vignette && (
      <AbsoluteFill
        style={{
          background:
            "radial-gradient(circle at 50% 50%, transparent 55%, rgba(2, 6, 18, 0.72) 100%)",
        }}
      />
    )}
  </AbsoluteFill>
);

export const CompMasterLogo: React.FC<{ size?: number; glow?: boolean }> = ({
  size = 128,
  glow = false,
}) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    width={size}
    height={size}
    viewBox="0 0 128 128"
    fill="none"
    style={{
      filter: glow
        ? "drop-shadow(0 0 28px rgba(45, 212, 191, 0.8)) drop-shadow(0 0 64px rgba(14, 165, 233, 0.48))"
        : undefined,
    }}
  >
    <rect
      x="14"
      y="14"
      width="100"
      height="100"
      rx="22"
      fill="#0F172A"
      stroke="#14B8A6"
      strokeWidth="4"
    />
    <path
      d="M64 26L94 38V62C94 80.5 81.2 95.8 64 102C46.8 95.8 34 80.5 34 62V38L64 26Z"
      fill="#134E4A"
      stroke="#2DD4BF"
      strokeWidth="3.5"
      strokeLinejoin="round"
    />
    <rect
      x="44"
      y="47"
      width="40"
      height="28"
      rx="4"
      fill="#0B1220"
      stroke="#5EEAD4"
      strokeWidth="2.5"
    />
    <path
      d="M51 56L57 61L51 66"
      stroke="#2DD4BF"
      strokeWidth="3"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <line
      x1="62"
      y1="66"
      x2="75"
      y2="66"
      stroke="#F8FAFC"
      strokeWidth="3"
      strokeLinecap="round"
    />
    <circle
      cx="88"
      cy="40"
      r="6"
      fill="#14B8A6"
      stroke="#0F172A"
      strokeWidth="2"
    />
  </svg>
);

export const OceanBlueAura: React.FC<{
  intensity?: number;
  color?: "ocean" | "red";
}> = ({ intensity = 1, color = "ocean" }) => {
  const frame = useCurrentFrame();
  const pulse = 0.86 + 0.14 * Math.sin(frame * 0.14);
  const alpha = Math.max(0, Math.min(1, intensity * pulse));
  const primary =
    color === "red"
      ? `rgba(239, 68, 68, ${0.92 * alpha})`
      : `rgba(14, 165, 233, ${0.86 * alpha})`;
  const secondary =
    color === "red"
      ? `rgba(220, 38, 38, ${0.55 * alpha})`
      : `rgba(45, 212, 191, ${0.52 * alpha})`;

  return (
    <AbsoluteFill
      style={{
        pointerEvents: "none",
        boxShadow: `inset 0 0 ${46 * alpha}px ${12 * alpha}px ${primary}, inset 0 0 ${108 * alpha}px ${26 * alpha}px ${secondary}`,
        border: `${Math.round(5 * alpha)}px solid ${primary}`,
        zIndex: 80,
      }}
    />
  );
};

export const FakeCursor: React.FC<{
  x: number;
  y: number;
  clicking?: boolean;
  blocked?: boolean;
  color?: string;
}> = ({ x, y, clicking = false, blocked = false, color = "#F8FAFC" }) => {
  return (
    <div
      style={{
        position: "absolute",
        left: x,
        top: y,
        zIndex: 75,
        pointerEvents: "none",
        transform: `scale(${clicking ? 0.84 : 1})`,
      }}
    >
      {(clicking || blocked) && (
        <div
          style={{
            position: "absolute",
            left: -20,
            top: -20,
            width: 48,
            height: 48,
            borderRadius: "50%",
            border: `3px solid ${blocked ? "#EF4444" : "#2DD4BF"}`,
            background: blocked ? "rgba(239,68,68,0.18)" : "rgba(45,212,191,0.12)",
            opacity: 0.9,
          }}
        />
      )}
      <svg width="36" height="36" viewBox="0 0 24 24" fill="none">
        <path
          d="M4 2L20 11.5L12.5 13.5L9.5 21L4 2Z"
          fill={color}
          stroke="#020617"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
};

export const CaptionBanner: React.FC<{
  text: string;
  subtext?: string;
  glitch?: boolean;
  accent?: string;
  enterFrame?: number;
}> = ({ text, subtext, glitch = false, accent = "#2DD4BF", enterFrame = 0 }) => {
  const frame = useCurrentFrame();
  const rel = Math.max(0, frame - enterFrame);
  const fade = interpolate(rel, [0, 8], [0, 1], { extrapolateRight: "clamp" });
  const lift = interpolate(rel, [0, 8], [14, 0], { extrapolateRight: "clamp" });
  const gx = glitch && frame % 11 < 2 ? (frame % 2 === 0 ? 4 : -4) : 0;

  return (
    <div
      style={{
        position: "absolute",
        bottom: 76, // Safe above player scrub bars!
        left: 80,
        right: 80,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        zIndex: 90,
        opacity: fade,
        transform: `translateY(${lift}px)`,
      }}
    >
      <div
        style={{
          background: "rgba(6, 11, 20, 0.9)",
          border: `1.5px solid ${accent}`,
          borderRadius: 16,
          padding: "16px 38px",
          boxShadow: `0 16px 44px rgba(0,0,0,0.72), 0 0 28px ${accent}33`,
          textAlign: "center",
          transform: `translateX(${gx}px)`,
        }}
      >
        <div
          style={{
            fontSize: 36,
            fontWeight: 800,
            letterSpacing: "-0.02em",
            color: "#F8FAFC",
            textShadow: glitch
              ? "2px 0 rgba(239,68,68,0.85), -2px 0 rgba(14,165,233,0.85)"
              : "0 2px 12px rgba(0,0,0,0.6)",
          }}
        >
          {text}
        </div>
        {subtext && (
          <div
            style={{
              marginTop: 5,
              fontSize: 22,
              fontWeight: 600,
              color: accent,
              letterSpacing: "0.02em",
            }}
          >
            {subtext}
          </div>
        )}
      </div>
    </div>
  );
};

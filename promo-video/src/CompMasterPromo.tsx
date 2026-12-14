import React from "react";
import { AbsoluteFill, Audio, Sequence, staticFile } from "remotion";
import { Scene1Hook } from "./scenes/Scene1Hook";
import { Scene2Guardrails } from "./scenes/Scene2Guardrails";
import { Scene3Repetition } from "./scenes/Scene3Repetition";
import { Scene4SkillReplay } from "./scenes/Scene4SkillReplay";
import { Scene5Benchmark } from "./scenes/Scene5Benchmark";
import { Scene6Philosophy } from "./scenes/Scene6Philosophy";
import { Scene7Outro } from "./scenes/Scene7Outro";

export const CompMasterPromo: React.FC = () => {
  return (
    <AbsoluteFill
      style={{
        backgroundColor: "#060B14",
        fontFamily:
          "'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif",
        color: "#F8FAFC",
        overflow: "hidden",
      }}
    >
      <Audio src={staticFile("soundtrack.wav")} />

      {/* Scene 1: 0:00 - 0:11 (330 frames) */}
      <Sequence from={0} durationInFrames={330}>
        <Scene1Hook />
      </Sequence>

      {/* Scene 2: 0:11 - 0:23 (360 frames) */}
      <Sequence from={330} durationInFrames={360}>
        <Scene2Guardrails />
      </Sequence>

      {/* Scene 3: 0:23 - 0:31 (240 frames) */}
      <Sequence from={690} durationInFrames={240}>
        <Scene3Repetition />
      </Sequence>

      {/* Scene 4: 0:31 - 0:42 (330 frames) */}
      <Sequence from={930} durationInFrames={330}>
        <Scene4SkillReplay />
      </Sequence>

      {/* Scene 5: 0:42 - 0:48 (180 frames) */}
      <Sequence from={1260} durationInFrames={180}>
        <Scene5Benchmark />
      </Sequence>

      {/* Scene 6: 0:48 - 0:52 (120 frames) */}
      <Sequence from={1440} durationInFrames={120}>
        <Scene6Philosophy />
      </Sequence>

      {/* Scene 7: 0:52 - 0:55 (90 frames) */}
      <Sequence from={1560} durationInFrames={90}>
        <Scene7Outro />
      </Sequence>
    </AbsoluteFill>
  );
};

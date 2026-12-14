import React from "react";
import { Composition } from "remotion";
import { CompMasterPromo } from "./CompMasterPromo";

export const RemotionRoot: React.FC = () => {
  return (
    <Composition
      id="CompMasterPromo"
      component={CompMasterPromo}
      durationInFrames={1650}
      fps={30}
      width={1920}
      height={1080}
    />
  );
};

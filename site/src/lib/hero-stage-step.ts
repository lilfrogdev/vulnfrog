export type StageStep = 0 | 1 | 2;

export const ASK_START = 0.0;
export const ASK_END = 0.18;
export const ALERT_START = 0.32;
export const ALERT_END = 0.48;

export const ASK_AT = 0.12;
export const ALERT_AT = 0.4;
export const STEP_HYSTERESIS = 0.015;

export function clamp01(value: number): number {
  if (value <= 0) return 0;
  if (value >= 1) return 1;
  return value;
}

export function smoothstep(edge0: number, edge1: number, x: number): number {
  if (edge1 <= edge0) return x >= edge1 ? 1 : 0;
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

export function lerp(a: number, b: number, t: number): number {
  return a + (b - a) * t;
}

export function computeScrollProgress(scrollY: number, startScrollY: number, scrollRange: number): number {
  if (scrollRange <= 0) return 0;
  return clamp01((scrollY - startScrollY) / scrollRange);
}

export function resolveStageStep(current: StageStep, progress: number): StageStep {
  if (progress >= ALERT_AT) return 2;
  if (progress < ASK_AT - STEP_HYSTERESIS) return 0;
  if (current === 0) return progress >= ASK_AT ? 1 : 0;
  if (current === 1) return 1;
  return progress < ALERT_AT - STEP_HYSTERESIS ? 1 : 2;
}

export interface StagePose {
  backdropOpacity: number;
  askOpacity: number;
  askY: number;
  alertOpacity: number;
  alertY: number;
  chatX: number;
  chatY: number;
  chatScale: number;
  chatOpacity: number;
  phoneX: number;
  phoneY: number;
  phoneScale: number;
  phoneOpacity: number;
}

export function computeStagePose(
  progress: number,
  stageW: number,
  stageH: number,
  chatW: number,
  chatH: number,
  phoneW: number,
  phoneH: number,
): StagePose {
  const t1 = smoothstep(ASK_START, ASK_END, progress);
  const t2 = smoothstep(ALERT_START, ALERT_END, progress);

  const askScale = Math.min(1, (stageW * 0.58) / Math.max(1, chatW));

  // Both surfaces follow one shared center path so Step 1 <-> Step 2 glides as a single morphing device.
  const c0x = stageW / 2;
  const c0y = chatH / 2;
  const c1x = stageW - (chatW * askScale) / 2;
  const c1y = Math.max((chatH * askScale) / 2, stageH / 2);
  const c2x = stageW * 0.25;
  const c2y = Math.max(phoneH / 2, stageH / 2);

  const cx = lerp(lerp(c0x, c1x, t1), c2x, t2);
  const cy = lerp(lerp(c0y, c1y, t1), c2y, t2);

  const chatEndScale = Math.min(askScale, phoneW / Math.max(1, chatW));
  const chatScale = lerp(lerp(1, askScale, t1), chatEndScale, t2);
  const chatX = cx - (chatW * chatScale) / 2;
  const chatY = cy - (chatH * chatScale) / 2;
  const chatOpacity = 1 - smoothstep(0.18, 0.62, t2);

  const phoneStartScale = 1.18;
  const phoneScale = lerp(phoneStartScale, 1, t2);
  const phoneX = cx - (phoneW * phoneScale) / 2;
  const phoneY = cy - (phoneH * phoneScale) / 2;
  const phoneOpacity = smoothstep(0.32, 0.78, t2);

  const askIn = smoothstep(0.35, 1, t1);
  const askOut = 1 - smoothstep(0, 0.45, t2);
  const askOpacity = askIn * askOut;
  const askY = (1 - askIn) * 28 - (1 - askOut) * 24;

  const alertIn = smoothstep(0.42, 1, t2);
  const alertOpacity = alertIn;
  const alertY = (1 - alertIn) * 28;

  return {
    backdropOpacity: t1,
    askOpacity,
    askY,
    alertOpacity,
    alertY,
    chatX,
    chatY,
    chatScale,
    chatOpacity,
    phoneX,
    phoneY,
    phoneScale,
    phoneOpacity,
  };
}

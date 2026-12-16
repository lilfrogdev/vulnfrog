import { test } from "node:test";
import assert from "node:assert/strict";

import { computeScrollProgress, computeStagePose, resolveStageStep } from "./hero-stage-step.ts";

test("computeScrollProgress clamps and handles non-positive ranges", () => {
  assert.equal(computeScrollProgress(0, 100, 400), 0);
  assert.equal(computeScrollProgress(-50, 100, 400), 0);
  assert.equal(computeScrollProgress(100, 100, 400), 0);
  assert.equal(computeScrollProgress(300, 100, 400), 0.5);
  assert.equal(computeScrollProgress(500, 100, 400), 1);
  assert.equal(computeScrollProgress(900, 100, 400), 1);
  assert.equal(computeScrollProgress(300, 100, 0), 0);
  assert.equal(computeScrollProgress(300, 100, -20), 0);
});

test("resolveStageStep advances forward and resolves exact thresholds", () => {
  assert.equal(resolveStageStep(0, 0.119), 0);
  assert.equal(resolveStageStep(0, 0.12), 1);
  assert.equal(resolveStageStep(1, 0.25), 1);
  assert.equal(resolveStageStep(1, 0.399), 1);
  assert.equal(resolveStageStep(1, 0.4), 2);
  assert.equal(resolveStageStep(2, 0.8), 2);
});

test("resolveStageStep keeps hysteresis deadbands around step edges", () => {
  assert.equal(resolveStageStep(1, 0.11), 1);
  assert.equal(resolveStageStep(1, 0.105), 1);
  assert.equal(resolveStageStep(1, 0.104), 0);
  assert.equal(resolveStageStep(2, 0.39), 2);
  assert.equal(resolveStageStep(2, 0.385), 2);
  assert.equal(resolveStageStep(2, 0.384), 1);
});

test("resolveStageStep supports direct fast-scroll jumps in both directions", () => {
  assert.equal(resolveStageStep(0, 0.4), 2);
  assert.equal(resolveStageStep(0, 0.9), 2);
  assert.equal(resolveStageStep(2, 0), 0);
  assert.equal(resolveStageStep(2, 0.104), 0);
});

test("computeStagePose smoothly interpolates Hero -> Ask -> Phone endpoints", () => {
  const hero = computeStagePose(0, 1104, 800, 820, 540, 322, 562);
  assert.equal(hero.backdropOpacity, 0);
  assert.equal(hero.chatOpacity, 1);
  assert.equal(hero.chatScale, 1);
  assert.equal(hero.chatX, (1104 - 820) / 2);
  assert.equal(hero.phoneOpacity, 0);
  assert.equal(hero.askOpacity, 0);

  const midAsk = computeStagePose(0.09, 1104, 800, 820, 540, 322, 562);
  assert.ok(midAsk.chatX > hero.chatX);
  assert.ok(midAsk.chatScale < 1);
  assert.equal(midAsk.chatOpacity, 1);

  const ask = computeStagePose(0.25, 1104, 800, 820, 540, 322, 562);
  assert.equal(ask.backdropOpacity, 1);
  assert.equal(ask.askOpacity, 1);
  assert.equal(ask.chatOpacity, 1);
  assert.equal(ask.phoneOpacity, 0);

  const midPhone = computeStagePose(0.4, 1104, 800, 820, 540, 322, 562);
  const chatMidCx = midPhone.chatX + (820 * midPhone.chatScale) / 2;
  const phoneMidCx = midPhone.phoneX + (322 * midPhone.phoneScale) / 2;
  assert.ok(Math.abs(chatMidCx - phoneMidCx) < 0.01);

  const phone = computeStagePose(0.6, 1104, 800, 820, 540, 322, 562);
  assert.equal(phone.chatOpacity, 0);
  assert.equal(phone.askOpacity, 0);
  assert.equal(phone.phoneOpacity, 1);
  assert.equal(phone.phoneScale, 1);
  assert.equal(phone.alertOpacity, 1);
});

// Run with `npm test` (Node's own test runner; Node 22.18+ runs TypeScript as is).
import { test } from "node:test";
import assert from "node:assert/strict";

import { makeBody, stepBodies, type World } from "./frog-physics.ts";

test("frogs thrown hard stay inside the walls, never sink below the floor, and come to rest", () => {
  const world: World = { w: 600, h: 300, floor: 20, gravity: 2600, bounce: 0.32 };
  const bodies = [makeBody(40, 50), makeBody(30, 36), makeBody(35, 42)];
  bodies.forEach((b, i) => Object.assign(b, { live: true, x: 120 + i * 180, y: 160 }));
  // The hardest throws the footer allows (it caps a release at 2600 px/s), aimed at walls and each other.
  Object.assign(bodies[0], { vx: 2600, vy: 300 });
  Object.assign(bodies[1], { vx: -2600, vy: -2600 });
  Object.assign(bodies[2], { vx: -1800, vy: 1800 });

  // Five seconds at the footer's rate: 60 frames a second, three substeps each.
  for (let s = 0; s < 5 * 60 * 3; s++) {
    stepBodies(bodies, world, 1 / 180, null);
    for (const b of bodies) {
      assert.ok(b.x - b.wall >= 0 && b.x + b.wall <= world.w, `past a wall at step ${s}: x=${b.x}`);
      assert.ok(b.y - b.r >= world.floor - 1e-9, `below the floor at step ${s}: y=${b.y}`);
    }
  }
  for (const b of bodies) {
    assert.ok(b.onFloor, `still in the air: y=${b.y}`);
    assert.ok(Math.abs(b.vx) < 5 && b.vy === 0, `still moving: vx=${b.vx}, vy=${b.vy}`);
  }
});

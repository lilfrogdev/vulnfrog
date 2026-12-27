"use client";

import * as React from "react";

import type { FrogMascotState } from "@/components/ui/ai-agent-mascot";
import { arcFor, bendFor, bodyAt, dropStart, floorFor, makeBody, restInRow, stepBodies, unitFor, type World } from "@/lib/frog-physics";

// three.js is the page's biggest script: fetched only once the footer is near (see `near`), not on page load.
const FrogMascot = React.lazy(() => import("@/components/ui/ai-agent-mascot"));

/**
 * Footer with a giant wordmark and a few of the hero's 3D frogs, which drop in once the footer is
 * fully on screen. Drag one around, throw it, or click it to make it hop.
 *
 * Adapted from the "fuzzy critter footer": its physics, wordmark and haze as they were, with
 * FrogMascot (one small canvas per frog, laid over the stage) in place of the fur creatures.
 * Held frogs look startled; clicked ones do their happy hop.
 */

export type FooterLink = { label: string; href: string };
export type FooterColumn = { title: string; links: FooterLink[] };

export type FrogFooterProps = {
  /** Small name over the tagline, and the giant word along the bottom (it fits the footer width) */
  name: string;
  tagline?: string;
  columns?: FooterColumn[];
  /** Left end of the bottom row */
  note?: string;
  licenseLabel?: string;
  licenseHref?: string;
  trustLabel?: string;
  trustHref?: string;
  /** Right end of the bottom row */
  rightNote?: string;
};

const CSS =
  ".fcf-root{position:relative;overflow:hidden;width:100%;padding-top:72px;border-top:1px solid var(--border);background:var(--background);color:var(--foreground)}" +
  ".fcf-top{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,2fr);gap:48px}" +
  ".fcf-name{font-size:22px;line-height:1.2;font-weight:500;letter-spacing:-.02em}" +
  ".fcf-tag{margin-top:8px;max-width:32ch;font-size:15px;line-height:1.5;color:var(--muted-foreground)}" +
  ".fcf-cols{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:24px}" +
  ".fcf-ct{margin-bottom:14px;font-size:13px;line-height:1.2;color:var(--muted-foreground)}" +
  ".fcf-list li{line-height:1.3}" +
  ".fcf-list li+li{margin-top:6px}" +
  ".fcf-link{position:relative;z-index:3;display:inline-block;padding:2px 0;font-size:15px;transition:color .2s ease}" +
  ".fcf-link:hover{color:color-mix(in srgb,var(--brand) 72%,var(--foreground))}" +
  ".fcf-link:focus-visible{outline:2px solid var(--ring);outline-offset:3px;border-radius:2px}" +
  ".fcf-bottom{position:relative;z-index:3;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:12px 24px;margin-top:64px;padding-top:20px;border-top:1px solid var(--border);font-size:13px;line-height:1.3;color:var(--muted-foreground)}" +
  ".fcf-note-link{text-decoration:underline;text-underline-offset:3px;text-decoration-color:color-mix(in oklab,currentColor 35%,transparent);transition:color .2s ease}" +
  ".fcf-note-link:hover{color:color-mix(in srgb,var(--brand) 72%,var(--foreground))}" +
  ".fcf-note-link:focus-visible{outline:2px solid var(--ring);outline-offset:3px;border-radius:2px}" +
  ".fcf-word{position:relative;z-index:1;display:block;left:50%;width:max-content;margin:clamp(56px,7vw,110px) 0 0;padding:0 .065em .05em 0;transform:translateX(-50%);font-size:22vw;font-weight:500;letter-spacing:-.065em;line-height:.82;white-space:nowrap;color:var(--foreground);user-select:none;-webkit-user-select:none}" +
  ".fcf-ch{display:inline-block;transform-origin:50% 0}" +
  // overflow and mask: a frog thrown high fades away up into the haze, never past it, and falls back in
  ".fcf-stage{position:absolute;left:0;right:0;top:0;bottom:0;z-index:2;overflow:hidden;pointer-events:none;-webkit-mask-image:linear-gradient(transparent,#000 min(72px,28%));mask-image:linear-gradient(transparent,#000 min(72px,28%))}" +
  ".fcf-frog{position:absolute;left:0;bottom:0;visibility:hidden;will-change:transform}" +
  ".fcf-haze{position:absolute;left:0;right:0;top:0;height:150px;z-index:2;pointer-events:none}" +
  ".fcf-haze i{position:absolute;inset:0}" +
  ".fcf-haze i:nth-child(1){-webkit-backdrop-filter:blur(2px);backdrop-filter:blur(2px);-webkit-mask-image:linear-gradient(#000 0%,#000 55%,transparent 100%);mask-image:linear-gradient(#000 0%,#000 55%,transparent 100%)}" +
  ".fcf-haze i:nth-child(2){-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);-webkit-mask-image:linear-gradient(#000 0%,#000 30%,transparent 70%);mask-image:linear-gradient(#000 0%,#000 30%,transparent 70%)}" +
  ".fcf-haze i:nth-child(3){-webkit-backdrop-filter:blur(14px);backdrop-filter:blur(14px);-webkit-mask-image:linear-gradient(#000 0%,transparent 45%);mask-image:linear-gradient(#000 0%,transparent 45%)}" +
  ".fcf-haze::after{content:'';position:absolute;inset:0;background:linear-gradient(var(--background),transparent 38%)}" +
  "@media (hover:hover) and (pointer:fine){.fcf-root.fcf-over{cursor:grab}}" +
  ".fcf-root.fcf-grab,.fcf-root.fcf-grab *{cursor:grabbing !important;user-select:none;-webkit-user-select:none}" +
  "@media (min-width:761px) and (max-width:900px){.fcf-top{gap:32px}.fcf-cols{gap:16px}}" +
  "@media (max-width:760px){.fcf-root{padding-top:48px}.fcf-top{grid-template-columns:minmax(0,1fr);gap:36px}.fcf-cols{grid-template-columns:repeat(2,minmax(0,1fr));row-gap:32px}.fcf-bottom{margin-top:40px;gap:8px 20px}}" +
  "@media (prefers-reduced-motion:reduce){.fcf-link{transition:none}}";

// Each frog's size, left to right. Each is its own WebGL canvas (a FrogMascot), so keep the family small.
const FROGS = [1.15, 0.8, 1];
/** Fall acceleration (stage px/s²) and restitution off the floor, walls and each other. */
const WORLD = { gravity: 2600, bounce: 0.32 };
/** Loudness of the synthesised blips on grab, click and landing (they start once a frog is grabbed). */
const VOLUME = 0.4;

/**
 * Where the frog sits in FrogMascot's square canvas, as fractions of the canvas side (from his
 * camera framing; the space above him is room for his flies).
 */
const FROG = {
  /** Canvas side, in creature units */
  side: 2.2,
  /** His middle, up from the canvas bottom */
  center: 0.45,
  /** Collision radius: his middle down to his seat */
  radius: 0.28,
  /** Half his width, so he stops at the walls */
  half: 0.32,
};

export function FrogFooter({
  name,
  tagline,
  columns = [],
  note,
  licenseLabel,
  licenseHref,
  trustLabel = "Trust",
  trustHref = "/trust",
  rightNote,
}: FrogFooterProps) {
  const rootRef = React.useRef<HTMLElement>(null);
  const bottomRef = React.useRef<HTMLDivElement>(null);
  const wordRef = React.useRef<HTMLDivElement>(null);
  const stageRef = React.useRef<HTMLDivElement>(null);
  const hazeRef = React.useRef<HTMLDivElement>(null);
  const frogRefs = React.useRef<(HTMLDivElement | null)[]>([]);
  // Each frog's face: startled while held, happy after a click.
  const [moods, setMoods] = React.useState<FrogMascotState[]>(() => FROGS.map(() => "idle"));
  // The frogs' canvases are made only once the footer is close, not on page load.
  const [near, setNear] = React.useState(false);

  React.useEffect(() => {
    const root = rootRef.current;
    if (!root) return;
    const io = new IntersectionObserver(
      ([entry]) => {
        if (!entry.isIntersecting) return;
        setNear(true);
        io.disconnect();
      },
      { rootMargin: "800px 0px" },
    );
    io.observe(root);
    return () => io.disconnect();
  }, []);

  // ---- the stage: physics, pointer, and each frog's place ----
  React.useEffect(() => {
    const root = rootRef.current,
      stage = stageRef.current;
    if (!root || !stage) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const world: World = { w: 1, h: 1, floor: 10, ...WORLD };
    let unit = 100;

    const place = () => {
      const row = bottomRef.current,
        word = wordRef.current,
        haze = hazeRef.current;
      if (row) {
        const top = row.offsetTop + row.offsetHeight + 6;
        stage.style.top = top + "px";
        if (haze) {
          haze.style.top = top + "px";
          haze.style.height = Math.max(36, (word ? word.offsetTop : top + 150) - top - 4) + "px";
        }
      }
      world.w = Math.max(1, stage.clientWidth);
      world.h = Math.max(1, stage.clientHeight);
      unit = unitFor(world.w);
      world.floor = floorFor(unit);
    };
    place();

    const sideOf = (i: number) => unit * FROGS[i] * FROG.side;
    const bodies = FROGS.map((_, i) => makeBody(sideOf(i) * FROG.radius, sideOf(i) * FROG.half));
    const rigs = FROGS.map(() => ({ sq: 0, sqV: 0, lastThud: 0 }));
    const setMood = (i: number, mood: FrogMascotState) =>
      setMoods((prev) => (prev[i] === mood ? prev : prev.map((m, j) => (j === i ? mood : m))));
    const moodTimers: number[] = [];

    // ---- sound: tiny synthesised blips, only after a gesture ----
    let audio: AudioContext | null = null;
    const wake = () => {
      try {
        if (!audio) audio = new AudioContext();
        if (audio.state === "suspended") void audio.resume();
      } catch {
        audio = null;
      }
    };
    const blip = (from: number, to: number, dur: number, gain: number, type: OscillatorType = "sine") => {
      if (!audio || audio.state !== "running") return;
      const t = audio.currentTime,
        o = audio.createOscillator(),
        g = audio.createGain();
      const peak = VOLUME * gain;
      o.type = type;
      o.frequency.setValueAtTime(from, t);
      o.frequency.exponentialRampToValueAtTime(Math.max(30, to), t + dur);
      g.gain.setValueAtTime(0, t);
      g.gain.linearRampToValueAtTime(peak, t + 0.008);
      g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
      o.connect(g).connect(audio.destination);
      o.start(t);
      o.stop(t + dur + 0.02);
    };
    const timers: number[] = [];
    const later = (ms: number, fn: () => void) => {
      timers.push(window.setTimeout(fn, ms));
    };

    // ---- dropping in, once ----
    const dropIn = (i: number) => {
      dropStart(bodies[i], i, bodies.length, world, Math.random);
      rigs[i].sq = rigs[i].sqV = 0;
    };
    const drop = () => {
      if (reduced) restInRow(bodies, world);
      else bodies.forEach((_, i) => later(i * 260 + Math.random() * 120, () => dropIn(i)));
    };
    let dropped = false;
    const watch = () => {
      if (dropped) return;
      const r = root.getBoundingClientRect();
      if (bendFor(r.top, r.height, window.innerHeight) <= 0.015 || r.bottom <= window.innerHeight + 2) {
        dropped = true;
        later(reduced ? 0 : 260, drop);
      }
    };
    window.addEventListener("scroll", watch, { passive: true });
    window.addEventListener("resize", watch);

    // ---- pointer: brushing, grab, throw, click-to-hop ----
    let hx = -1e4,
      hy = -1e4,
      hvx = 0,
      hvy = 0,
      lastMove = 0;
    let held = -1,
      grabAt = { x: 0, y: 0 },
      moved = false;
    const local = (e: PointerEvent) => {
      const r = stage.getBoundingClientRect();
      return { x: e.clientX - r.left, y: r.bottom - e.clientY };
    };
    const track = (e: PointerEvent) => {
      const p = local(e),
        now = performance.now(),
        dt = Math.max(8, now - lastMove) / 1000;
      hvx = (p.x - hx) / dt;
      hvy = (p.y - hy) / dt;
      hx = p.x;
      hy = p.y;
      lastMove = now;
      if (Math.abs(hvx) > 4000 || Math.abs(hvy) > 4000) hvx = hvy = 0;
      if (held < 0) root.classList.toggle("fcf-over", bodyAt(bodies, p.x, p.y) >= 0);
    };
    const leave = () => {
      hx = hy = -1e4;
      root.classList.remove("fcf-over");
    };
    const dragMove = (e: PointerEvent) => {
      track(e);
      if (!moved && Math.hypot(hx - grabAt.x, hy - grabAt.y) > 6) {
        moved = true;
        setMood(held, "limit");
      }
    };
    const release = () => {
      window.removeEventListener("pointermove", dragMove);
      window.removeEventListener("pointerup", release);
      window.removeEventListener("pointercancel", release);
      root.classList.remove("fcf-grab");
      const i = held;
      held = -1;
      if (i < 0) return;
      const b = bodies[i];
      b.held = false;
      if (!moved) {
        // a click: hop, happily
        b.vy = 950 + Math.random() * 250;
        b.vx += (Math.random() - 0.5) * 300;
        b.va += (Math.random() - 0.5) * 9;
        b.onFloor = false;
        blip(220, 520, 0.12, 0.35);
        later(90, () => blip(520, 240, 0.18, 0.25));
        setMood(i, "done");
        moodTimers[i] = window.setTimeout(() => setMood(i, "idle"), 3200);
      } else {
        setMood(i, "idle");
        const v = Math.hypot(b.vx, b.vy),
          cap = 2600;
        if (v > cap) {
          b.vx *= cap / v;
          b.vy *= cap / v;
        }
      }
    };
    const grab = (e: PointerEvent) => {
      if (reduced || (e.target as Element).closest("a,button,input")) return;
      const p = local(e),
        i = bodyAt(bodies, p.x, p.y);
      if (i < 0) return;
      e.preventDefault();
      wake();
      blip(520, 980, 0.07, 0.35);
      window.clearTimeout(moodTimers[i]);
      held = i;
      bodies[i].held = true;
      grabAt = p;
      moved = false;
      hx = p.x;
      hy = p.y;
      root.classList.add("fcf-grab");
      window.addEventListener("pointermove", dragMove);
      window.addEventListener("pointerup", release);
      window.addEventListener("pointercancel", release);
    };
    root.addEventListener("pointermove", track);
    root.addEventListener("pointerleave", leave);
    root.addEventListener("pointerdown", grab);

    const ro = new ResizeObserver(() => {
      place();
      bodies.forEach((b, i) => {
        b.r = sideOf(i) * FROG.radius;
        b.wall = sideOf(i) * FROG.half;
        b.x = Math.min(world.w - b.wall, Math.max(b.wall, b.x));
        if (b.live && b.y - b.r < world.floor) b.y = world.floor + b.r;
      });
      if (reduced && dropped) restInRow(bodies, world);
    });
    ro.observe(stage);
    ro.observe(root);

    // ---- frame loop, paused off screen ----
    let onScreen = false,
      raf = 0,
      last = performance.now(),
      time = 0,
      nextHop = 4;
    const frame = (now: number) => {
      raf = 0;
      if (!onScreen) return;
      const dt = Math.min(0.033, (now - last) / 1000);
      last = now;
      time += dt;
      if (!reduced) {
        const hand = held >= 0 ? { x: hx, y: hy } : null;
        for (let s = 0; s < 3; s++) {
          const hits = stepBodies(bodies, world, dt / 3, hand);
          hits.forEach((h, i) => {
            if (h <= 0) return;
            const r = rigs[i];
            r.sqV -= h * 9;
            const t = performance.now();
            if (h >= 0.12 && t - r.lastThud > 140) {
              r.lastThud = t;
              blip(150 - FROGS[i] * 30, 60, 0.16, 0.5 * h, "triangle");
            }
          });
        }
      }
      const aware = hx > -1000;
      bodies.forEach((b, i) => {
        const el = frogRefs.current[i];
        if (!el) return;
        el.style.visibility = b.live ? "visible" : "hidden";
        if (!b.live) return;
        const r = rigs[i];
        if (!reduced) {
          // brushing past nudges him
          if (held < 0 && aware && Math.hypot(b.x - hx, b.y - hy) < b.r * 1.05) {
            b.vx += hvx * 0.06;
            if (hvy > 0) b.vy += hvy * 0.05;
            b.va -= hvx * 0.0006;
          }
          // stretch while falling, squash on landing
          const target = b.onFloor ? 0 : Math.min(0.14, Math.abs(b.vy) / 6000);
          r.sqV += ((target - r.sq) * 220 - r.sqV * 11) * dt;
          r.sq += r.sqV * dt;
        }
        const side = sideOf(i),
          sy = 1 + r.sq,
          sx = 1 - r.sq * 0.55;
        const width = Math.round(side) + "px";
        if (el.style.width !== width) el.style.width = width;
        // Squash and stretch about his middle, shifted so his seat stays on the floor.
        const left = b.x - side / 2;
        const bottom = b.y - side * FROG.center - (1 - sy) * b.r;
        el.style.transform =
          `translate(${left.toFixed(1)}px,${(-bottom).toFixed(1)}px) ` +
          `rotate(${(-b.a).toFixed(3)}rad) scale(${sx.toFixed(3)},${sy.toFixed(3)})`;
      });
      hvx *= 0.6;
      hvy *= 0.6;
      // Now and then a resting frog hops on its own.
      if (!reduced && time > nextHop) {
        nextHop = time + 3.5 + Math.random() * 3;
        const resting = bodies.filter((b) => b.live && b.onFloor && !b.held);
        const b = resting[Math.floor(Math.random() * resting.length)];
        if (b) {
          b.vy = 650 + Math.random() * 300;
          b.va += (Math.random() - 0.5) * 5;
        }
      }
      raf = requestAnimationFrame(frame);
    };
    const io = new IntersectionObserver(
      ([entry]) => {
        onScreen = entry.isIntersecting;
        if (onScreen) watch();
        if (onScreen && !raf) {
          last = performance.now();
          raf = requestAnimationFrame(frame);
        }
      },
      { threshold: [0, 0.2, 0.4] },
    );
    io.observe(root);

    return () => {
      timers.forEach(clearTimeout);
      moodTimers.forEach(clearTimeout);
      cancelAnimationFrame(raf);
      io.disconnect();
      ro.disconnect();
      window.removeEventListener("scroll", watch);
      window.removeEventListener("resize", watch);
      root.removeEventListener("pointermove", track);
      root.removeEventListener("pointerleave", leave);
      root.removeEventListener("pointerdown", grab);
      window.removeEventListener("pointermove", dragMove);
      window.removeEventListener("pointerup", release);
      window.removeEventListener("pointercancel", release);
      root.classList.remove("fcf-over", "fcf-grab");
      if (audio) void audio.close();
    };
  }, []);

  // ---- the wordmark fills the footer width ----
  React.useEffect(() => {
    const word = wordRef.current,
      root = rootRef.current;
    if (!word || !root) return;
    const fit = () => {
      word.style.fontSize = "100px";
      const natural = word.scrollWidth;
      if (natural > 0) word.style.fontSize = Math.max(40, (100 * root.clientWidth * 0.965) / natural) + "px";
    };
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(root);
    let alive = true;
    document.fonts?.ready
      .then(() => {
        if (alive) fit();
      })
      .catch(() => {});
    return () => {
      alive = false;
      ro.disconnect();
    };
  }, [name]);

  // ---- the arc: eased toward the scroll position, straight once the footer is all in ----
  React.useEffect(() => {
    const word = wordRef.current,
      root = rootRef.current;
    if (!word || !root || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const glyphs = Array.from(word.querySelectorAll<HTMLElement>(".fcf-ch"));
    let bend = 1,
      raf = 0;
    const aim = () => {
      const r = root.getBoundingClientRect();
      return bendFor(r.top, r.height, window.innerHeight);
    };
    const paint = (w: number) => {
      glyphs.forEach((g, i) => {
        const a = arcFor(i, glyphs.length, w);
        g.style.transform =
          w < 1e-3 ? "" : `translate(${a.x.toFixed(4)}em,${a.y.toFixed(4)}em) rotate(${a.deg.toFixed(2)}deg)`;
      });
    };
    const tick = () => {
      raf = 0;
      const goal = aim();
      bend += (goal - bend) * 0.14;
      if (Math.abs(goal - bend) < 1e-3) bend = goal;
      paint(bend);
      if (bend !== goal) raf = requestAnimationFrame(tick);
    };
    const kick = () => {
      if (!raf) raf = requestAnimationFrame(tick);
    };
    bend = aim();
    paint(bend);
    window.addEventListener("scroll", kick, { passive: true });
    window.addEventListener("resize", kick);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("scroll", kick);
      window.removeEventListener("resize", kick);
      glyphs.forEach((g) => (g.style.transform = ""));
    };
  }, [name]);

  return (
    <footer ref={rootRef} className="fcf-root">
      <style>{CSS}</style>
      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <div className="fcf-top">
          <div>
            <p className="fcf-name">{name}</p>
            {tagline && <p className="fcf-tag">{tagline}</p>}
          </div>
          <nav className="fcf-cols" aria-label="Footer">
            {columns.map((col) => (
              <div key={col.title}>
                <p className="fcf-ct">{col.title}</p>
                <ul className="fcf-list">
                  {col.links.map((l) => {
                    const external = /^https?:\/\//.test(l.href);
                    return (
                      <li key={l.label}>
                        <a
                          className="fcf-link"
                          href={l.href}
                          {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}
                        >
                          {l.label}
                        </a>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </nav>
        </div>
        <div ref={bottomRef} className="fcf-bottom">
          <span>
            {note}
            {licenseLabel && licenseHref ? (
              <>
                {" "}
                <a className="fcf-note-link" href={licenseHref} target="_blank" rel="noopener noreferrer">
                  {licenseLabel}
                </a>
              </>
            ) : null}
            {trustLabel && trustHref ? (
              <>
                {" · "}
                <a
                  className="fcf-note-link"
                  href={trustHref}
                  {...(/^https?:\/\//.test(trustHref) ? { target: "_blank", rel: "noopener noreferrer" } : {})}
                >
                  {trustLabel}
                </a>
              </>
            ) : null}
          </span>
          {rightNote && <span>{rightNote}</span>}
        </div>
      </div>
      <div ref={wordRef} className="fcf-word" aria-label={name} role="img">
        {Array.from(name).map((ch, i) => (
          <span key={i} className="fcf-ch" aria-hidden="true">
            {ch}
          </span>
        ))}
      </div>
      <div ref={stageRef} className="fcf-stage" aria-hidden="true">
        {near &&
          FROGS.map((_, i) => (
            <div
              key={i}
              ref={(el) => {
                frogRefs.current[i] = el;
              }}
              className="fcf-frog"
              style={{ transformOrigin: `50% ${(1 - FROG.center) * 100}%` }}
            >
              <React.Suspense fallback={null}>
                <FrogMascot size={600} name="Vulnfrog" followPointer state={moods[i]} />
              </React.Suspense>
            </div>
          ))}
      </div>
      <div ref={hazeRef} className="fcf-haze" aria-hidden="true">
        <i />
        <i />
        <i />
      </div>
      <p className="sr-only">Frogs sit along the bottom of the footer. Drag them around, or click one to make it hop.</p>
    </footer>
  );
}

"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

/** Which illustration a card shows. */
export type BentoArt = "paths" | "risk" | "runtime" | "tripwire" | "audit" | "crypto";

export interface BentoFeature {
  art: BentoArt;
  title: string;
  body: string;
}

interface BentoFeaturesProps {
  id?: string;
  eyebrow?: string;
  heading: string;
  body?: string;
  features: BentoFeature[];
  className?: string;
}

/*
 * Colour carries meaning here, and everything else stays neutral:
 * brand green is Vulnfrog itself or "fine", amber is "look at this soon", red is danger.
 */
const ACCENT = "var(--bf-accent)";
const WARN = "#f59e0b";
const DANGER = "#ef4444";
/** The exploit-risk dial, low to high. */
const RISK_SCALE = ["#3d9a3a", "#93b833", "#f2b41f", "#f07a2a", "#e5484d"];

const tint = (color: string, pct: number, other: string) => `color-mix(in srgb, ${color} ${pct}%, ${other})`;

/**
 * Card widths. Phones: one column. Tablets: two.
 * From lg up, two rows on a 12-column grid: one wide card and two narrow ones, then three equal ones.
 * Only the narrow slots (2nd and 3rd) suit the small illustrations (dial, tripwire).
 */
const SPANS = ["lg:col-span-6", "lg:col-span-3", "lg:col-span-3", "lg:col-span-4", "lg:col-span-4", "lg:col-span-4"];

const STYLES = `
@keyframes bf-halo { 0%, 100% { transform: scale(1); opacity: 1 } 50% { transform: scale(1.09); opacity: .55 } }
@keyframes bf-float { 0%, 100% { transform: translateY(0) } 50% { transform: translateY(-6px) } }
@keyframes bf-dash { from { stroke-dashoffset: 116 } to { stroke-dashoffset: 0 } }
@keyframes bf-breathe { 0%, 100% { transform: scale(1); opacity: 1 } 50% { transform: scale(1.06); opacity: .8 } }
@keyframes bf-sweep {
  0% { transform: translateY(-48px); opacity: 0 }
  14%, 84% { opacity: 1 }
  100% { transform: translateY(156px); opacity: 0 }
}
@keyframes bf-row-glow {
  0%, 34%, 100% { border-color: var(--border) }
  14% { border-color: color-mix(in srgb, var(--bf-row) 50%, var(--border)) }
}
@keyframes bf-swarm {
  0%, 100% { transform: translate(var(--sx), var(--sy)) scale(.82) rotate(var(--sr)); opacity: 0 }
  14% { opacity: 1 }
  45%, 54% { transform: translate(var(--tx), var(--ty)) scale(1.04) rotate(var(--tr)); opacity: 1 }
  62% { transform: translate(var(--tx), var(--ty)) scale(.92) rotate(var(--tr)); opacity: 1 }
  84% { opacity: .85 }
}
@keyframes bf-trip-hit {
  0%, 44%, 78%, 100% { border-color: var(--border); transform: scale(1) }
  52% { border-color: rgba(239, 68, 68, .85); transform: scale(.97) }
  62% { border-color: rgba(239, 68, 68, .65); transform: scale(1) }
}
@keyframes bf-trip-ring {
  0%, 48% { transform: scale(1); opacity: 0 }
  52% { opacity: .7 }
  76%, 100% { transform: scale(1.24, 1.7); opacity: 0 }
}
@keyframes bf-radar-spin { from { transform: rotate(-36.87deg) } to { transform: rotate(323.13deg) } }
@keyframes bf-radar-echo { 0%, 24% { opacity: 0; transform: scale(.6) } 26% { opacity: .9 } 49%, 100% { opacity: 0; transform: scale(2.8) } }
@keyframes bf-radar-lock { 0%, 18%, 100% { opacity: .6; transform: scale(1.16) } 26% { opacity: 1; transform: scale(.86) } 31%, 72% { opacity: 1; transform: scale(1) } }
@keyframes bf-radar-lift { 0%, 25%, 100% { transform: translate3d(0, 0, 0) } 31% { transform: translate3d(0, -3px, 0) } 40%, 76% { transform: translate3d(0, -1px, 0) } }
.bf-radar {
  --bf-r-line: color-mix(in srgb, currentColor 15%, transparent);
  --bf-r-grid: .14;
  --bf-r-tick-s: .24;
  --bf-r-tick-l: .46;
  --bf-r-bezel: linear-gradient(155deg, rgba(255,255,255,.12), transparent 42%, rgba(0,0,0,.06)), var(--card);
  --bf-r-face: radial-gradient(circle at 38% 32%, rgba(61,154,58,.03), rgba(61,154,58,.11)), var(--card);
  --bf-r-beam: conic-gradient(from -80deg, transparent, rgba(61,154,58,.14) 46deg, rgba(61,154,58,.38) 79deg, #3d9a3a 79deg 80deg, transparent 80deg);
  --bf-r-alert-bg: linear-gradient(120deg, rgba(239,68,68,.06), transparent 70%), var(--card);
  --bf-r-alert-bd: color-mix(in srgb, #ef4444 34%, var(--border));
}
@media (prefers-color-scheme: dark) {
  .bf-radar {
    --bf-r-line: rgba(255,255,255,.22);
    --bf-r-grid: .24;
    --bf-r-tick-s: .36;
    --bf-r-tick-l: .68;
    --bf-r-bezel: linear-gradient(155deg, rgba(255,255,255,.09), rgba(255,255,255,.02) 45%, rgba(0,0,0,.22)), color-mix(in srgb, var(--foreground) 5%, var(--card));
    --bf-r-face: radial-gradient(circle at 38% 32%, rgba(74,222,128,.08), rgba(61,154,58,.2)), color-mix(in srgb, #000 38%, var(--card));
    --bf-r-beam: conic-gradient(from -80deg, transparent, rgba(74,222,128,.16) 44deg, rgba(74,222,128,.48) 79deg, #4ade80 79deg 80deg, transparent 80deg);
    --bf-r-alert-bg: linear-gradient(120deg, rgba(239,68,68,.16), rgba(239,68,68,.03) 70%), color-mix(in srgb, var(--foreground) 6%, var(--card));
    --bf-r-alert-bd: rgba(248,113,113,.5);
  }
}
.bf-radar-bezel::before,
.bf-radar-bezel::after {
  content: "";
  position: absolute;
  inset: 4px;
  border-radius: 50%;
  background: repeating-conic-gradient(currentColor 0deg .8deg, transparent .8deg 5deg);
  mask: radial-gradient(closest-side, transparent calc(100% - 3px), #000 calc(100% - 2.5px));
  -webkit-mask: radial-gradient(closest-side, transparent calc(100% - 3px), #000 calc(100% - 2.5px));
  opacity: var(--bf-r-tick-s);
}
.bf-radar-bezel::after {
  background: repeating-conic-gradient(currentColor 0deg 1deg, transparent 1deg 30deg);
  mask: radial-gradient(closest-side, transparent calc(100% - 5px), #000 calc(100% - 4.5px));
  -webkit-mask: radial-gradient(closest-side, transparent calc(100% - 5px), #000 calc(100% - 4.5px));
  opacity: var(--bf-r-tick-l);
}
.bf-folder {
  --bf-f-back: color-mix(in srgb, var(--foreground) 5%, var(--card));
  --bf-f-sheet: var(--background);
  --bf-f-front: var(--card);
  --bf-f-stroke: var(--border);
  --bf-f-stroke-strong: color-mix(in srgb, var(--foreground) 16%, transparent);
}
@media (prefers-color-scheme: dark) {
  .bf-folder {
    --bf-f-back: color-mix(in srgb, var(--foreground) 7%, var(--card));
    --bf-f-sheet: color-mix(in srgb, var(--foreground) 4%, var(--card));
    --bf-f-front: var(--card);
    --bf-f-stroke: rgba(255, 255, 255, .14);
    --bf-f-stroke-strong: rgba(255, 255, 255, .2);
  }
}
/* !important: each inline animation shorthand resets play-state to running, and inline beats this sheet. */
.bf-root:not([data-playing="true"]) [data-bf-anim] { animation-play-state: paused !important; }
.bf-origin { transform-box: fill-box; transform-origin: center; }
@media (prefers-reduced-motion: reduce) {
  .bf-root [data-bf-anim] { animation: none !important; }
  .bf-root [data-bf-enter] { transition: none !important; }
}
`;

function Frog({ className }: { className?: string }) {
  return <img src="/vulnfrog-mark.png" alt="" width={64} height={64} decoding="async" className={cn("object-contain", className)} />;
}

/* ------------------------- Doors left open: signals joining into one finding ------------------------- */

const PATHS: Array<{ chip?: { x: number; y: number; w: number; label: string }; d: string; dot: [number, number] }> = [
  { chip: { x: 16, y: 50, w: 110, label: "Open port 22" }, d: "M126 62H150Q160 62 160 72V84Q160 94 170 94H196", dot: [126, 62] },
  { chip: { x: 304, y: 26, w: 144, label: "Vulnerable container" }, d: "M304 38H298Q290 38 290 46V78Q290 88 280 88H264", dot: [304, 38] },
  { chip: { x: 344, y: 96, w: 100, label: "Exposed DB" }, d: "M344 108H264", dot: [344, 108] },
  { chip: { x: 316, y: 160, w: 130, label: "Unpatched service" }, d: "M316 172H300Q290 172 290 162V138Q290 128 280 128H264", dot: [316, 172] },
  { chip: { x: 12, y: 150, w: 112, label: "Weak firewall" }, d: "M124 162H150Q160 162 160 152V132Q160 122 170 122H196", dot: [124, 162] },
  { d: "M150 20H220Q230 20 230 30V74", dot: [150, 20] },
  { d: "M84 108H196", dot: [84, 108] },
];

function PathsArt() {
  return (
    <div className="absolute inset-0 flex items-center justify-center px-3">
      <svg viewBox="0 0 460 210" className="w-full max-w-[470px] text-foreground">
        {PATHS.map((item, i) => (
          <g key={i}>
            <path d={item.d} fill="none" stroke="currentColor" strokeOpacity=".16" strokeWidth="1.5" strokeLinecap="round" />
            <path
              data-bf-anim
              d={item.d}
              fill="none"
              pathLength={100}
              strokeWidth="2"
              strokeLinecap="round"
              strokeDasharray="11 100"
              style={{
                stroke: ACCENT,
                animation: `bf-dash ${2.6 + (i % 3) * 0.5}s linear ${-i * 0.55}s infinite`,
              }}
            />
            <circle cx={item.dot[0]} cy={item.dot[1]} r="3" className="fill-card" stroke="currentColor" strokeOpacity=".3" strokeWidth="1.5" />
          </g>
        ))}

        {PATHS.map(({ chip }, i) =>
          chip ? (
            <g key={`chip-${i}`}>
              <rect
                x={chip.x + 0.5}
                y={chip.y + 0.5}
                width={chip.w - 1}
                height="23"
                rx="11.5"
                className="fill-card dark:fill-secondary"
                stroke="currentColor"
                strokeOpacity=".22"
              />
              <text
                x={chip.x + chip.w / 2}
                y={chip.y + 12.5}
                textAnchor="middle"
                dominantBaseline="central"
                fontSize="11.5"
                fontWeight="500"
                fill="currentColor"
                fillOpacity=".8"
              >
                {chip.label}
              </text>
            </g>
          ) : null,
        )}

        <rect
          data-bf-anim
          x="184"
          y="62"
          width="92"
          height="92"
          rx="26"
          className="bf-origin"
          style={{ fill: tint(ACCENT, 18, "transparent"), animation: "bf-halo 3.2s ease-in-out infinite" }}
        />
        <rect x="196" y="74" width="68" height="68" rx="19" className="fill-card" />
        <rect x="196.5" y="74.5" width="67" height="67" rx="18.5" fill="none" stroke="currentColor" strokeOpacity=".12" />
        <foreignObject x="196" y="74" width="68" height="68">
          <div className="flex h-full w-full items-center justify-center">
            <Frog className="h-[66%] w-[66%]" />
          </div>
        </foreignObject>
      </svg>
    </div>
  );
}

/* --------------------------- Known bugs: exploit-risk dial (EPSS) --------------------------- */

const GAUGE = { cx: 130, cy: 132, r: 92, segments: 5 };
const GAUGE_SEQUENCE = [0.74, 0.52, 0.88, 0.63];

function gaugePoint(deg: number, r: number) {
  const a = (deg * Math.PI) / 180;
  // Rounded so server and browser print the same path (their trig differs in the last digits).
  const round = (n: number) => Math.round(n * 100) / 100;
  return [round(GAUGE.cx + r * Math.cos(a)), round(GAUGE.cy + r * Math.sin(a))] as const;
}

function RiskArt({ value }: { value: number }) {
  const span = 180 / GAUGE.segments;
  const fade = "linear-gradient(to bottom, #000 62%, transparent 98%)";

  return (
    <div className="absolute inset-0 flex items-center justify-center pt-5">
      <div className="flex w-full justify-center" style={{ maskImage: fade, WebkitMaskImage: fade }}>
        <svg viewBox="0 0 260 150" className="w-[290px] max-w-[94%] text-foreground">
          {RISK_SCALE.map((color, i) => {
            const [x0, y0] = gaugePoint(180 + i * span + 1.2, GAUGE.r);
            const [x1, y1] = gaugePoint(180 + (i + 1) * span - 1.2, GAUGE.r);
            return (
              <path
                key={color}
                d={`M${x0} ${y0} A${GAUGE.r} ${GAUGE.r} 0 0 1 ${x1} ${y1}`}
                fill="none"
                strokeWidth="30"
                style={{ stroke: color, opacity: value * GAUGE.segments > i + 0.15 ? 1 : 0.26, transition: "opacity .7s ease" }}
              />
            );
          })}
          <path
            d={`M${GAUGE.cx - 70} ${GAUGE.cy} A70 70 0 0 1 ${GAUGE.cx + 70} ${GAUGE.cy} Z`}
            className="fill-muted stroke-border"
            strokeWidth="1"
          />
          {Array.from({ length: 13 }, (_, i) => {
            const [x0, y0] = gaugePoint(180 + i * 15, 62);
            const [x1, y1] = gaugePoint(180 + i * 15, i % 3 === 0 ? 54 : 58);
            return (
              <line
                key={i}
                x1={x0}
                y1={y0}
                x2={x1}
                y2={y1}
                stroke="currentColor"
                strokeOpacity={i % 3 === 0 ? 0.42 : 0.22}
                strokeWidth="1.4"
                strokeLinecap="round"
              />
            );
          })}
          <path
            d={`M${GAUGE.cx - 36} ${GAUGE.cy} A36 36 0 0 1 ${GAUGE.cx + 36} ${GAUGE.cy} Z`}
            className="fill-card stroke-border"
            strokeWidth="1"
          />
          <g transform={`translate(${GAUGE.cx} ${GAUGE.cy})`}>
            <g
              style={{
                transform: `rotate(${-90 + value * 180}deg)`,
                transition: "transform 1.25s cubic-bezier(.3,1.5,.5,1)",
                filter: "drop-shadow(0 2px 3px rgba(0,0,0,.28))",
              }}
            >
              <path d="M-4.5 0 L-1 -84 Q0 -87 1 -84 L4.5 0 Z" fill="currentColor" fillOpacity=".88" />
            </g>
            <circle r="9" className="fill-card" stroke="currentColor" strokeOpacity=".8" strokeWidth="3" />
          </g>
        </svg>
      </div>
    </div>
  );
}

/* ------------------------ Attacks in progress: live radar locking onto a threat ------------------------ */

function RuntimeArt() {
  const cycle = "5s";
  return (
    <div
      className="bf-radar absolute inset-0 grid place-items-center overflow-hidden"
      style={{ background: "radial-gradient(ellipse 150px 105px at 39% 55%, rgba(61,154,58,.11), transparent)" }}
    >
      <div className="relative top-[3px] h-[192px] w-[304px] shrink-0 scale-[0.88] sm:scale-100 lg:scale-[0.9] xl:scale-100">
        <div
          className="bf-radar-bezel absolute top-[5px] left-[19px] aspect-square w-[182px] rounded-full"
          style={{
            background: "var(--bf-r-bezel)",
            border: "1px solid var(--bf-r-line)",
            boxShadow: "inset 0 1px rgba(255,255,255,.22), 0 2px 2px rgba(0,0,0,.06), 0 9px 19px -10px rgba(0,0,0,.25)",
          }}
        >
          <div
            className="absolute inset-[11px] overflow-hidden rounded-full"
            style={{
              background: "var(--bf-r-face)",
              boxShadow: "inset 0 0 0 1px var(--bf-r-line), inset 0 2px 6px rgba(0,0,0,.12)",
            }}
          >
            <svg className="absolute inset-0 overflow-visible" width="158" height="158" fill="none" stroke="currentColor" style={{ strokeOpacity: "var(--bf-r-grid)" }}>
              <circle cx="79" cy="79" r="26" />
              <circle cx="79" cy="79" r="52" />
              <path d="M79 0v158M0 79h158" />
              <path d="M23 23l112 112M23 135 135 23" strokeDasharray="1 4" strokeLinecap="round" />
            </svg>
            <div
              data-bf-anim
              className="absolute inset-0"
              style={{
                background: "var(--bf-r-beam)",
                transform: "rotate(53.13deg)",
                animation: `bf-radar-spin ${cycle} linear infinite`,
              }}
            />
            <svg className="absolute inset-0 overflow-visible" width="158" height="158" fill={ACCENT} stroke="var(--card)" strokeWidth="1.5">
              <circle cx="79" cy="79" r="4" />
              <circle cx="31" cy="54" r="3.5" />
              <circle cx="59" cy="105" r="3.5" />
              <circle cx="111" cy="126" r="3" />
              <circle cx="84" cy="41" r="3" fill={WARN} />
            </svg>
          </div>
        </div>

        <svg className="absolute inset-0 overflow-visible" width="304" height="192" fill="none" stroke={DANGER} strokeLinecap="round">
          <path d="M168 63h15q4 0 7 3l24 26" strokeOpacity=".72" strokeWidth="1.35" />
          <path
            data-bf-anim
            strokeWidth="1.8"
            d="M143 58v-3q0-3 3-3h3m10 0h3q3 0 3 3v3m0 10v3q0 3-3 3h-3m-10 0h-3q-3 0-3-3v-3"
            style={{
              transformOrigin: "154px 63px",
              animation: `bf-radar-lock ${cycle} ease-in-out infinite`,
            }}
          />
        </svg>

        <span
          className="absolute top-[57px] left-[148px] aspect-square w-3 rounded-full"
          style={{
            background: DANGER,
            border: "2px solid var(--card)",
            boxShadow: "0 0 0 5px rgba(239,68,68,.24), 0 0 18px 5px rgba(239,68,68,.3)",
          }}
        >
          <i
            data-bf-anim
            className="absolute -inset-1 rounded-full"
            style={{
              border: `1.5px solid ${DANGER}`,
              opacity: 0,
              animation: `bf-radar-echo ${cycle} ease-out infinite`,
            }}
          />
        </span>

        <div
          data-bf-anim
          className="absolute top-[92px] left-[180px] flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-semibold tracking-[-0.015em] whitespace-nowrap"
          style={{
            background: "var(--bf-r-alert-bg)",
            border: "1px solid var(--bf-r-alert-bd)",
            boxShadow: "inset 0 1px rgba(255,255,255,.14), 0 2px 4px rgba(0,0,0,.08), 0 9px 18px -10px rgba(0,0,0,.28), 0 8px 24px -12px rgba(239,68,68,.36)",
            transformOrigin: "0 0",
            animation: `bf-radar-lift ${cycle} ease-out infinite`,
          }}
        >
          <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden>
            <circle cx="7" cy="7" r="7" fill={DANGER} />
            <path d="M7 3.6v4M7 10.2v.1" stroke="#fff" strokeWidth="1.6" strokeLinecap="round" />
          </svg>
          Reverse shell
        </div>
      </div>
    </div>
  );
}

/* ---------------------------- Tripwires: evil bots swarming decoy files ---------------------------- */

const HONEYPOTS = [
  { name: ".env.prod", top: 30, left: 54, delay: "0s" },
  { name: "id_rsa.bak", top: 79, left: 82, delay: "-1.3s" },
  { name: "aws_keys", top: 128, left: 56, delay: "-2.5s" },
];

const SWARM_BOTS = [
  { sx: "-10px", sy: "6px", tx: "32px", ty: "32px", sr: "-16deg", tr: "8deg", delay: "0s" },
  { sx: "244px", sy: "22px", tx: "194px", ty: "76px", sr: "18deg", tr: "-10deg", delay: "-1.3s" },
  { sx: "238px", sy: "152px", tx: "162px", ty: "130px", sr: "-14deg", tr: "10deg", delay: "-2.5s" },
  { sx: "-8px", sy: "118px", tx: "58px", ty: "84px", sr: "14deg", tr: "-8deg", delay: "-0.7s" },
];

function EvilBot({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={className} fill="none" aria-hidden>
      <path d="M12 2.5V5.5" stroke="#ef4444" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="12" cy="2.2" r="1.4" fill="#ef4444" />
      <rect x="4" y="6" width="16" height="13" rx="4" fill="#18181b" stroke="#ef4444" strokeWidth="1.5" />
      <path d="M7.5 10.6 10.6 12.2M16.5 10.6 13.4 12.2" stroke="#f87171" strokeWidth="1.8" strokeLinecap="round" />
      <path d="M8.8 15.6h6.4" stroke="#f87171" strokeWidth="1.4" strokeLinecap="round" strokeDasharray="1.6 1.6" />
    </svg>
  );
}

function TripwireArt() {
  const loop = "3.8s";
  return (
    <div className="absolute inset-0 flex items-center justify-center">
      <span
        data-bf-anim
        className="absolute h-24 w-44 rounded-full blur-2xl"
        style={{ background: tint(DANGER, 24, "transparent"), animation: `bf-breathe ${loop} ease-in-out infinite` }}
      />
      <div className="relative h-[186px] w-[256px] shrink-0 scale-[0.92] sm:scale-100 lg:scale-[0.84] xl:scale-100">
        {HONEYPOTS.map((file) => (
          <div key={file.name} className="absolute" style={{ top: file.top, left: file.left }}>
            <span
              data-bf-anim
              className="pointer-events-none absolute inset-0 rounded-full"
              style={{
                border: `1.5px solid ${DANGER}`,
                animation: `bf-trip-ring ${loop} ease-out ${file.delay} infinite`,
              }}
            />
            <div
              data-bf-anim
              className="relative inline-flex items-center gap-1.5 rounded-full border bg-card px-3.5 py-1.5 font-mono text-[12px] font-medium select-none dark:bg-secondary/90"
              style={{
                boxShadow: `0 8px 18px -10px ${tint(DANGER, 45, "transparent")}`,
                animation: `bf-trip-hit ${loop} ease-in-out ${file.delay} infinite`,
              }}
            >
              <svg viewBox="0 0 20 20" className="size-3.5 text-muted-foreground" fill="none" stroke="currentColor" strokeWidth="1.8">
                <rect x="3.5" y="2.5" width="13" height="15" rx="2.5" />
                <path d="M7 7h6M7 10.5h6M7 14h3.5" strokeLinecap="round" />
              </svg>
              {file.name}
            </div>
          </div>
        ))}

        {SWARM_BOTS.map((bot, i) => (
          <div
            key={i}
            data-bf-anim
            className="pointer-events-none absolute top-0 left-0"
            style={{
              ["--sx" as string]: bot.sx,
              ["--sy" as string]: bot.sy,
              ["--tx" as string]: bot.tx,
              ["--ty" as string]: bot.ty,
              ["--sr" as string]: bot.sr,
              ["--tr" as string]: bot.tr,
              transform: `translate(${bot.tx}, ${bot.ty}) rotate(${bot.tr})`,
              filter: "drop-shadow(0 4px 6px rgba(239,68,68,.32))",
              animation: `bf-swarm ${loop} cubic-bezier(.45,0,.25,1) ${bot.delay} infinite`,
            }}
          >
            <EvilBot className="size-6" />
          </div>
        ))}
      </div>
    </div>
  );
}

/* ----------------------- Audit paperwork: floating artifacts over frosted glass folder ----------------------- */

// Even integer dimensions + integer offsets prevent half-pixel GPU blur on pill text.
const ARTIFACTS = [
  { x: -100, y: -124, w: 56, code: "SBOM", d: 4.6 },
  { x: -68, y: -168, w: 54, code: "NIST", d: 5.4 },
  { x: 0, y: -130, w: 62, code: "OSCAL", d: 5 },
  { x: 6, y: -176, w: 56, code: "CBOM", d: 4.2 },
  { x: 98, y: -124, w: 64, code: "POA&M", d: 5.8 },
  { x: 74, y: -166, w: 54, code: "STIG", d: 4.9 },
];

function AuditArt({ seen }: { seen: boolean }) {
  const fade = "linear-gradient(to bottom, #000 70%, transparent 100%)";
  return (
    <div className="bf-folder absolute inset-0 overflow-hidden">
      <div className="pointer-events-none absolute inset-0" style={{ maskImage: fade, WebkitMaskImage: fade }}>
        <div data-bf-anim className="absolute inset-0" style={{ animation: "bf-breathe 6s ease-in-out infinite", transformOrigin: "50% 100%" }}>
          <span
            className="absolute bottom-0 left-1/2 size-[420px] -translate-x-1/2 translate-y-1/2 rounded-full"
            style={{ background: tint(ACCENT, 12, "transparent") }}
          />
          <span
            className="absolute bottom-0 left-1/2 size-[330px] -translate-x-1/2 translate-y-1/2 rounded-full"
            style={{ background: tint(ACCENT, 18, "transparent") }}
          />
          <span className="absolute bottom-0 left-1/2 size-[236px] -translate-x-1/2 translate-y-1/2 rounded-full bg-card" />
        </div>
      </div>

      <div className="absolute bottom-0 left-1/2 z-10">
        {ARTIFACTS.map((c, i) => (
          <div
            key={c.code}
            data-bf-enter
            className="absolute"
            style={{
              left: c.x - c.w / 2,
              top: c.y - 14,
              width: c.w,
              height: 28,
              opacity: seen ? 1 : 0,
              transform: seen ? "none" : `translate(${Math.round(-c.x * 0.7)}px, ${Math.round(-c.y - 36)}px) scale(.25)`,
              transition: `transform .9s cubic-bezier(.3,1.4,.5,1) ${0.3 + i * 0.08}s, opacity .4s ease ${0.3 + i * 0.08}s`,
            }}
          >
            <div
              data-bf-anim
              className="flex size-full max-w-full items-center justify-center rounded-full border border-foreground/15 bg-background font-mono text-[11px] font-semibold tracking-tight text-foreground whitespace-nowrap dark:border-white/15 dark:bg-muted"
              style={{
                boxShadow: "0 4px 10px -6px rgba(0,0,0,.22)",
                animation: `bf-float ${c.d}s ease-in-out ${-i * 0.7}s infinite`,
              }}
            >
              {c.code}
            </div>
          </div>
        ))}
      </div>

      {/* Flat minimal folder matching the rest of the bento grid, anchored into the bottom edge. */}
      <div className="pointer-events-none absolute bottom-[-22px] left-1/2 z-20 h-[132px] w-[224px] -translate-x-1/2">
        <svg viewBox="0 0 340 202" className="h-full w-full overflow-visible">
          <path
            d="M2 52A20 20 0 0 1 22 32L146 32C168 32 172 2 196 2L318 2A20 20 0 0 1 338 22L338 180A20 20 0 0 1 318 200L22 200A20 20 0 0 1 2 180Z"
            fill="var(--bf-f-back)"
            stroke="var(--bf-f-stroke-strong)"
            strokeWidth="2.2"
          />
          <rect x="34" y="42" width="272" height="118" rx="14" fill="var(--bf-f-sheet)" stroke="var(--bf-f-stroke)" strokeWidth="2" />
          <rect x="52" y="58" width="96" height="7" rx="3.5" fill="currentColor" fillOpacity=".14" />
          <rect x="24" y="56" width="292" height="118" rx="14" fill="var(--bf-f-sheet)" stroke="var(--bf-f-stroke)" strokeWidth="2" />
          <rect x="44" y="72" width="124" height="7" rx="3.5" fill="currentColor" fillOpacity=".12" />
          <path
            d="M2 88A20 20 0 0 1 22 68L118 68C142 68 146 94 170 94L318 94A20 20 0 0 1 338 114L338 180A20 20 0 0 1 318 200L22 200A20 20 0 0 1 2 180Z"
            fill="var(--bf-f-front)"
            stroke="var(--bf-f-stroke-strong)"
            strokeWidth="2.2"
          />
        </svg>
      </div>
    </div>
  );
}

/* --------------------------- Crypto posture: scanning certificates & ciphers --------------------------- */

const CERTS = [
  { host: "web-01", detail: "TLS 1.3 · ML-KEM-768", status: "PQC ready", color: ACCENT, icon: "locked" as const, delay: "0.45s" },
  { host: "web-02", detail: "TLS 1.2 · RSA-2048", status: "9d left", color: WARN, icon: "expiring" as const, delay: "1.25s" },
  { host: "db-02", detail: "TLS 1.0 · CBC-SHA1", status: "Weak cipher", color: DANGER, icon: "unlocked" as const, delay: "2.05s" },
];

function CryptoRowIcon({ kind }: { kind: (typeof CERTS)[number]["icon"] }) {
  if (kind === "expiring") {
    return (
      <svg viewBox="0 0 16 16" className="size-3.5" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="8" cy="8" r="5.5" />
        <path d="M8 5v3.2l2 1.2" />
      </svg>
    );
  }
  if (kind === "unlocked") {
    return (
      <svg viewBox="0 0 16 16" className="size-3.5" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="7.4" width="10" height="6.6" rx="1.8" />
        <path d="M5.5 7.4V4.8a2.5 2.5 0 0 1 4.6-1.3" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 16 16" className="size-3.5" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="7.2" width="10" height="6.8" rx="1.8" />
      <path d="M5.5 7.2V5a2.5 2.5 0 0 1 5 0v2.2" />
    </svg>
  );
}

function CryptoArt({ seen }: { seen: boolean }) {
  return (
    <div className="absolute inset-0 flex items-center justify-center px-4 sm:px-5">
      <div className="relative w-full max-w-[320px] space-y-2 overflow-hidden rounded-xl py-0.5">
        {CERTS.map((c, i) => (
          <div
            key={c.host}
            data-bf-enter
            data-bf-anim
            className="flex items-center gap-2.5 rounded-xl border bg-background/70 px-3 py-2 text-xs dark:bg-background/80"
            style={{
              ["--bf-row" as string]: c.color,
              opacity: seen ? 1 : 0,
              transform: seen ? "none" : "translateX(-12px)",
              transition: `opacity .5s ease ${0.3 + i * 0.12}s, transform .6s cubic-bezier(.2,.7,.2,1) ${0.3 + i * 0.12}s`,
              animation: `bf-row-glow 3.8s ease-in-out ${c.delay} infinite`,
            }}
          >
            <span
              className="flex size-6 shrink-0 items-center justify-center rounded-lg"
              style={{ background: tint(c.color, 16, "transparent"), color: c.color }}
            >
              <CryptoRowIcon kind={c.icon} />
            </span>
            <div className="min-w-0 flex-1 leading-tight">
              <div className="font-mono font-medium">{c.host}</div>
              <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground">{c.detail}</div>
            </div>
            <span
              className="ml-auto shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap"
              style={{ background: tint(c.color, 18, "transparent"), color: tint(c.color, 72, "currentColor") }}
            >
              {c.status}
            </span>
          </div>
        ))}
        <span
          data-bf-anim
          className="pointer-events-none absolute inset-x-0 top-0 h-11"
          style={{
            background: `linear-gradient(180deg, transparent 0%, ${tint(ACCENT, 14, "transparent")} 68%, ${tint(ACCENT, 55, "transparent")} 96%, transparent 100%)`,
            animation: "bf-sweep 3.8s cubic-bezier(.4, 0, .2, 1) infinite",
          }}
        />
      </div>
    </div>
  );
}

/* ---------------------------------------- Section ---------------------------------------- */

export function BentoFeatures({ id, eyebrow, heading, body, features, className }: BentoFeaturesProps) {
  const ref = React.useRef<HTMLElement>(null);
  const [inView, setInView] = React.useState(false);
  const [seen, setSeen] = React.useState(false);
  const [gauge, setGauge] = React.useState(0.12);

  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(
      ([entry]) => {
        setInView(entry.isIntersecting);
        if (entry.isIntersecting) setSeen(true);
      },
      { threshold: 0.12 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  React.useEffect(() => {
    if (!inView) return;
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let i = 0;
    const first = window.setTimeout(() => setGauge((g) => (g < 0.2 ? GAUGE_SEQUENCE[0] : g)), 350);
    if (still) return () => window.clearTimeout(first);
    const timer = window.setInterval(() => {
      i = (i + 1) % GAUGE_SEQUENCE.length;
      setGauge(GAUGE_SEQUENCE[i]);
    }, 2700);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(timer);
    };
  }, [inView]);

  const art: Record<BentoArt, React.ReactNode> = {
    paths: <PathsArt />,
    risk: <RiskArt value={gauge} />,
    runtime: <RuntimeArt />,
    tripwire: <TripwireArt />,
    audit: <AuditArt seen={seen} />,
    crypto: <CryptoArt seen={seen} />,
  };

  return (
    <section
      ref={ref}
      id={id}
      data-playing={inView}
      className={cn("bf-root relative mx-auto w-full max-w-6xl px-4 py-14 sm:px-6 sm:py-20 xl:max-w-7xl 2xl:max-w-[1440px]", className)}
      style={{ ["--bf-accent" as string]: "var(--brand)" }}
    >
      <style>{STYLES}</style>

      {/* data-reveal: plays in as it scrolls into view (inline reveal script in src/pages/index.astro). */}
      <div className="mx-auto max-w-2xl text-center">
        {eyebrow && <p data-reveal className="text-sm font-medium text-brand">{eyebrow}</p>}
        <h2 data-reveal className={cn("text-3xl font-semibold tracking-tight text-balance sm:text-4xl", eyebrow && "mt-2")}>{heading}</h2>
        {body && <p data-reveal className="mt-4 text-lg text-pretty text-muted-foreground">{body}</p>}
      </div>

      <ul className="mt-10 grid grid-cols-1 gap-3.5 sm:mt-12 md:grid-cols-2 md:gap-4 lg:grid-cols-12 2xl:gap-5">
        {features.map((f, i) => (
          <li
            key={f.title}
            data-reveal
            className={cn(
              "relative flex flex-col overflow-hidden rounded-[1.75rem] border bg-card text-card-foreground",
              "shadow-[0_1px_2px_rgba(0,0,0,.04),0_12px_28px_-18px_rgba(0,0,0,.18)] hover:shadow-[0_1px_2px_rgba(0,0,0,.05),0_22px_44px_-20px_rgba(0,0,0,.28)] dark:shadow-[0_1px_2px_rgba(0,0,0,.25),0_14px_32px_-16px_rgba(0,0,0,.65)] dark:hover:border-white/15 transition-[box-shadow,border-color]",
              SPANS[i] ?? "lg:col-span-4",
            )}
          >
            <span
              aria-hidden
              className="pointer-events-none absolute inset-0 rounded-[inherit] ring-1 ring-white/[0.05] ring-inset"
              style={{ background: "linear-gradient(180deg, rgba(255,255,255,.045), transparent 34%)" }}
            />
            <div aria-hidden className="relative h-[210px] w-full overflow-hidden 2xl:h-[236px]">
              {art[f.art]}
            </div>
            <div className="relative flex flex-1 flex-col px-5 pt-1 pb-5 sm:px-6 sm:pb-6">
              <h3 className="text-[17px] leading-snug font-semibold tracking-[-0.01em]">{f.title}</h3>
              <p className="mt-1.5 flex-1 text-sm leading-relaxed text-pretty text-muted-foreground">{f.body}</p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

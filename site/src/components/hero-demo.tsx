"use client";

import * as React from "react";

import { HoverBorderGradient } from "@/components/ui/hover-border-gradient";
import { PromptBar } from "@/components/ui/prompt-bar";
import { useReducedMotion } from "@/lib/use-media-query";
import { cn } from "@/lib/utils";

type Segment = { text: string; style?: "bold" | "code" };
type AnswerBlock =
  | { kind: "p"; segments: Segment[] }
  | { kind: "li"; segments: Segment[] };

export interface DemoScene {
  id: string;
  question: string;
  tools: string[];
  blocks: AnswerBlock[];
}

// Demo fleet: host names are made up; CVE-2025-32463 and Ubuntu 24.04 version facts are real.
export const HERO_SCENE: DemoScene = {
  id: "hero-cve",
  question: "Are we vulnerable to CVE-2025-32463?",
  tools: ["assess_cve", "search_inventory", "get_attack_paths"],
  blocks: [
    {
      kind: "p",
      segments: [
        { text: "Yes, " },
        { text: "2 of 14 hosts are affected", style: "bold" },
        { text: " by " },
        { text: "CVE-2025-32463", style: "bold" },
        { text: " (Sudo " },
        { text: "--chroot", style: "code" },
        { text: " local privilege escalation, CVSS 9.3, KEV)." },
      ],
    },
    { kind: "p", segments: [{ text: "Here's what Vulnfrog shows:" }] },
    {
      kind: "li",
      segments: [
        { text: "Affected hosts: ", style: "bold" },
        { text: "web-01", style: "code" },
        { text: " and " },
        { text: "web-03", style: "code" },
        { text: " (Ubuntu 24.04) run " },
        { text: "sudo 1.9.15p5-3ubuntu5", style: "code" },
        { text: ", missing the backported fix (" },
        { text: "1.9.15p5-3ubuntu5.24.04.1", style: "code" },
        { text: "). The other 12 hosts are patched." },
      ],
    },
    {
      kind: "li",
      segments: [
        { text: "Exposure: ", style: "bold" },
        { text: "both hosts have public SSH open with an attack path from " },
        { text: "deploy", style: "code" },
        { text: " to " },
        { text: "root", style: "code" },
        { text: "." },
      ],
    },
    {
      kind: "li",
      segments: [
        { text: "Fix: ", style: "bold" },
        { text: "run " },
        { text: "sudo apt update && sudo apt install --only-upgrade sudo", style: "code" },
        { text: " on both hosts." },
      ],
    },
  ],
};

export const FLEET_SCENES: DemoScene[] = [
  {
    id: "internet-exposure",
    question: "Which servers are open to the internet?",
    tools: ["get_attack_surface"],
    blocks: [
      {
        kind: "p",
        segments: [
          { text: "3 of 14 hosts", style: "bold" },
          { text: " have public listening ports." },
        ],
      },
      { kind: "p", segments: [{ text: "Here's what Vulnfrog shows:" }] },
      {
        kind: "li",
        segments: [
          { text: "Expected exposure: ", style: "bold" },
          { text: "web-01", style: "code" },
          { text: " and " },
          { text: "web-03", style: "code" },
          { text: " expose " },
          { text: "22/tcp", style: "code" },
          { text: " (SSH) and " },
          { text: "443/tcp", style: "code" },
          { text: " (HTTPS) behind UFW default-deny." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Unintended exposure: ", style: "bold" },
          { text: "db-02", style: "code" },
          { text: " has Postgres (" },
          { text: "5432/tcp", style: "code" },
          { text: ") open to " },
          { text: "0.0.0.0/0", style: "code" },
          { text: " with no source allowlist." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Fix: ", style: "bold" },
          { text: "restrict " },
          { text: "5432/tcp", style: "code" },
          { text: " on " },
          { text: "db-02", style: "code" },
          { text: " to your app subnet (" },
          { text: "sudo ufw delete allow 5432/tcp", style: "code" },
          { text: ")." },
        ],
      },
    ],
  },
  {
    id: "expiring-certs",
    question: "Are any certificates expiring this month?",
    tools: ["get_crypto_posture"],
    blocks: [
      {
        kind: "p",
        segments: [
          { text: "Yes, " },
          { text: "2 TLS certificates", style: "bold" },
          { text: " expire within 30 days across 14 hosts." },
        ],
      },
      { kind: "p", segments: [{ text: "Here's what Vulnfrog shows:" }] },
      {
        kind: "li",
        segments: [
          { text: "Expiring soon: ", style: "bold" },
          { text: "api.prod.internal", style: "code" },
          { text: " on " },
          { text: "web-01", style: "code" },
          { text: " expires in " },
          { text: "9 days", style: "bold" },
          { text: " (RSA-2048, manual renewal)." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Staging: ", style: "bold" },
          { text: "staging.vulnfrog.internal", style: "code" },
          { text: " on " },
          { text: "edge-02", style: "code" },
          { text: " expires in " },
          { text: "21 days", style: "bold" },
          { text: "; TLS 1.3 and PQC (" },
          { text: "X25519MLKEM768", style: "code" },
          { text: ") are active everywhere else." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Fix: ", style: "bold" },
          { text: "renew " },
          { text: "api.prod.internal", style: "code" },
          { text: " via " },
          { text: "certbot renew", style: "code" },
          { text: " or switch " },
          { text: "web-01", style: "code" },
          { text: " to automated ACME." },
        ],
      },
    ],
  },
  {
    id: "host-drift",
    question: "What changed on web-01 since Tuesday?",
    tools: ["get_host_drift", "get_fim_status"],
    blocks: [
      {
        kind: "p",
        segments: [
          { text: "Vulnfrog recorded " },
          { text: "3 configuration and file changes", style: "bold" },
          { text: " on " },
          { text: "web-01", style: "code" },
          { text: " since Tuesday." },
        ],
      },
      { kind: "p", segments: [{ text: "Here's what changed:" }] },
      {
        kind: "li",
        segments: [
          { text: "FIM alert: ", style: "bold" },
          { text: "/etc/ssh/sshd_config", style: "code" },
          { text: " SHA-256 changed (" },
          { text: "PermitRootLogin", style: "code" },
          { text: " switched from " },
          { text: "no", style: "code" },
          { text: " to " },
          { text: "prohibit-password", style: "code" },
          { text: ")." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Packages and ports: ", style: "bold" },
          { text: "nginx", style: "code" },
          { text: " upgraded to " },
          { text: "1.24.0-2ubuntu7.3", style: "code" },
          { text: "; new loopback listener on " },
          { text: "9100/tcp", style: "code" },
          { text: " (" },
          { text: "node_exporter", style: "code" },
          { text: ")." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "Next step: ", style: "bold" },
          { text: "verify the " },
          { text: "sshd_config", style: "code" },
          { text: " edit and restore " },
          { text: "PermitRootLogin no", style: "code" },
          { text: " if unapproved." },
        ],
      },
    ],
  },
  {
    id: "nist-gaps",
    question: "Show our NIST 800-53 gaps.",
    tools: ["get_compliance_summary"],
    blocks: [
      {
        kind: "p",
        segments: [
          { text: "Fleet compliance readiness is " },
          { text: "82%", style: "bold" },
          { text: " across 14 observed hosts (" },
          { text: "3 open control gaps", style: "bold" },
          { text: ")." },
        ],
      },
      { kind: "p", segments: [{ text: "Top gaps from Vulnfrog:" }] },
      {
        kind: "li",
        segments: [
          { text: "SC-7 (Boundary Protection): ", style: "bold" },
          { text: "db-02", style: "code" },
          { text: " exposes " },
          { text: "5432/tcp", style: "code" },
          { text: " publicly without a source allowlist." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "SI-2 (Flaw Remediation): ", style: "bold" },
          { text: "web-01", style: "code" },
          { text: " and " },
          { text: "web-03", style: "code" },
          { text: " have an overdue CISA KEV finding (" },
          { text: "CVE-2025-32463", style: "code" },
          { text: ")." },
        ],
      },
      {
        kind: "li",
        segments: [
          { text: "AU-9 (Audit Protection): ", style: "bold" },
          { text: "edge-02", style: "code" },
          { text: " does not have security log shipping enabled yet." },
        ],
      },
    ],
  },
];

const DESCRIPTION =
  'Demo: an engineer asks their AI agent security questions about their fleet, including CVE-2025-32463, exposed internet ports, expiring TLS certificates, host drift, and NIST 800-53 compliance gaps.';

const MS = {
  start: 280,
  perKey: 32,
  beforeSend: 380,
  beforeThink: 260,
  beforeTool: 380,
  perTool: 340,
  think: 1650,
  beforeAnswer: 480,
  perChar: 9,
};

const charsCache = new WeakMap<DemoScene, number>();
const timingsCache = new WeakMap<DemoScene, { sent: number; think: number; answer: number; done: number }>();

function totalChars(scene: DemoScene) {
  let cached = charsCache.get(scene);
  if (cached === undefined) {
    cached = scene.blocks.reduce(
      (sum, block) => sum + block.segments.reduce((s, seg) => s + seg.text.length, 0),
      0,
    );
    charsCache.set(scene, cached);
  }
  return cached;
}

function sceneTimings(scene: DemoScene) {
  let cached = timingsCache.get(scene);
  if (cached === undefined) {
    const sent = MS.start + scene.question.length * MS.perKey + MS.beforeSend;
    const think = sent + MS.beforeThink;
    const answer = think + MS.think + MS.beforeAnswer;
    const done = answer + totalChars(scene) * MS.perChar;
    cached = { sent, think, answer, done };
    timingsCache.set(scene, cached);
  }
  return cached;
}

function getSceneMetrics(scene: DemoScene) {
  return sceneTimings(scene);
}

function visualSignature(scene: DemoScene, timing: { sent: number; think: number; answer: number; done: number }, time: number) {
  const promptKeys = time < timing.sent ? Math.max(0, Math.floor((time - MS.start) / MS.perKey)) : -1;
  const sent = time >= timing.sent;
  const thinking = time >= timing.think && time < timing.answer;
  const toolCount = scene.tools.filter((_, k) => time >= timing.think + MS.beforeTool + k * MS.perTool).length;
  const chars = time < timing.answer ? 0 : Math.min(totalChars(scene), Math.floor((time - timing.answer) / MS.perChar));
  const done = time >= timing.done;
  return `${promptKeys}|${sent ? 1 : 0}|${thinking ? 1 : 0}|${toolCount}|${chars}|${done ? 1 : 0}`;
}

function renderSegments(segments: Segment[], limit: number, showCursor: boolean) {
  let remaining = limit;
  const nodes: React.ReactNode[] = [];
  for (let i = 0; i < segments.length && remaining > 0; i++) {
    const seg = segments[i];
    const slice = seg.text.slice(0, remaining);
    remaining -= slice.length;
    if (seg.style === "bold") {
      nodes.push(
        <strong key={i} className="font-semibold text-foreground">
          {slice}
        </strong>,
      );
    } else if (seg.style === "code") {
      nodes.push(
        <code key={i} className="rounded border border-border/60 bg-muted px-1 py-0.5 font-mono text-[0.86em] text-foreground [overflow-wrap:anywhere] dark:border-white/10 dark:bg-white/[0.08]">
          {slice}
        </code>,
      );
    } else {
      nodes.push(<React.Fragment key={i}>{slice}</React.Fragment>);
    }
  }
  if (showCursor) {
    nodes.push(<span key="cursor" className="ms-0.5 inline-block h-4 w-1.5 translate-y-0.5 animate-pulse bg-brand" />);
  }
  return nodes;
}

function StreamedAnswer({ blocks, chars, typing }: { blocks: AnswerBlock[]; chars: number; typing: boolean }) {
  if (chars <= 0) return null;

  let offset = 0;
  const rendered: Array<{ kind: AnswerBlock["kind"]; key: number; content: React.ReactNode }> = [];
  for (let i = 0; i < blocks.length; i++) {
    const block = blocks[i];
    const len = block.segments.reduce((s, seg) => s + seg.text.length, 0);
    if (chars <= offset) break;
    const take = Math.min(len, chars - offset);
    const isLastVisible = chars <= offset + len;
    rendered.push({
      kind: block.kind,
      key: i,
      content: renderSegments(block.segments, take, typing && isLastVisible),
    });
    offset += len;
  }

  const paragraphs = rendered.filter((r) => r.kind === "p");
  const listItems = rendered.filter((r) => r.kind === "li");

  return (
    <div className="mt-3 min-w-0 space-y-2.5 text-[14px] leading-relaxed text-foreground/90 break-words sm:text-[15px]">
      {paragraphs.map((p) => (
        <p key={p.key}>{p.content}</p>
      ))}
      {listItems.length > 0 && (
        <ul className="list-disc space-y-1.5 pl-5 marker:text-muted-foreground">
          {listItems.map((li) => (
            <li key={li.key}>{li.content}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

const CHIPS = ["Vulnfrog MCP"];

interface PlaybackState {
  scene: DemoScene;
  prevScene: DemoScene | null;
  time: number;
}

export const ChatDemo = React.memo(function ChatDemo({
  active = true,
  scene = HERO_SCENE,
  initialPrevScene = null,
  instant = false,
  onSceneDone,
}: {
  active?: boolean;
  scene?: DemoScene;
  initialPrevScene?: DemoScene | null;
  instant?: boolean;
  onSceneDone?: (sceneId: string) => void;
}) {
  const reduced = useReducedMotion();
  const [state, setState] = React.useState<PlaybackState>(() => ({
    scene,
    prevScene: instant ? null : initialPrevScene,
    time: instant ? getSceneMetrics(scene).done : 0,
  }));
  const [onScreen, setOnScreen] = React.useState(true);
  const stage = React.useRef<HTMLDivElement>(null);
  const notifiedRef = React.useRef<string | null>(null);
  const timeRef = React.useRef({ sceneId: state.scene.id, time: state.time });

  const timing = sceneTimings(state.scene);

  if (state.scene.id !== scene.id) {
    const prevHadScreen = state.time >= timing.sent;
    const candidatePrev = prevHadScreen ? state.scene : state.prevScene;
    const nextPrev = candidatePrev?.id === scene.id ? null : candidatePrev;
    setState({
      scene,
      prevScene: instant ? null : nextPrev,
      time: instant ? sceneTimings(scene).done : 0,
    });
  } else if (instant && state.time < timing.done) {
    setState({ scene, prevScene: null, time: timing.done });
  }

  React.useEffect(() => {
    if (timeRef.current.sceneId !== state.scene.id || state.time > timeRef.current.time) {
      timeRef.current = { sceneId: state.scene.id, time: state.time };
    }
  }, [state.scene.id, state.time]);

  React.useEffect(() => {
    const el = stage.current;
    if (!el) return;
    const observer = new IntersectionObserver(([entry]) => setOnScreen(entry.isIntersecting));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const done = reduced || state.time >= timing.done;

  React.useEffect(() => {
    if (!active || !onScreen || done) return;
    const sceneTiming = sceneTimings(scene);
    const maxTime = sceneTiming.done;
    let time = timeRef.current.sceneId === scene.id ? Math.min(timeRef.current.time, maxTime) : 0;
    let last = performance.now();
    let lastSig = visualSignature(scene, sceneTiming, time);
    let raf = 0;
    const tick = (now: number) => {
      const step = Math.min(now - last, 1000);
      last = now;
      time = Math.min(time + step, maxTime);
      timeRef.current = { sceneId: scene.id, time };
      const sig = visualSignature(scene, sceneTiming, time);
      if (sig !== lastSig) {
        lastSig = sig;
        setState((prev) => (prev.scene.id === scene.id ? { ...prev, time } : prev));
      }
      if (time < maxTime) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [active, onScreen, done, scene]);

  React.useEffect(() => {
    if (!done || !active) return;
    if (notifiedRef.current === state.scene.id) return;
    notifiedRef.current = state.scene.id;
    onSceneDone?.(state.scene.id);
  }, [done, active, state.scene.id, onSceneDone]);

  React.useEffect(() => {
    if (!done) {
      notifiedRef.current = null;
    }
  }, [done, state.scene.id]);

  const effectiveTime = reduced ? timing.done : state.time;
  const typingPrompt = effectiveTime < timing.sent;
  const promptKeys = Math.max(0, Math.floor((effectiveTime - MS.start) / MS.perKey));
  const promptValue = typingPrompt ? state.scene.question.slice(0, promptKeys) : "";

  // Keep the previous completed screen visible while the next prompt types, then clear on Enter.
  const showingPrevious = typingPrompt && state.prevScene !== null;
  const screenScene = showingPrevious ? state.prevScene! : state.scene;
  const screenSent = showingPrevious ? true : effectiveTime >= timing.sent;
  const screenThinking = showingPrevious ? false : effectiveTime >= timing.think && effectiveTime < timing.answer;
  const screenTools = showingPrevious
    ? screenScene.tools
    : screenScene.tools.filter((_, k) => effectiveTime >= timing.think + MS.beforeTool + k * MS.perTool);
  const screenChars = showingPrevious
    ? totalChars(screenScene)
    : effectiveTime < timing.answer
      ? 0
      : Math.min(totalChars(screenScene), Math.floor((effectiveTime - timing.answer) / MS.perChar));
  const screenTyping = showingPrevious ? false : effectiveTime >= timing.answer && effectiveTime < timing.done;

  const enter = "animate-in fade-in slide-in-from-bottom-1 duration-300 motion-reduce:animate-none";

  return (
    <>
      <p className="sr-only">{DESCRIPTION}</p>
      <div className="flex items-center gap-2 border-b px-3.5 py-2.5 text-xs text-muted-foreground sm:px-4">
        <span className="flex gap-1.5" aria-hidden>
          <span className="size-2.5 rounded-full bg-[#ff5f57]" />
          <span className="size-2.5 rounded-full bg-[#febc2e]" />
          <span className="size-2.5 rounded-full bg-[#28c840]" />
        </span>
        <span className="ms-2 flex min-w-0 items-center gap-1.5">
          <span className="size-1.5 shrink-0 rounded-full bg-brand" aria-hidden />
          <span className="truncate">Your agent, connected to Vulnfrog MCP</span>
        </span>
      </div>

      <div
        ref={stage}
        aria-hidden
        style={{ contain: "layout style" }}
        className="min-h-[340px] px-4 py-5 sm:min-h-[380px] sm:px-7 sm:py-6"
      >
        <div className="flex min-h-11 justify-end">
          {screenSent && (
            <p
              key={screenScene.id}
              className={cn(
                "max-w-[90%] rounded-2xl rounded-br-md border border-transparent bg-muted px-3.5 py-2 text-[14.5px] break-words sm:max-w-[85%] sm:px-4 sm:py-2.5 sm:text-base dark:border-white/10",
                enter,
              )}
            >
              {screenScene.question}
            </p>
          )}
        </div>

        <div className="mt-4 flex min-h-6 flex-wrap items-center gap-1.5">
          {screenTools.map((tool) => (
            <span
              key={`${screenScene.id}-${tool}`}
              className={cn(
                "max-w-full rounded-md border border-brand/30 break-all bg-brand/10 px-2.5 py-0.5 font-mono text-xs text-brand dark:border-brand/40 dark:bg-brand/15 dark:text-[#6bd968]",
                enter,
              )}
            >
              {tool}
            </span>
          ))}
          {screenThinking && <span className="animate-pulse text-sm text-muted-foreground motion-reduce:animate-none">Thinking…</span>}
        </div>

        <StreamedAnswer blocks={screenScene.blocks} chars={screenChars} typing={screenTyping} />
      </div>

      <div inert className="border-t p-3 sm:p-4">
        <PromptBar value={promptValue} placeholder="Ask about your servers…" chips={CHIPS} maxRows={3} />
      </div>
    </>
  );
});

export function HeroDemo() {
  return (
    <HoverBorderGradient
      as="div"
      containerClassName="w-full rounded-2xl shadow-xl shadow-black/5 dark:shadow-black/40"
      className="w-full overflow-hidden px-0 py-0 text-left dark:bg-[#111214]"
    >
      <ChatDemo scene={HERO_SCENE} />
    </HoverBorderGradient>
  );
}

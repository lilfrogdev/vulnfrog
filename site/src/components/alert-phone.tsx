"use client";

import * as React from "react";
import {
  Bell, Bookmark, ChevronLeft, Hash, Headphones, House,
  MessagesSquare, Mic, Plus, Wifi,
} from "lucide-react";

import { HoverBorderGradient } from "@/components/ui/hover-border-gradient";
import { useReducedMotion } from "@/lib/use-media-query";

export const PHONE = { width: 320, height: 560 };

type PhoneStage = "hermes-typing" | "report" | "reacted" | "maya-typing" | "done";
const NEXT_STAGE: Partial<Record<PhoneStage, { next: PhoneStage; delay: number }>> = {
  "hermes-typing": { next: "report", delay: 800 },
  report: { next: "reacted", delay: 500 },
  reacted: { next: "maya-typing", delay: 450 },
  "maya-typing": { next: "done", delay: 1050 },
};
const secondary = "text-[#616061] dark:text-[#ababad]";
const panel = "bg-[#f8f8f8] dark:bg-[#222529]";
const border = "border-black/12 dark:border-white/15";
const blue = "text-[#1264a3] dark:text-[#36c5f0]";

const StatusBar = React.memo(function StatusBar() {
  return (
    <div className="relative z-10 flex h-[38px] shrink-0 items-center justify-between pr-5 pl-7 text-[13px] font-semibold">
      9:41
      <div className="absolute left-1/2 flex h-[23px] w-[82px] -translate-x-1/2 items-center justify-end rounded-full bg-black pr-2 dark:ring-1 dark:ring-white/10">
        <span className="size-2 rounded-full bg-[#111424] ring-1 ring-white/5" />
      </div>
      <div className="flex items-center gap-1">
        <svg viewBox="0 0 17 12" width="16" fill="currentColor">
          {[4, 6, 9, 12].map((height, i) => (
            <rect key={height} x={i * 4.5} y={12 - height} width="3" height={height} rx="1" />
          ))}
        </svg>
        <Wifi size={15} strokeWidth={3} />
        <svg viewBox="0 0 27 13" width="22" fill="currentColor">
          <rect x=".5" y=".5" width="23" height="12" rx="3.5" fill="none" stroke="currentColor" opacity=".4" />
          <rect x="2" y="2" width="19" height="9" rx="2" />
          <path d="M25 4.5v4a2.1 2.1 0 0 0 0-4" opacity=".5" />
        </svg>
      </div>
    </div>
  );
});

function HermesReport({ showEmoji, showMaya, still }: { showEmoji: boolean; showMaya: boolean; still: boolean }) {
  return (
    <div className="space-y-3 px-[3.5cqw] text-[4.1cqw] leading-[1.32]">
      <div className={still ? "flex gap-2" : "animate-phone-msg flex gap-2"}>
        <div className="mt-0.5 size-8 shrink-0 overflow-hidden rounded-[8px] ring-1 ring-black/10 dark:ring-white/15">
          <img src="/hermes-mark.svg" width="32" height="32" alt="" className="dark:hidden" />
          <img src="/hermes-mark-dark.svg" width="32" height="32" alt="" className="hidden dark:block" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="mb-1 flex items-center gap-1.5">
            <strong className="text-[14.5px]">Hermes</strong>
            <span className={`rounded-[3px] bg-black/6 px-1 text-[9px] leading-[14px] font-semibold dark:bg-white/10 ${secondary}`}>
              APP
            </span>
            <span className={`text-[11px] ${secondary}`}>9:41 AM</span>
          </div>
          <p>
            <strong>1. What fired:</strong> Reverse shell on web-01 (<span className={blue}>fnd_91c2e</span>).{" "}
            <code className={`rounded border px-0.5 text-[0.9em] text-[#b91c49] dark:text-[#ff8cac] ${panel} ${border}`}>
              www-data
            </code>{" "}
            spawned bash to 198.51.100.42:4444.
          </p>
          <p className="mt-1.5">
            <strong>2. Verdict: true positive.</strong> eBPF saw pid 18422 read{" "}
            <code className={`rounded border px-0.5 text-[0.9em] text-[#b91c49] dark:text-[#ff8cac] ${panel} ${border}`}>
              /etc/shadow
            </code>{" "}
            4s later; no deploy or SSH login matches.
          </p>
          <p className="mt-1.5 font-bold">3. Contained (auto-fix applied):</p>
          <pre className={`mt-1 rounded-md border p-1.5 font-mono text-[3.4cqw] leading-[1.4] break-words whitespace-pre-wrap ${panel} ${border}`}>
            {"$ ufw deny out to 198.51.100.42\n$ kill -9 18422\n"}
            <span className="text-[#1f8a4c] dark:text-[#4ade80]">✓ egress blocked, shell exited</span>
          </pre>
          <p className={`mt-1.5 border-l-[3px] pl-1.5 text-[3.4cqw] ${border} ${secondary}`}>
            Woken by Vulnfrog
          </p>
          {showEmoji && (
            <div className={still ? "mt-1.5 flex items-center gap-1.5 text-[3.5cqw]" : "animate-phone-msg mt-1.5 flex items-center gap-1.5 text-[3.5cqw]"}>
              <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-medium dark:border-white/18 ${panel} ${border}`}>
                🎉 1
              </span>
            </div>
          )}
        </div>
      </div>
      {showMaya && (
        <div className={still ? "flex gap-2" : "animate-phone-msg flex gap-2"}>
          <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-[8px] bg-[#2e7d32] text-[12px] font-bold text-white">
            M
          </div>
          <div className="min-w-0 flex-1">
            <div className="mb-0.5 flex items-center gap-1.5">
              <strong className="text-[14.5px]">Maya</strong>
              <span className={`text-[11px] ${secondary}`}>9:42 AM</span>
            </div>
            <p>Thanks Hermes, rotating the deploy keys now.</p>
          </div>
        </div>
      )}
    </div>
  );
}

const tabs = [
  ["Home", House],
  ["DMs", MessagesSquare],
  ["Activity", Bell],
  ["Later", Bookmark],
] as const;

function Channel({ stage, still }: { stage: PhoneStage; still: boolean }) {
  const typingAuthor = stage === "hermes-typing" ? "Hermes" : stage === "maya-typing" ? "Maya" : null;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className={`flex items-center gap-2 border-b pt-0.5 pr-4 pb-2 pl-2 ${border}`}>
        <ChevronLeft className="shrink-0" size={22} />
        <div className="min-w-0">
          <div className="flex items-center gap-0.5 text-[16px] leading-5 font-bold">
            <Hash size={16} strokeWidth={2.5} />
            <span className="truncate">security-alerts</span>
          </div>
          <p className={`text-[11px] leading-[14px] ${secondary}`}>14 members</p>
        </div>
        <Headphones className="ml-auto shrink-0" size={19} />
      </div>
      <div className="flex h-8 shrink-0 items-center gap-2.5 text-[12px] font-bold">
        <span className={`flex-1 border-t ${border}`} />Today<span className={`flex-1 border-t ${border}`} />
      </div>
      <div className="min-h-0 flex-1 overflow-hidden">
        {stage !== "hermes-typing" && (
          <HermesReport
            showEmoji={stage === "reacted" || stage === "maya-typing" || stage === "done"}
            showMaya={stage === "done"}
            still={still}
          />
        )}
      </div>
      {typingAuthor && (
        <p key={typingAuthor} className={still ? `mb-2 ml-4 text-[12px] ${secondary}` : `animate-phone-msg mb-2 ml-4 text-[12px] ${secondary}`}>
          <strong>{typingAuthor}</strong> is typing...
        </p>
      )}
      <div className={`mx-2.5 mb-2 flex items-center gap-2 rounded-[18px] border py-1.5 pr-3 pl-1.5 text-[13px] ${secondary} ${border}`}>
        <Plus className="size-[22px] shrink-0 rounded-full bg-black/6 p-0.5 dark:bg-white/10" />
        <span className="truncate">Message #security-alerts</span>
        <Mic className="ml-auto shrink-0" size={17} />
      </div>
      <div className={`flex justify-around border-t pt-1.5 text-[10px] font-medium ${panel} ${border}`}>
        {tabs.map(([name, Icon]) => (
          <div key={name} className={`flex w-1/4 flex-col items-center gap-0.5 ${name === "Home" ? "font-bold" : secondary}`}>
            <Icon size={19} fill={name === "Home" ? "currentColor" : "none"} />
            {name}
          </div>
        ))}
      </div>
    </div>
  );
}

export const PhoneBody = React.memo(function PhoneBody({ play }: { play: boolean }) {
  const still = useReducedMotion();
  const [stage, setStage] = React.useState<PhoneStage>("hermes-typing");
  const activeStage: PhoneStage = still ? "done" : stage;

  React.useEffect(() => {
    if (still) return;
    if (!play) {
      if (stage === "hermes-typing") return;
      const resetTimer = window.setTimeout(() => setStage("hermes-typing"), 220);
      return () => window.clearTimeout(resetTimer);
    }
    const transition = NEXT_STAGE[stage];
    if (!transition) return;
    const timer = window.setTimeout(() => setStage(transition.next), transition.delay);
    return () => window.clearTimeout(timer);
  }, [play, still, stage]);

  return (
    <div
      role="img"
      aria-label="Slack #security-alerts channel. Vulnfrog woke Hermes with 15 minutes of read-only MCP access and a custom responder prompt. Hermes confirmed a reverse shell from www-data on web-01 followed by a /etc/shadow read, blocked outbound C2 traffic, and killed pid 18422."
      className="w-full rounded-[inherit] bg-[#101012] p-[6px] text-left shadow-[inset_0_0_0_2px_#55565a]"
      style={{ maxWidth: PHONE.width, height: PHONE.height, fontFamily: "-apple-system, BlinkMacSystemFont, system-ui, sans-serif" }}
    >
      <div
        className="relative flex h-full flex-col overflow-hidden rounded-[38px] bg-white text-[#1d1c1d] [container-type:inline-size] dark:bg-[#1a1d21] dark:text-[#d1d2d3]"
        style={{ contain: "layout style paint" }}
      >
        <StatusBar />
        <Channel stage={activeStage} still={still} />
        <div className={`relative mt-auto flex h-4 shrink-0 items-center justify-center ${panel}`}>
          <div className="h-1 w-[106px] rounded-full bg-current" />
        </div>
      </div>
    </div>
  );
});

export function AlertPhone({ play }: { play: boolean }) {
  return (
    <HoverBorderGradient
      as="div"
      containerClassName="mx-auto w-full max-w-[322px] rounded-[44px] shadow-xl shadow-black/10 dark:shadow-black/60"
      className="w-full p-0"
    >
      <PhoneBody play={play} />
    </HoverBorderGradient>
  );
}

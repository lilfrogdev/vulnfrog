"use client";

import * as React from "react";

import { AlertPhone, PHONE, PhoneBody } from "@/components/alert-phone";
import { ChatDemo, FLEET_SCENES, HERO_SCENE, HeroDemo } from "@/components/hero-demo";
import { HoverBorderGradient } from "@/components/ui/hover-border-gradient";
import {
  computeScrollProgress,
  computeStagePose,
  resolveStageStep,
  type StageStep,
} from "@/lib/hero-stage-step";
import { useMediaQuery, useReducedMotion } from "@/lib/use-media-query";
import { cn } from "@/lib/utils";

const STAGE_QUERY = "(min-width: 70rem) and (min-height: 45rem)";
const STICKY_TOP_PX = 56;
const AUTO_ADVANCE_MS = 5000;
const DAMPING_RATE = 15;

export function HeroStage({
  hero,
  ask,
  askFooter,
  alert,
  next,
}: {
  hero?: React.ReactNode;
  ask?: React.ReactNode;
  askFooter?: React.ReactNode;
  alert?: React.ReactNode;
  next?: React.ReactNode;
}) {
  const track = React.useRef<HTMLDivElement>(null);
  const stageBox = React.useRef<HTMLDivElement>(null);
  const backdropRef = React.useRef<HTMLDivElement>(null);
  const askSlotRef = React.useRef<HTMLDivElement>(null);
  const alertSlotRef = React.useRef<HTMLDivElement>(null);
  const chatWrapRef = React.useRef<HTMLDivElement>(null);
  const phoneWrapRef = React.useRef<HTMLDivElement>(null);
  const flowPhone = React.useRef<HTMLDivElement>(null);

  const staged = useMediaQuery(STAGE_QUERY);
  const reduced = useReducedMotion();

  const [flowPhoneSeen, setFlowPhoneSeen] = React.useState(false);
  React.useEffect(() => {
    if (staged || flowPhoneSeen) return;
    const el = flowPhone.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (!entries.some((entry) => entry.isIntersecting)) return;
        setFlowPhoneSeen(true);
        io.disconnect();
      },
      { threshold: 0.35 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [staged, flowPhoneSeen]);

  const [chatWidth, setChatWidth] = React.useState(820);
  const [view, setView] = React.useState<{ step: StageStep; seenAsk: boolean }>({
    step: 0,
    seenAsk: false,
  });
  const [fleetIndex, setFleetIndex] = React.useState(0);
  const [readySceneId, setReadySceneId] = React.useState<string | null>(null);

  // Direct scroll-linked GPU interpolation in a single damped rAF loop (zero React re-renders per scroll frame).
  React.useEffect(() => {
    if (!staged) return;
    const trackEl = track.current;
    const stageEl = stageBox.current;
    const animatedEls = [
      backdropRef.current,
      askSlotRef.current,
      alertSlotRef.current,
      chatWrapRef.current,
      phoneWrapRef.current,
    ];
    if (!trackEl || !stageEl) return;

    const metrics = {
      startScrollY: 0,
      scrollRange: 1,
      stageW: 1104,
      stageH: 760,
      chatW: 820,
      chatH: 540,
    };
    let targetProgress = 0;
    let currentProgress = 0;
    let currentStep: StageStep = 0;
    let initialized = false;
    let raf = 0;
    let lastTs = 0;

    const paint = (p: number) => {
      const pose = computeStagePose(
        p,
        metrics.stageW,
        metrics.stageH,
        metrics.chatW,
        metrics.chatH,
        PHONE.width + 2,
        PHONE.height + 2,
      );

      if (backdropRef.current) {
        backdropRef.current.style.opacity = pose.backdropOpacity.toFixed(4);
      }
      if (askSlotRef.current) {
        askSlotRef.current.style.opacity = pose.askOpacity.toFixed(4);
        askSlotRef.current.style.transform = `translate3d(0, ${pose.askY.toFixed(2)}px, 0)`;
        askSlotRef.current.style.pointerEvents = pose.askOpacity > 0.5 ? "auto" : "none";
      }
      if (alertSlotRef.current) {
        alertSlotRef.current.style.opacity = pose.alertOpacity.toFixed(4);
        alertSlotRef.current.style.transform = `translate3d(0, ${pose.alertY.toFixed(2)}px, 0)`;
        alertSlotRef.current.style.pointerEvents = pose.alertOpacity > 0.5 ? "auto" : "none";
      }
      if (chatWrapRef.current) {
        chatWrapRef.current.style.transform = `translate3d(${pose.chatX.toFixed(2)}px, ${pose.chatY.toFixed(2)}px, 0) scale(${pose.chatScale.toFixed(4)})`;
        chatWrapRef.current.style.opacity = pose.chatOpacity.toFixed(4);
        chatWrapRef.current.style.pointerEvents = pose.chatOpacity > 0.5 ? "auto" : "none";
      }
      if (phoneWrapRef.current) {
        phoneWrapRef.current.style.transform = `translate3d(${pose.phoneX.toFixed(2)}px, ${pose.phoneY.toFixed(2)}px, 0) scale(${pose.phoneScale.toFixed(4)})`;
        phoneWrapRef.current.style.opacity = pose.phoneOpacity.toFixed(4);
        phoneWrapRef.current.style.pointerEvents = pose.phoneOpacity > 0.5 ? "auto" : "none";
      }

      const nextStep = resolveStageStep(currentStep, p);
      if (nextStep !== currentStep) {
        currentStep = nextStep;
        setView((v) => (v.step === nextStep ? v : { step: nextStep, seenAsk: v.seenAsk || nextStep === 1 }));
      }
    };

    const tick = (ts: number) => {
      raf = 0;
      const dt = lastTs > 0 ? Math.min(0.05, (ts - lastTs) / 1000) : 1 / 60;
      lastTs = ts;

      if (reduced || Math.abs(targetProgress - currentProgress) < 0.0008) {
        currentProgress = targetProgress;
        paint(currentProgress);
        lastTs = 0;
        return;
      }

      const alpha = 1 - Math.exp(-DAMPING_RATE * dt);
      currentProgress += (targetProgress - currentProgress) * alpha;
      paint(currentProgress);
      raf = window.requestAnimationFrame(tick);
    };

    const schedule = () => {
      targetProgress = computeScrollProgress(window.scrollY, metrics.startScrollY, metrics.scrollRange);
      if (!raf) {
        lastTs = 0;
        raf = window.requestAnimationFrame(tick);
      }
    };

    const measure = () => {
      const rect = trackEl.getBoundingClientRect();
      metrics.startScrollY = rect.top + window.scrollY - STICKY_TOP_PX;
      metrics.scrollRange = Math.max(1, trackEl.offsetHeight - window.innerHeight + STICKY_TOP_PX);
      metrics.stageW = stageEl.clientWidth || 1104;
      metrics.stageH = stageEl.clientHeight || 760;
      metrics.chatW = Math.min(820, Math.round(metrics.stageW * 0.84));
      setChatWidth(metrics.chatW);
      if (chatWrapRef.current) {
        const h = chatWrapRef.current.offsetHeight;
        if (h > 0) metrics.chatH = h;
      }
      targetProgress = computeScrollProgress(window.scrollY, metrics.startScrollY, metrics.scrollRange);
      if (!initialized) {
        currentProgress = targetProgress;
        initialized = true;
      }
      paint(currentProgress);
    };

    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", measure);
    const ro = new ResizeObserver(measure);
    ro.observe(trackEl);
    ro.observe(stageEl);
    if (chatWrapRef.current) ro.observe(chatWrapRef.current);
    measure();

    return () => {
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", measure);
      ro.disconnect();
      if (raf) window.cancelAnimationFrame(raf);
      for (const el of animatedEls) {
        if (!el) continue;
        el.style.opacity = "";
        el.style.transform = "";
        el.style.pointerEvents = "";
      }
    };
  }, [staged, reduced]);

  const step: StageStep = staged ? view.step : 0;
  const activeScene = step === 0 ? HERO_SCENE : FLEET_SCENES[fleetIndex];
  const instantHero = step === 0 && view.seenAsk;

  const handleSceneDone = React.useCallback((sceneId: string) => {
    setReadySceneId(sceneId);
  }, []);

  React.useEffect(() => {
    if (reduced || !staged || step !== 1) return;
    if (readySceneId !== FLEET_SCENES[fleetIndex].id) return;
    const id = window.setTimeout(() => {
      setFleetIndex((i) => (i + 1) % FLEET_SCENES.length);
    }, AUTO_ADVANCE_MS);
    return () => window.clearTimeout(id);
  }, [reduced, staged, step, readySceneId, fleetIndex]);

  const handlePickQuestion = (idx: number) => {
    if (idx === fleetIndex) return;
    setReadySceneId(null);
    setFleetIndex(idx);
  };

  return (
    <>
      <section className="mx-auto max-w-5xl px-4 pt-10 pb-8 text-center sm:px-6 sm:pt-12 lg:pt-16 lg:pb-10">
        {hero}
        <div data-enter className="mx-auto mt-8 max-w-4xl [--enter-y:40px] [--i:3] sm:mt-10 stage:hidden">
          <HeroDemo />
        </div>
      </section>

      <div ref={track} className="relative stage:h-[calc(330svh-3.5rem)]">
        <section
          aria-label="Two ways to use Vulnfrog"
          className="overflow-x-clip stage:pointer-events-none stage:absolute stage:inset-0"
        >
          <div id="use-cases" className="scroll-mt-14 stage:absolute stage:top-[22svh]" />
          <div className="relative stage:sticky stage:top-14 stage:h-[calc(100svh-3.5rem)]">
            <div
              ref={backdropRef}
              aria-hidden
              className="pointer-events-none absolute inset-0 bg-muted dark:bg-muted/50 stage:opacity-0 stage:will-change-[opacity]"
            >
              <div className="grid-backdrop absolute inset-0" />
            </div>
            <div className="relative mx-auto grid max-w-6xl grid-cols-1 gap-14 px-4 py-14 sm:px-6 sm:py-16 lg:grid-cols-2 lg:gap-12 lg:py-20 stage:block stage:h-full stage:py-0">
              <div ref={stageBox} className="contents stage:relative stage:block stage:h-full stage:w-full">
                <div
                  ref={askSlotRef}
                  className="min-w-0 lg:col-span-2 stage:pointer-events-none stage:absolute stage:inset-y-0 stage:left-0 stage:flex stage:w-[37%] stage:items-center stage:opacity-0 stage:will-change-[transform,opacity]"
                >
                  <div
                    className="mx-auto grid w-full max-w-2xl grid-cols-1 gap-6 lg:max-w-none lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:gap-x-10 lg:gap-y-0 stage:mx-0 stage:block stage:max-w-none"
                  >
                    <div className="min-w-0 lg:col-start-1 lg:row-start-1 lg:self-end">
                      {ask}
                      <div className="mt-6 flex flex-wrap gap-2" role="group" aria-label="Example fleet questions">
                        {FLEET_SCENES.map((item, idx) => {
                          const selected = (!staged || step === 1) && idx === fleetIndex;
                          const countingDown = staged && selected && !reduced && readySceneId === item.id;
                          return (
                            <button
                              key={item.id}
                              type="button"
                              aria-pressed={selected}
                              onClick={() => handlePickQuestion(idx)}
                              className={cn(
                                "relative min-h-10 cursor-pointer overflow-hidden rounded-2xl rounded-bl-md border px-3.5 py-2 text-left text-[13px] transition-colors sm:text-sm stage:min-h-0 stage:py-1.5",
                                selected
                                  ? "border-brand/50 bg-brand/10 font-medium text-foreground dark:border-brand/60 dark:bg-brand/20"
                                  : "border-border/70 bg-background text-foreground/85 hover:border-brand/35 hover:text-foreground dark:border-white/10 dark:bg-card/85 dark:hover:border-brand/45",
                              )}
                            >
                              <span className="relative z-10">{item.question}</span>
                              {countingDown && (
                                <span
                                  key={`timer-${item.id}-${fleetIndex}`}
                                  aria-hidden
                                  style={{ "--chip-duration": `${AUTO_ADVANCE_MS}ms` } as React.CSSProperties}
                                  className="animate-chip-progress pointer-events-none absolute inset-x-0 bottom-0 h-[2px] origin-left bg-brand/75"
                                />
                              )}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                    <div className="min-w-0 lg:col-start-2 lg:row-span-2 lg:row-start-1 lg:self-center stage:hidden">
                      <HoverBorderGradient
                        as="div"
                        containerClassName="w-full rounded-2xl shadow-xl shadow-black/5 dark:shadow-black/40"
                        className="w-full overflow-hidden px-0 py-0 text-left dark:bg-[#111214]"
                      >
                        <ChatDemo scene={FLEET_SCENES[fleetIndex]} />
                      </HoverBorderGradient>
                    </div>
                    <div className="min-w-0 lg:col-start-1 lg:row-start-2 lg:self-start">{askFooter}</div>
                  </div>
                </div>

                <div
                  ref={alertSlotRef}
                  className="lg:col-start-2 lg:row-start-2 lg:self-center stage:pointer-events-none stage:absolute stage:inset-y-0 stage:right-0 stage:flex stage:w-[44%] stage:items-center stage:opacity-0 stage:will-change-[transform,opacity]"
                >
                  <div className="mx-auto w-full max-w-2xl lg:mx-0 lg:max-w-none">
                    {alert}
                  </div>
                </div>

                <div
                  ref={flowPhone}
                  className="flex min-w-0 justify-center lg:col-start-1 lg:row-start-2 stage:hidden"
                >
                  <AlertPhone play={flowPhoneSeen} />
                </div>

                <div className="pointer-events-none absolute inset-0 hidden stage:block">
                  <div
                    ref={chatWrapRef}
                    inert={step === 2}
                    className="pointer-events-auto absolute top-0 left-0 origin-top-left rounded-[20px] will-change-[transform,opacity]"
                    style={{
                      width: chatWidth,
                      contain: "layout style",
                      transform: `translate3d(${Math.round((1104 - chatWidth) / 2)}px, 0, 0)`,
                    }}
                  >
                    <div data-enter className="[--enter-y:40px] [--i:3]">
                      <HoverBorderGradient
                        as="div"
                        active={staged && step !== 2}
                        containerClassName="w-full rounded-[20px] shadow-2xl shadow-black/8 dark:shadow-black/50"
                        className="w-full overflow-hidden p-0 text-left dark:bg-[#111214]"
                      >
                        <ChatDemo
                          active={staged && step !== 2}
                          scene={activeScene}
                          instant={instantHero}
                          onSceneDone={handleSceneDone}
                        />
                      </HoverBorderGradient>
                    </div>
                  </div>

                  <div
                    ref={phoneWrapRef}
                    inert={step !== 2}
                    className="pointer-events-none absolute top-0 left-0 origin-top-left rounded-[44px] opacity-0 will-change-[transform,opacity]"
                    style={{
                      width: PHONE.width + 2,
                      height: PHONE.height + 2,
                      contain: "layout style",
                    }}
                  >
                    <HoverBorderGradient
                      as="div"
                      active={staged && step === 2}
                      containerClassName="h-full w-full rounded-[44px] shadow-2xl shadow-black/8 dark:shadow-black/50"
                      className="h-full w-full overflow-hidden p-0 text-left"
                    >
                      <PhoneBody play={staged && step === 2} />
                    </HoverBorderGradient>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>
      </div>

      {next && (
        <div className="relative z-10 bg-background border-t border-border/70 stage:-mt-[calc(100svh-3.5rem)] stage:rounded-t-[2rem] stage:border-t stage:border-border stage:shadow-[0_-24px_60px_-28px_rgba(0,0,0,.35)] dark:stage:shadow-[0_-24px_60px_-20px_rgba(0,0,0,.8)]">
          {next}
        </div>
      )}
    </>
  );
}

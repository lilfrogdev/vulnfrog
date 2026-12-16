"use client";

import * as React from "react";

import { PALETTE } from "@/lib/site";
import { cn } from "@/lib/utils";

export function HoverBorderGradient({
  children,
  containerClassName,
  className,
  as: Element = "button",
  duration = 1,
  clockwise = true,
  active = true,
  ...props
}: React.PropsWithChildren<
  {
    as?: React.ElementType;
    containerClassName?: string;
    className?: string;
    duration?: number;
    clockwise?: boolean;
    active?: boolean;
  } & React.HTMLAttributes<HTMLElement>
>) {
  const ref = React.useRef<HTMLElement>(null);

  React.useEffect(() => {
    const el = ref.current;
    if (!el || !active) return;
    delete el.dataset.hbgPaused;
    const observer = new IntersectionObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      el.dataset.hbgPaused = entry.isIntersecting ? "false" : "true";
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, [active]);

  return (
    <Element
      ref={ref}
      data-hbg-inactive={active ? undefined : "true"}
      className={cn(
        "group/hbg relative flex h-min w-fit max-w-full flex-col items-center justify-center rounded-full bg-black/10 p-px dark:bg-white/15",
        containerClassName,
      )}
      {...props}
    >
      <div className={cn("z-10 w-auto max-w-full rounded-[inherit] bg-background px-4 py-2 text-foreground", className)}>
        {children}
      </div>
      <span
        aria-hidden
        className="pointer-events-none absolute inset-0 z-0 overflow-hidden rounded-[inherit]"
        style={
          {
            "--hbg-green": PALETTE.green,
            "--hbg-lime": PALETTE.lime,
            "--hbg-duration": `${duration * 4}s`,
          } as React.CSSProperties
        }
      >
        <span
          className={cn(
            "hbg-glint pointer-events-none absolute top-1/2 left-1/2 aspect-square min-h-[145%] min-w-[145%] transition-opacity duration-300 group-hover/hbg:opacity-0",
            !clockwise && "hbg-glint-ccw",
          )}
        />
        <span className="hbg-hover-highlight pointer-events-none absolute inset-0 opacity-0 transition-opacity duration-300 group-hover/hbg:opacity-100" />
      </span>
    </Element>
  );
}

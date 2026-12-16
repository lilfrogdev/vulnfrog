import * as React from "react";
import { Check, Copy } from "lucide-react";

import { Button } from "@/components/ui/button";
import { HarnessLogos } from "@/components/logos";
import { SETUP_PROMPT } from "@/lib/site";
import { cn } from "@/lib/utils";

function legacyCopy(text: string) {
  const el = document.createElement("textarea");
  el.value = text;
  el.setAttribute("readonly", "");
  el.style.position = "fixed";
  el.style.opacity = "0";
  document.body.append(el);
  el.select();
  const ok = document.execCommand("copy");
  el.remove();
  return ok;
}

export function CopyPromptButton({
  text = SETUP_PROMPT,
  label = "Copy quick start prompt",
  showLogos = true,
  variant = "outline",
  className,
  logoRingClassName,
}: {
  text?: string;
  label?: string;
  showLogos?: boolean;
  variant?: "outline" | "default" | "ghost";
  className?: string;
  logoRingClassName?: string;
}) {
  const [state, setState] = React.useState<"idle" | "copied" | "failed">("idle");
  const reset = React.useRef<number | undefined>(undefined);
  React.useEffect(() => () => window.clearTimeout(reset.current), []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState(legacyCopy(text) ? "copied" : "failed");
    }
    window.clearTimeout(reset.current);
    reset.current = window.setTimeout(() => setState("idle"), 2000);
  }

  return (
    <Button variant={variant} onClick={copy} className={cn("max-w-full gap-2 sm:gap-2.5", className)}>
      {showLogos ? (
        <HarnessLogos ringClassName={logoRingClassName} />
      ) : state === "copied" ? (
        <Check className={variant === "default" ? undefined : "text-brand"} />
      ) : (
        <Copy />
      )}
      <span aria-live="polite">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : label}
      </span>
    </Button>
  );
}

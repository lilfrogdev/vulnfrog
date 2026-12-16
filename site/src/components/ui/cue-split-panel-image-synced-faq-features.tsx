import * as React from "react";
import {
  Accordion,
  AccordionHeader,
  AccordionItem,
  AccordionPanel,
  AccordionTrigger,
} from "@ui-sdk/react/accordion";

import { cn } from "@/lib/utils";

export interface FaqItem {
  title: string;
  body: string;
}

interface FaqAccordionProps {
  id?: string;
  eyebrow?: string;
  heading: string;
  items: FaqItem[];
  className?: string;
}

export function FaqAccordion({ id, eyebrow, heading, items, className }: FaqAccordionProps) {
  const baseId = React.useId();

  return (
    <section
      id={id}
      aria-labelledby={`${baseId}-title`}
      className={cn(
        "mx-auto grid w-full max-w-6xl grid-cols-1 gap-8 px-4 py-14 sm:gap-10 sm:px-6 sm:py-20 lg:grid-cols-[2fr_3fr] lg:gap-16",
        className,
      )}
    >
      <div>
        {eyebrow && (
          <p data-reveal className="font-mono text-xs font-bold tracking-tight text-brand uppercase">
            {eyebrow}
          </p>
        )}
        <h2
          data-reveal
          id={`${baseId}-title`}
          className={cn(
            "max-w-md text-3xl font-semibold tracking-tight text-balance sm:text-4xl",
            eyebrow && "mt-3",
          )}
        >
          {heading}
        </h2>
      </div>

      <Accordion defaultValue={["0"]} collapsible className="w-full max-w-none border-t border-foreground/15 dark:border-white/12">
        {items.map((item, i) => (
          <AccordionItem
            key={item.title}
            value={String(i)}
            data-reveal
            className="border-b border-foreground/15 dark:border-white/12"
          >
            <AccordionHeader>
              <AccordionTrigger
                className={(state) =>
                  cn(
                    "grid w-full cursor-pointer grid-cols-[28px_1fr_20px] items-center gap-x-3.5 rounded-sm py-4.5 text-left transition-colors duration-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:grid-cols-[40px_1fr_22px] sm:gap-x-6 sm:py-[22px]",
                    state.open
                      ? "text-foreground"
                      : "text-foreground/65 hover:text-foreground/85 dark:text-foreground/70 dark:hover:text-foreground",
                  )
                }
              >
                {(state) => (
                  <>
                    <span
                      className={cn(
                        "font-mono text-xs font-bold tracking-tight",
                        state.open ? "text-primary dark:text-[#5cc959]" : "",
                      )}
                    >
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    <span className="text-base leading-snug tracking-tight sm:text-lg">{item.title}</span>
                    <span aria-hidden className="relative size-3.5 justify-self-end">
                      <span
                        className={cn(
                          "absolute top-0 left-1/2 h-full w-px -translate-x-1/2 bg-current transition-transform duration-300",
                          state.open && "rotate-90",
                        )}
                      />
                      <span
                        className={cn(
                          "absolute top-1/2 left-0 h-px w-full -translate-y-1/2 bg-current transition-transform duration-300",
                          state.open && "rotate-180",
                        )}
                      />
                    </span>
                  </>
                )}
              </AccordionTrigger>
            </AccordionHeader>
            <AccordionPanel>
              <div className="pb-5 pl-[42px] sm:pb-[26px] sm:pl-16">
                <p className="max-w-prose text-[15px] leading-[1.48] text-muted-foreground">{item.body}</p>
              </div>
            </AccordionPanel>
          </AccordionItem>
        ))}
      </Accordion>
    </section>
  );
}

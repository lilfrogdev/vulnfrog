"use client";

import * as React from "react";
import { ArrowUp, Paperclip } from "lucide-react";

import { cn } from "@/lib/utils";

export interface PromptBarProps {
  value: string;
  placeholder?: string;
  chips?: string[];
  maxRows?: number;
  className?: string;
}

export const PromptBar = React.memo(function PromptBar({
  value,
  placeholder = "Build anything…",
  chips = ["Agent", "Auto"],
  maxRows = 6,
  className,
}: PromptBarProps) {
  const maxHeight = `calc(${maxRows} * 1.5rem + 0.25rem)`;
  return (
    <div
      className={cn(
        "w-full rounded-[22px] border border-black/8 bg-white p-3 shadow-[0_1px_2px_rgba(0,0,0,0.04),0_12px_32px_-12px_rgba(0,0,0,0.12)] dark:border-white/12 dark:bg-neutral-900 dark:shadow-[0_12px_32px_-12px_rgba(0,0,0,0.6)]",
        className,
      )}
    >
      <div className="grid text-[15px] leading-6">
        <span
          aria-hidden
          style={{ maxHeight }}
          className="invisible col-start-1 row-start-1 overflow-hidden px-1 pt-1 break-words whitespace-pre-wrap"
        >
          {value ? `${value}\u200b` : placeholder}
        </span>
        <textarea
          rows={1}
          readOnly
          value={value}
          placeholder={placeholder}
          aria-label="Prompt"
          style={{ maxHeight }}
          className="col-start-1 row-start-1 block h-full w-full resize-none overflow-y-auto bg-transparent px-1 pt-1 text-[15px] leading-6 text-neutral-900 outline-hidden placeholder:text-neutral-400 dark:text-neutral-100 dark:placeholder:text-neutral-400"
        />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <button
          type="button"
          aria-label="Attach"
          className="flex size-9 shrink-0 items-center justify-center rounded-full border border-black/8 text-neutral-600 transition-colors hover:bg-black/4 dark:border-white/10 dark:text-neutral-300 dark:hover:bg-white/6"
        >
          <Paperclip className="size-4" />
        </button>
        {chips.map((chip) => (
          <button
            key={chip}
            type="button"
            className="h-9 max-w-full truncate rounded-full border border-black/8 px-3.5 text-[13px] font-medium whitespace-nowrap text-neutral-700 transition-colors hover:bg-black/4 dark:border-white/10 dark:text-neutral-200 dark:hover:bg-white/6"
          >
            {chip}
          </button>
        ))}
        <button
          type="button"
          aria-label="Send"
          disabled={!value.trim()}
          className="ms-auto flex size-9 shrink-0 items-center justify-center rounded-full bg-neutral-900 text-white transition-[transform,opacity] active:scale-95 disabled:cursor-not-allowed disabled:opacity-25 dark:bg-white dark:text-neutral-900 dark:disabled:opacity-30"
        >
          <ArrowUp className="size-4" />
        </button>
      </div>
    </div>
  );
});

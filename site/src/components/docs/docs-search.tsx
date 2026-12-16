"use client";

import * as React from "react";
import { ArrowDown, ArrowUp, CornerDownLeft, FileText, Hash, Search, X } from "lucide-react";

import {
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogShortcut,
  DialogTitle,
  DialogTrigger,
} from "@ui-sdk/react/dialog";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandGroupLabel,
  CommandInput,
  CommandItem,
  CommandItemIcon,
  CommandItemText,
  CommandList,
} from "@ui-sdk/react/command";
import type { SearchDocItem } from "@/lib/docs";

export interface DocsSearchProps {
  items: SearchDocItem[];
}

const resultClass =
  "group flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2.5 text-sm outline-none data-highlighted:bg-brand/10 dark:data-highlighted:bg-brand/15";
const groupClass = "px-3 pt-3 pb-1.5 text-xs font-semibold text-muted-foreground";

export function DocsSearch({ items }: DocsSearchProps) {
  const [open, setOpen] = React.useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger
        aria-label="Search docs"
        shortcut="mod+k"
        className="inline-flex h-10 cursor-pointer items-center justify-center gap-2.5 rounded-lg px-2.5 text-muted-foreground transition-colors hover:border-brand/50 hover:bg-muted hover:text-foreground sm:h-9 sm:w-64 sm:border sm:bg-muted/40 lg:w-80"
      >
        <Search aria-hidden className="size-[1.125rem] shrink-0 sm:size-4" />
        <span className="hidden flex-1 text-left sm:block">Search docs</span>
        <DialogShortcut className="hidden rounded-md border bg-background px-1.5 py-0.5 font-mono text-[11px] sm:inline-flex" />
      </DialogTrigger>

      <DialogBackdrop className="fixed inset-0 z-50 bg-black/40 backdrop-blur-xs transition-opacity duration-150 data-starting-style:opacity-0 data-ending-style:opacity-0 dark:bg-black/65" />
      <DialogContent
        initialFocus="input"
        className="fixed inset-x-3 top-4 z-50 mx-auto flex max-h-[calc(100dvh-2rem)] w-auto max-w-xl flex-col overflow-hidden rounded-2xl border bg-popover text-popover-foreground shadow-2xl outline-none transition-[opacity,scale] duration-150 data-starting-style:scale-95 data-starting-style:opacity-0 data-ending-style:scale-95 data-ending-style:opacity-0 sm:top-[12dvh] sm:max-h-[76dvh]"
      >
        <DialogTitle className="sr-only">Search documentation</DialogTitle>
        <DialogDescription className="sr-only">
          Search across all Vulnfrog documentation pages and section headings.
        </DialogDescription>

        <Command
          loop
          filter="contains"
          onAction={(href) => {
            setOpen(false);
            window.location.assign(href);
          }}
          className="flex min-h-0 flex-col [&_mark]:rounded-xs [&_mark]:bg-brand/20 [&_mark]:text-foreground"
        >
          <div className="flex shrink-0 items-center gap-3 border-b pr-3 pl-5">
            <Search aria-hidden className="size-[1.125rem] shrink-0 text-muted-foreground" />
            <CommandInput
              aria-label="Search documentation"
              placeholder="Search guides and sections"
              className="h-14 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-muted-foreground"
            />
            <DialogClose
              aria-label="Close search"
              className="grid size-9 cursor-pointer place-items-center rounded-md font-mono text-xs text-muted-foreground hover:bg-muted hover:text-foreground sm:h-7 sm:border"
            >
              <X aria-hidden className="size-4 sm:hidden" />
              <span className="hidden sm:inline">Esc</span>
            </DialogClose>
          </div>

          <CommandEmpty className="px-4 py-10 text-center text-sm text-muted-foreground empty:p-0">
            No matching guides or sections.
          </CommandEmpty>

          <CommandList className="docs-scroll min-h-0 max-h-[min(62dvh,30rem)] overflow-y-auto overscroll-contain p-2">
            <CommandGroup>
              <CommandGroupLabel className={groupClass}>Guides</CommandGroupLabel>
              {items.map((doc) => (
                <CommandItem
                  key={doc.href}
                  value={doc.href}
                  label={doc.title}
                  keywords={doc.keywords}
                  className={resultClass}
                >
                  <CommandItemIcon className="text-[var(--docs-accent)]">
                    <FileText className="size-4" />
                  </CommandItemIcon>
                  <span className="min-w-0 flex-1">
                    <span className="text-muted-foreground">{doc.group ?? "Docs"} / </span>
                    <CommandItemText className="font-medium">{doc.title}</CommandItemText>
                  </span>
                  <CornerDownLeft
                    aria-hidden
                    className="size-3.5 shrink-0 text-[var(--docs-accent)] opacity-0 group-data-highlighted:opacity-100"
                  />
                </CommandItem>
              ))}
            </CommandGroup>

            {items.map((doc) =>
              doc.headings.length > 0 ? (
                <CommandGroup key={doc.slug}>
                  <CommandGroupLabel className={groupClass}>
                    {doc.group ?? "Docs"} / {doc.title}
                  </CommandGroupLabel>
                  {doc.headings.map((h) => (
                    <CommandItem
                      key={`${doc.href}#${h.slug}`}
                      value={`${doc.href}#${h.slug}`}
                      label={h.text}
                      className={resultClass}
                    >
                      <CommandItemIcon className="text-muted-foreground">
                        <Hash className="size-3.5" />
                      </CommandItemIcon>
                      <CommandItemText className="min-w-0 flex-1">{h.text}</CommandItemText>
                      <CornerDownLeft
                        aria-hidden
                        className="size-3.5 shrink-0 text-[var(--docs-accent)] opacity-0 group-data-highlighted:opacity-100"
                      />
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null,
            )}
          </CommandList>
        </Command>
        <div aria-hidden className="hidden shrink-0 items-center gap-1 border-t bg-muted/40 px-5 py-3 text-xs text-muted-foreground sm:flex">
          <ArrowUp className="size-3.5" /><ArrowDown className="size-3.5" /> Navigate
          <CornerDownLeft className="ml-3 size-3.5" /> Open
        </div>
      </DialogContent>
    </Dialog>
  );
}

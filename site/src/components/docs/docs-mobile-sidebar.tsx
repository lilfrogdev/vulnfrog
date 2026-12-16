"use client";

import * as React from "react";
import { Menu, X } from "lucide-react";
import {
  Drawer,
  DrawerBackdrop,
  DrawerClose,
  DrawerContent,
  DrawerTitle,
  DrawerTrigger,
} from "@ui-sdk/react/drawer";

export function DocsMobileSidebar({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);

  React.useEffect(() => {
    const desktop = window.matchMedia("(min-width: 64rem)");
    const close = () => {
      if (desktop.matches) setOpen(false);
    };
    desktop.addEventListener("change", close);
    return () => desktop.removeEventListener("change", close);
  }, []);

  return (
    <div className="-mx-2 lg:hidden">
      <Drawer open={open} onOpenChange={setOpen} side="left">
        <DrawerTrigger
          aria-label="Open docs menu"
          className="grid size-10 place-items-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          <Menu aria-hidden className="size-5" />
        </DrawerTrigger>
        <DrawerBackdrop className="fixed inset-0 z-40 bg-black/40 backdrop-blur-xs transition-opacity duration-200 data-starting-style:opacity-0 data-ending-style:opacity-0" />
        <DrawerContent className="fixed inset-y-0 left-0 z-50 flex h-dvh w-[min(90vw,20rem)] flex-col border-r bg-background text-foreground shadow-2xl outline-none transition-transform duration-200 ease-out data-starting-style:-translate-x-full data-ending-style:-translate-x-full">
          <div className="flex h-14 shrink-0 items-center justify-between border-b pr-3 pl-5">
            <DrawerTitle className="text-base font-semibold tracking-tight">Vulnfrog Docs</DrawerTitle>
            <DrawerClose
              aria-label="Close docs menu"
              className="grid size-10 place-items-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <X aria-hidden className="size-5" />
            </DrawerClose>
          </div>
          <div
            className="docs-scroll flex-1 overflow-y-auto overscroll-contain px-3 py-5"
            onClick={(event) => {
              if (event.target instanceof Element && event.target.closest("a")) setOpen(false);
            }}
          >
            {children}
          </div>
        </DrawerContent>
      </Drawer>
    </div>
  );
}

import * as React from "react";
import { ArrowRight, Menu, X } from "lucide-react";
import {
  Drawer,
  DrawerBackdrop,
  DrawerClose,
  DrawerContent,
  DrawerTitle,
  DrawerTrigger,
} from "@ui-sdk/react/drawer";

import { GitHubMark } from "@/components/logos";
import { buttonVariants } from "@/components/ui/button";
import { DOCS_URL, REPO_URL } from "@/lib/site";
import { fetchLiveGitHubStars, formatStarLabel } from "@/lib/stars";
import { cn } from "@/lib/utils";

export interface NavItem {
  href: string;
  label: string;
}

export interface MobileNavProps {
  items: NavItem[];
  showDocsCta?: boolean;
  docsHref?: string;
  repoUrl?: string;
  stars?: string | null;
}

export function MobileNav({
  items,
  showDocsCta = false,
  docsHref = DOCS_URL,
  repoUrl = REPO_URL,
  stars = null,
}: MobileNavProps) {
  const [open, setOpen] = React.useState(false);
  const [liveStars, setLiveStars] = React.useState<string | null>(stars);

  React.useEffect(() => {
    let active = true;
    void fetchLiveGitHubStars().then((count) => {
      if (active && count) setLiveStars(count);
    });
    return () => {
      active = false;
    };
  }, []);

  React.useEffect(() => {
    const media = window.matchMedia("(min-width: 64rem)");
    const onChange = () => {
      if (media.matches) setOpen(false);
    };
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  return (
    <div className="lg:hidden">
      <Drawer open={open} onOpenChange={setOpen} side="right">
        <DrawerTrigger
          aria-label="Menu"
          className="flex size-9 items-center justify-center rounded-md text-muted-foreground hover:text-foreground"
        >
          <Menu className="size-5" />
        </DrawerTrigger>
        <DrawerBackdrop className="fixed inset-0 z-40 bg-black/40 backdrop-blur-[2px] transition-opacity duration-200 data-starting-style:opacity-0 data-ending-style:opacity-0" />
        <DrawerContent className="fixed inset-y-0 right-0 z-50 flex h-dvh w-[min(85vw,20rem)] flex-col border-l bg-background text-foreground shadow-2xl outline-none transition-transform duration-200 ease-out data-starting-style:translate-x-full data-ending-style:translate-x-full">
          <div className="flex items-center justify-between border-b p-4">
            <DrawerTitle className="flex items-center gap-2 text-base font-semibold">
              Vulnfrog
            </DrawerTitle>
            <DrawerClose
              aria-label="Close menu"
              className="flex size-9 items-center justify-center rounded-md text-muted-foreground hover:text-foreground"
            >
              <X className="size-5" />
            </DrawerClose>
          </div>
          <nav className="overflow-y-auto p-2">
            <ul>
              {items.map((item) => (
                <li key={item.href}>
                  <a
                    href={item.href}
                    onClick={() => setOpen(false)}
                    className="block rounded-md px-3 py-3 text-base hover:bg-muted"
                  >
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>
          {showDocsCta && (
            <div className="mt-auto grid gap-3 border-t p-4 pb-[max(1.5rem,env(safe-area-inset-bottom))] sm:hidden">
              <a
                href={docsHref}
                onClick={() => setOpen(false)}
                className={cn(buttonVariants(), "h-11 rounded-lg text-base hover:bg-brand")}
              >
                Read the docs <ArrowRight aria-hidden className="size-4" />
              </a>
              <a
                href={repoUrl}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={liveStars ? `Vulnfrog on GitHub (${formatStarLabel(liveStars)})` : "Vulnfrog on GitHub"}
                onClick={() => setOpen(false)}
                className="inline-flex h-11 items-center justify-center gap-2 rounded-lg text-base font-medium text-muted-foreground tabular-nums transition-colors hover:bg-muted hover:text-foreground"
              >
                <GitHubMark className="size-4.5 text-foreground" />
                <span>{formatStarLabel(liveStars)}</span>
              </a>
            </div>
          )}
        </DrawerContent>
      </Drawer>
    </div>
  );
}

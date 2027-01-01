"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { motion } from "motion/react";
import {
  BarChart3,
  CheckSquare,
  Database,
  FileText,
  Home,
  Lock,
  Menu,
  Moon,
  Search,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { useConsole } from "./ConsoleStore";
import { BrandMark } from "./ui";

const NAV_GROUPS = [
  {
    heading: "Operations",
    items: [
      { href: "/", label: "Overview", icon: Home },
      { href: "/playground", label: "Policy Playground", icon: Terminal },
      { href: "/crm", label: "Connected Data", icon: Database },
      { href: "/approvals", label: "Approval Queue", icon: CheckSquare },
    ],
  },
  {
    heading: "Governance",
    items: [
      { href: "/audit-logs", label: "Audit Log", icon: FileText },
      { href: "/tools", label: "Tool Registry", icon: Lock },
      { href: "/roi", label: "Executive Report", icon: BarChart3 },
    ],
  },
];

function NavContent({
  pathname,
  onNavigate,
  layoutPrefix,
}: {
  pathname: string;
  onNavigate?: () => void;
  layoutPrefix: string;
}) {
  const {
    theme,
    toggleTheme,
    gatewayOnline,
    storageMode,
    pendingHitlCount,
    tamperedToolsCount,
    setCommandOpen,
  } = useConsole();

  return (
    <div className="flex h-full flex-col">
      <div className="flex h-12 shrink-0 items-center justify-between px-3.5">
        <Link
          href="/"
          onClick={onNavigate}
          className="flex items-center gap-2 rounded-md py-1"
        >
          <BrandMark size="sm" />
          <span className="text-[14px] font-semibold tracking-[-0.02em] text-ink">
            Verigate
          </span>
        </Link>
        <span className="rounded border border-line bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-ink-subtle">
          v2.4
        </span>
      </div>

      <div className="px-2.5 pb-2">
        <button
          type="button"
          onClick={() => {
            onNavigate?.();
            setCommandOpen(true);
          }}
          className="flex h-8 w-full items-center gap-2 rounded-md border border-line bg-canvas px-2.5 text-[12px] text-ink-subtle transition-colors hover:border-line-strong hover:text-ink-muted"
        >
          <Search className="h-3.5 w-3.5 shrink-0" />
          <span className="flex-1 text-left">Search…</span>
          <kbd className="rounded border border-line bg-surface px-1 py-0.5 font-mono text-[10px] text-ink-subtle">
            ⌘K
          </kbd>
        </button>
      </div>

      <nav
        aria-label="Primary navigation"
        className="flex-1 space-y-5 overflow-y-auto px-2.5 pt-2"
      >
        {NAV_GROUPS.map((group) => (
          <div key={group.heading} className="space-y-0.5">
            <div className="px-2.5 pb-1.5 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-ink-subtle">
              {group.heading}
            </div>
            {group.items.map((item) => {
              const active =
                item.href === "/"
                  ? pathname === "/"
                  : pathname.startsWith(item.href);
              const Icon = item.icon;
              const badgeCount =
                item.href === "/approvals"
                  ? pendingHitlCount
                  : item.href === "/tools"
                    ? tamperedToolsCount
                    : 0;
              const badgeTone =
                item.href === "/tools"
                  ? "border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-500/30 dark:bg-rose-500/15 dark:text-rose-400"
                  : "border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-400";

              return (
                <Link
                  key={item.href}
                  href={item.href}
                  onClick={onNavigate}
                  aria-current={active ? "page" : undefined}
                  className={`relative flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] transition-colors ${
                    active
                      ? "bg-[#EFF6FF] font-medium text-[#1D4ED8] dark:bg-blue-500/15 dark:text-blue-300"
                      : "text-ink-muted hover:bg-elevated hover:text-ink"
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId={`${layoutPrefix}-active-bar`}
                      transition={{
                        type: "spring",
                        stiffness: 520,
                        damping: 38,
                      }}
                      className="absolute bottom-1.5 left-0 top-1.5 w-[2px] rounded-full bg-[#2563EB] dark:bg-blue-400"
                    />
                  )}
                  <Icon
                    className={`h-[15px] w-[15px] shrink-0 ${
                      active
                        ? "text-[#2563EB] dark:text-blue-400"
                        : "text-ink-subtle"
                    }`}
                    strokeWidth={active ? 2 : 1.7}
                  />
                  <span className="flex-1 truncate">{item.label}</span>
                  {badgeCount > 0 && (
                    <span
                      className={`inline-flex h-4 min-w-[18px] items-center justify-center rounded border px-1 font-mono text-[10px] font-medium tabular-nums ${badgeTone}`}
                    >
                      {badgeCount}
                    </span>
                  )}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="shrink-0 space-y-2.5 border-t border-line px-3 py-3">
        <div className="flex items-center justify-between gap-2 text-[11.5px]">
          <div className="flex min-w-0 items-center gap-2">
            <span
              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                gatewayOnline
                  ? "animate-pulse bg-emerald-500"
                  : "bg-emerald-500/80"
              }`}
            />
            <span className="truncate font-mono text-[11px] text-ink-muted">
              {gatewayOnline ? `Live · ${storageMode}` : "eu-central-1"}
            </span>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={
              theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
            }
            title={theme === "dark" ? "Light mode" : "Dark mode"}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-line bg-canvas text-ink-muted transition-colors hover:border-line-strong hover:text-ink"
          >
            {theme === "dark" ? (
              <Sun className="h-3.5 w-3.5" />
            ) : (
              <Moon className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
        <div className="flex items-center justify-between text-[11px] text-ink-subtle">
          <span>Satpathy Solutions</span>
          <span className="font-mono">SLA 99.9%</span>
        </div>
      </div>
    </div>
  );
}

export function Sidebar() {
  const pathname = usePathname();
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (!mobileOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setMobileOpen(false);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileOpen]);

  return (
    <>
      {/* Mobile top bar */}
      <div className="sticky top-0 z-30 flex h-12 items-center justify-between border-b border-line bg-surface/95 px-4 backdrop-blur lg:hidden print:hidden">
        <Link href="/" className="flex items-center gap-2">
          <BrandMark size="sm" />
          <span className="text-[14px] font-semibold tracking-[-0.02em] text-ink">
            Verigate
          </span>
        </Link>
        <button
          type="button"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation menu"
          aria-expanded={mobileOpen}
          className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink hover:bg-elevated"
        >
          <Menu className="h-4 w-4" />
        </button>
      </div>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden print:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
        >
          <div
            className="fixed inset-0 bg-black/50"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="fixed inset-y-0 left-0 flex w-60 flex-col border-r border-line bg-surface">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
              className="absolute right-2 top-2.5 inline-flex h-7 w-7 items-center justify-center rounded-md text-ink-muted hover:bg-elevated hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
            <NavContent
              pathname={pathname}
              layoutPrefix="mobile-nav"
              onNavigate={() => setMobileOpen(false)}
            />
          </aside>
        </div>
      )}

      {/* Desktop rail */}
      <aside className="hidden lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-56 lg:shrink-0 lg:flex-col lg:border-r lg:border-line lg:bg-surface print:hidden">
        <NavContent pathname={pathname} layoutPrefix="desktop-nav" />
      </aside>
    </>
  );
}

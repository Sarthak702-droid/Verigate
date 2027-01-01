"use client";

import { useEffect, useState, type ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Check, Copy, RotateCw, X } from "lucide-react";
import { toast } from "sonner";
import { truncateHash } from "@/lib/format";

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-col gap-2.5 border-b border-line pb-3.5 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-[18px] font-semibold tracking-[-0.02em] text-ink">
          {title}
        </h1>
        {description && (
          <p className="mt-0.5 text-[12.5px] text-ink-muted">{description}</p>
        )}
      </div>
      {actions && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 print:hidden">
          {actions}
        </div>
      )}
    </header>
  );
}

export type SemanticTone = "emerald" | "amber" | "rose" | "slate" | "cobalt";

const BADGE_CLASS: Record<SemanticTone, string> = {
  emerald: "badge-emerald",
  amber: "badge-amber",
  rose: "badge-rose",
  slate: "badge-slate",
  cobalt: "badge-cobalt",
};

const DOT_CLASS: Record<SemanticTone, string> = {
  emerald: "bg-emerald-500",
  amber: "bg-amber-500",
  rose: "bg-rose-500",
  slate: "bg-slate-400 dark:bg-zinc-500",
  cobalt: "bg-blue-500",
};

export function StatusBadge({
  label,
  tone = "slate",
  mono = false,
  dot = true,
  pulse = false,
}: {
  label: string;
  tone?: SemanticTone;
  mono?: boolean;
  dot?: boolean;
  pulse?: boolean;
}) {
  return (
    <span className={`${BADGE_CLASS[tone]} ${mono ? "font-mono text-[10.5px]" : ""}`}>
      {dot && (
        <span
          aria-hidden="true"
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${DOT_CLASS[tone]} ${
            pulse ? "animate-pulse" : ""
          }`}
        />
      )}
      <span>{label}</span>
    </span>
  );
}

export function toneForStatus(status: string): SemanticTone {
  const s = status.toUpperCase();
  if (
    [
      "ALLOW",
      "READY",
      "VERIFIED",
      "PIN VERIFIED",
      "CLOSED_WON",
      "CLOSED",
      "EXECUTED",
      "APPROVED",
      "CREDITED",
      "PAID",
      "HEALTHY",
    ].includes(s)
  ) {
    return "emerald";
  }
  if (
    [
      "PENDING_HITL",
      "PENDING",
      "EXECUTING",
      "HITL_WRITE",
      "AT_RISK",
      "OVERDUE",
      "DISPUTED",
      "HALF_OPEN",
      "OPEN",
    ].includes(s)
  ) {
    return "amber";
  }
  if (["DENY", "TAMPERED", "BLOCKED", "REJECTED", "ERROR", "FAILED", "DEAD_LETTER"].includes(s)) {
    return "rose";
  }
  return "slate";
}

export function BrandMark({ size = "sm" }: { size?: "sm" | "md" }) {
  const dim = size === "md" ? 26 : 20;
  return (
    <svg
      width={dim}
      height={dim}
      viewBox="0 0 24 24"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M12 2.25L4 5.5V11.3C4 16.4 7.4 20.9 12 22C16.6 20.9 20 16.4 20 11.3V5.5L12 2.25Z"
        className="fill-blue-600/15 stroke-blue-600 dark:fill-blue-500/20 dark:stroke-blue-400"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M8.75 11.8L11.05 14.1L15.45 9.35"
        className="stroke-blue-600 dark:stroke-blue-400"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CopyButton({
  value,
  label = "Copy",
  toastMessage = "Copied to clipboard",
  className = "",
}: {
  value: string;
  label?: string;
  toastMessage?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      toast.success(toastMessage);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      toast.error("Clipboard access unavailable");
    }
  }

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        void handleCopy();
      }}
      aria-label={copied ? "Copied" : label || "Copy value"}
      className={`inline-flex items-center gap-1 rounded px-1.5 py-1 text-[11.5px] text-ink-muted transition-colors hover:bg-elevated hover:text-ink ${className}`}
    >
      {copied ? (
        <Check className="h-3 w-3 text-emerald-500" />
      ) : (
        <Copy className="h-3 w-3" />
      )}
      {label && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}

export function HashDisplay({
  hash,
  prefix = true,
}: {
  hash: string;
  prefix?: boolean;
}) {
  if (!hash) {
    return <span className="font-mono text-[11px] text-ink-subtle">—</span>;
  }
  const full = prefix && !hash.startsWith("sha256:") ? `sha256:${hash}` : hash;
  return (
    <div
      className="inline-flex items-center gap-1 whitespace-nowrap font-mono text-[11px] text-ink-muted"
      title={full}
    >
      <span className="select-all">{truncateHash(hash, prefix)}</span>
      <CopyButton
        value={full}
        label=""
        toastMessage="SHA-256 hash copied"
        className="px-1 py-0.5"
      />
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
  hint,
}: {
  message: string;
  onRetry?: () => void;
  hint?: string;
}) {
  return (
    <div
      role="alert"
      className="flex flex-col gap-2.5 rounded-lg border border-amber-200 bg-amber-50/70 px-3.5 py-2.5 text-[12.5px] text-amber-900 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="space-y-0.5">
        <div className="font-medium">{message}</div>
        {hint && (
          <div className="font-mono text-[11px] text-amber-700 dark:text-amber-300/80">
            {hint}
          </div>
        )}
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="btn-secondary h-7 shrink-0 self-start text-[12px] sm:self-center"
        >
          <RotateCw className="h-3 w-3" />
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="vg-card p-6 text-center">
      <div className="text-[13.5px] font-medium text-ink">{title}</div>
      <p className="mx-auto mt-1 max-w-md text-[12.5px] text-ink-muted">
        {description}
      </p>
      {action && <div className="mt-3.5 flex justify-center">{action}</div>}
    </div>
  );
}

export function LoadingBlock({ lines = 5 }: { lines?: number }) {
  return (
    <div className="vg-card divide-y divide-line p-4">
      {Array.from({ length: lines }).map((_, idx) => (
        <div key={idx} className="py-2.5">
          <div
            className={`h-3 rounded bg-elevated motion-safe:animate-pulse ${
              idx % 3 === 0 ? "w-1/2" : idx % 3 === 1 ? "w-3/4" : "w-1/3"
            }`}
          />
        </div>
      ))}
    </div>
  );
}

export function SegmentedTabs<T extends string>({
  value,
  onChange,
  items,
  ariaLabel,
  layoutGroup,
}: {
  value: T;
  onChange: (next: T) => void;
  items: Array<{ value: T; label: string }>;
  ariaLabel: string;
  layoutGroup: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-line bg-elevated/70 p-0.5 dark:bg-zinc-900"
    >
      {items.map((item) => {
        const active = value === item.value;
        return (
          <button
            key={item.value}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(item.value)}
            className={`relative whitespace-nowrap rounded px-2.5 py-1 text-[12px] font-medium transition-colors ${
              active ? "text-ink" : "text-ink-muted hover:text-ink"
            }`}
          >
            {active && (
              <motion.span
                layoutId={layoutGroup}
                transition={{ type: "spring", stiffness: 520, damping: 38 }}
                className="absolute inset-0 rounded border border-line bg-surface"
              />
            )}
            <span className="relative z-10">{item.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function InspectorDrawer({
  open,
  onClose,
  title,
  subtitle,
  widthClass = "max-w-xl",
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  widthClass?: string;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.16, ease: "easeOut" }}
            className="fixed inset-0 bg-black/50 backdrop-blur-[1px]"
            onClick={onClose}
          />
          <motion.aside
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className={`relative z-10 flex h-full w-full ${widthClass} flex-col border-l border-line bg-surface`}
          >
            <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-3.5">
              <div className="min-w-0">
                <h2 className="truncate font-mono text-[13.5px] font-semibold text-ink">
                  {title}
                </h2>
                {subtitle && (
                  <p className="mt-0.5 text-[12px] text-ink-muted">{subtitle}</p>
                )}
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close inspector"
                className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-elevated hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
}

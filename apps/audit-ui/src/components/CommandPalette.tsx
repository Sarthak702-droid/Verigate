"use client";

import { useRouter } from "next/navigation";
import { Command } from "cmdk";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  BarChart3,
  CheckSquare,
  Database,
  FileText,
  Home,
  Lock,
  Search,
  Terminal,
  User,
} from "lucide-react";
import { useConsole } from "./ConsoleStore";
import { StatusBadge, toneForStatus } from "./ui";

const NAV_COMMANDS = [
  { href: "/", label: "Overview", group: "Operations", icon: Home },
  {
    href: "/playground",
    label: "Policy Playground",
    group: "Operations",
    icon: Terminal,
  },
  {
    href: "/crm",
    label: "Connected Data",
    group: "Operations",
    icon: Database,
  },
  {
    href: "/approvals",
    label: "Approval Queue",
    group: "Operations",
    icon: CheckSquare,
  },
  {
    href: "/audit-logs",
    label: "Audit Log",
    group: "Governance",
    icon: FileText,
  },
  {
    href: "/tools",
    label: "Tool Registry",
    group: "Governance",
    icon: Lock,
  },
  {
    href: "/roi",
    label: "Executive Report",
    group: "Governance",
    icon: BarChart3,
  },
];

export function CommandPalette() {
  const router = useRouter();
  const { commandOpen, setCommandOpen, tools, personas, auditEvents } =
    useConsole();

  function navigate(href: string) {
    setCommandOpen(false);
    router.push(href);
  }

  return (
    <AnimatePresence>
      {commandOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-[14vh]"
          role="dialog"
          aria-modal="true"
          aria-label="Command palette"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            className="fixed inset-0 bg-black/60 backdrop-blur-[2px]"
            onClick={() => setCommandOpen(false)}
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.98, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.98, y: -6 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            className="relative z-10 w-full max-w-lg overflow-hidden rounded-lg border border-line bg-surface"
          >
            <Command
              onKeyDown={(e) => {
                if (e.key === "Escape") setCommandOpen(false);
              }}
            >
              <div className="flex items-center gap-2.5 border-b border-line px-3.5 py-2.5">
                <Search className="h-4 w-4 shrink-0 text-ink-subtle" />
                <Command.Input
                  autoFocus
                  placeholder="Jump to view, pinned tool, principal, or event…"
                  className="text-[13px] text-ink placeholder:text-ink-subtle"
                />
                <kbd className="rounded border border-line bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-ink-subtle">
                  ESC
                </kbd>
              </div>

              <Command.List className="max-h-80 overflow-y-auto p-2">
                <Command.Empty className="py-8 text-center text-[12.5px] text-ink-subtle">
                  No matching commands or resources.
                </Command.Empty>

                <Command.Group heading="Views">
                  {NAV_COMMANDS.map((item) => {
                    const Icon = item.icon;
                    return (
                      <Command.Item
                        key={item.href}
                        value={`${item.label} ${item.group}`}
                        onSelect={() => navigate(item.href)}
                      >
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <span className="flex-1 text-ink">{item.label}</span>
                        <span className="text-[11px] text-ink-subtle">
                          {item.group}
                        </span>
                      </Command.Item>
                    );
                  })}
                </Command.Group>

                <Command.Group heading="Pinned Tools">
                  {tools.map((tool) => (
                    <Command.Item
                      key={tool.tool_name}
                      value={`tool ${tool.tool_name} ${tool.downstream_system}`}
                      onSelect={() =>
                        navigate(
                          `/tools?q=${encodeURIComponent(tool.tool_name)}`,
                        )
                      }
                    >
                      <Lock className="h-3.5 w-3.5 shrink-0" />
                      <span className="flex-1 truncate font-mono text-[12px] text-ink">
                        {tool.tool_name}
                      </span>
                      <StatusBadge
                        label={tool.tampered ? "Tampered" : tool.access_mode}
                        tone={
                          tool.tampered
                            ? "rose"
                            : tool.access_mode === "HITL_WRITE"
                              ? "amber"
                              : "slate"
                        }
                        mono
                        dot={false}
                      />
                    </Command.Item>
                  ))}
                </Command.Group>

                <Command.Group heading="Principals">
                  {personas.map((p) => (
                    <Command.Item
                      key={p.id}
                      value={`principal ${p.name} ${p.email} ${p.roleLabel}`}
                      onSelect={() =>
                        navigate(
                          `/playground?principal=${encodeURIComponent(p.id)}`,
                        )
                      }
                    >
                      <User className="h-3.5 w-3.5 shrink-0" />
                      <span className="text-ink">{p.name}</span>
                      <span className="flex-1 truncate font-mono text-[11px] text-ink-subtle">
                        {p.email}
                      </span>
                      <span className="text-[11px] text-ink-subtle">
                        {p.roleLabel}
                      </span>
                    </Command.Item>
                  ))}
                </Command.Group>

                <Command.Group heading="Recent Audit Events">
                  {auditEvents.slice(0, 6).map((ev) => (
                    <Command.Item
                      key={ev.event_id}
                      value={`audit ${ev.event_id} ${ev.tool_name} ${ev.human_principal}`}
                      onSelect={() =>
                        navigate(
                          `/audit-logs?event=${encodeURIComponent(ev.event_id)}`,
                        )
                      }
                    >
                      <Activity className="h-3.5 w-3.5 shrink-0" />
                      <span className="flex-1 truncate font-mono text-[11.5px] text-ink">
                        {ev.tool_name} · {ev.human_principal}
                      </span>
                      <StatusBadge
                        label={ev.allow_deny}
                        tone={toneForStatus(ev.allow_deny)}
                        mono
                        dot={false}
                      />
                    </Command.Item>
                  ))}
                </Command.Group>
              </Command.List>
            </Command>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}

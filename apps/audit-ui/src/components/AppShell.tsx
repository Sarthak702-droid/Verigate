"use client";

import type { ReactNode } from "react";
import { Toaster } from "sonner";
import { AdminAuthGate } from "./AdminAuthGate";
import { CommandPalette } from "./CommandPalette";
import { ConsoleProvider, useConsole } from "./ConsoleStore";
import { Sidebar } from "./Sidebar";

function ShellInner({ children }: { children: ReactNode }) {
  const { theme } = useConsole();
  return (
    <>
      <div className="flex min-h-screen flex-col bg-canvas lg:flex-row">
        <Sidebar />
        <main
          id="main-content"
          className="min-w-0 flex-1 overflow-x-hidden px-4 py-5 sm:px-6 lg:px-8 lg:py-6 print:p-0"
        >
          {children}
        </main>
      </div>
      <CommandPalette />
      <Toaster
        theme={theme}
        position="bottom-right"
        richColors
        toastOptions={{
          className:
            "font-sans text-[12.5px] border border-line bg-surface text-ink",
        }}
      />
    </>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <AdminAuthGate>
      <ConsoleProvider>
        <ShellInner>{children}</ShellInner>
      </ConsoleProvider>
    </AdminAuthGate>
  );
}

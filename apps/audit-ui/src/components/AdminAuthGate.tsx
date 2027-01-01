"use client";

import { useState, type ReactNode } from "react";
import { BrandMark } from "./ui";

/**
 * Optional access gate for VPC deployments.
 * Enable by setting NEXT_PUBLIC_REQUIRE_ADMIN_AUTH=true
 * and NEXT_PUBLIC_ADMIN_ACCESS_TOKEN=<secret>.
 */
export function AdminAuthGate({ children }: { children: ReactNode }) {
  const required = process.env.NEXT_PUBLIC_REQUIRE_ADMIN_AUTH === "true";
  const expected = process.env.NEXT_PUBLIC_ADMIN_ACCESS_TOKEN || "verigate-admin";
  const [input, setInput] = useState("");
  const [unlocked, setUnlocked] = useState(
    () =>
      !required ||
      (typeof window !== "undefined" &&
        window.sessionStorage.getItem("vg_admin_auth") === "1"),
  );
  const [err, setErr] = useState("");

  if (!required || unlocked) {
    return <>{children}</>;
  }

  return (
    <div className="flex min-h-screen w-full items-center justify-center bg-canvas p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (input === expected) {
            window.sessionStorage.setItem("vg_admin_auth", "1");
            setUnlocked(true);
          } else {
            setErr("Invalid access token.");
          }
        }}
        className="vg-card w-full max-w-xs space-y-4 p-5"
      >
        <div className="flex items-center gap-2">
          <BrandMark size="sm" />
          <h1 className="text-[15px] font-semibold tracking-[-0.02em] text-ink">
            Verigate
          </h1>
        </div>

        <p className="text-[12.5px] leading-relaxed text-ink-muted">
          Enter your access token to open the governance console.
        </p>

        <div className="space-y-1.5">
          <label
            htmlFor="admin-access-token"
            className="block text-[12px] font-medium text-ink"
          >
            Access token
          </label>
          <input
            id="admin-access-token"
            type="password"
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              if (err) setErr("");
            }}
            placeholder="••••••••"
            autoFocus
            className="input-clean h-9"
          />
          {err && (
            <div
              role="alert"
              className="text-[12px] font-medium text-rose-600 dark:text-rose-400"
            >
              {err}
            </div>
          )}
        </div>

        <button type="submit" className="btn-primary h-9 w-full">
          Continue
        </button>
      </form>
    </div>
  );
}

import { Injectable } from "@nestjs/common";
import { randomUUID } from "node:crypto";
import type { Response } from "express";

export interface SessionRecord {
  id: string;
  tenantId: string;
  principalSub: string;
  createdAt: string;
  lastSeenAt: string;
  sseResponses: Set<Response>;
}

export interface SessionLookupResult {
  session?: SessionRecord;
  forbidden?: boolean;
}

/**
 * Tenant- and principal-bound MCP Streamable HTTP session registry.
 * Rate-limit and token-budget counters are intentionally NOT stored here
 * so terminating a session (DELETE /mcp) can never reset user quotas.
 */
@Injectable()
export class SessionManagerService {
  private readonly sessions = new Map<string, SessionRecord>();

  createOrGet(
    sessionId: string | undefined,
    tenantId: string,
    principalSub: string,
  ): SessionLookupResult {
    const id = sessionId && sessionId.trim().length > 0 ? sessionId.trim() : randomUUID();
    const existing = this.sessions.get(id);
    if (existing) {
      if (existing.tenantId !== tenantId || existing.principalSub !== principalSub) {
        return { forbidden: true };
      }
      existing.lastSeenAt = new Date().toISOString();
      return { session: existing };
    }

    const now = new Date().toISOString();
    const rec: SessionRecord = {
      id,
      tenantId,
      principalSub,
      createdAt: now,
      lastSeenAt: now,
      sseResponses: new Set(),
    };
    this.sessions.set(id, rec);
    return { session: rec };
  }

  attachSse(
    sessionId: string | undefined,
    tenantId: string,
    principalSub: string,
    res: Response,
  ): SessionLookupResult {
    const lookup = this.createOrGet(sessionId, tenantId, principalSub);
    if (lookup.forbidden || !lookup.session) {
      return { forbidden: true };
    }
    const rec = lookup.session;
    rec.sseResponses.add(res);
    res.on("close", () => {
      rec.sseResponses.delete(res);
    });
    return { session: rec };
  }

  /**
   * Sends SSE events strictly to sessions owned by the matching tenant & authorized principals.
   * Prevents cross-user / cross-tenant HITL notification leakage.
   */
  sendToPrincipals(
    eventName: string,
    data: unknown,
    scope: { tenantId: string; principals: string[] },
  ): number {
    const allowed = new Set(scope.principals.filter(Boolean).map((p) => p.toLowerCase()));
    if (allowed.size === 0) return 0;

    const eventId = randomUUID();
    const frame = `id: ${eventId}\nevent: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    let delivered = 0;

    for (const rec of this.sessions.values()) {
      if (rec.tenantId !== scope.tenantId) continue;
      if (!allowed.has(rec.principalSub.toLowerCase())) continue;
      for (const res of rec.sseResponses) {
        try {
          res.write(frame);
          delivered += 1;
        } catch {
          rec.sseResponses.delete(res);
        }
      }
    }
    return delivered;
  }

  terminate(
    sessionId: string,
    tenantId: string,
    principalSub: string,
  ): { ok: boolean; status: "terminated" | "not_found" | "forbidden" } {
    const rec = this.sessions.get(sessionId);
    if (!rec) return { ok: false, status: "not_found" };
    if (rec.tenantId !== tenantId || rec.principalSub !== principalSub) {
      return { ok: false, status: "forbidden" };
    }
    for (const res of rec.sseResponses) {
      try {
        res.end();
      } catch {
        // ignore closed streams
      }
    }
    this.sessions.delete(sessionId);
    return { ok: true, status: "terminated" };
  }
}

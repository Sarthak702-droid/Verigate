import { Injectable } from "@nestjs/common";
import { randomUUID } from "node:crypto";
import type { Response } from "express";

interface SessionRecord {
  id: string;
  principal: string;
  createdAt: string;
  sseResponses: Set<Response>;
}

@Injectable()
export class SessionManagerService {
  private readonly sessions = new Map<string, SessionRecord>();

  createOrGet(sessionId: string | undefined, principal: string): SessionRecord {
    const id = sessionId && sessionId.trim().length > 0 ? sessionId.trim() : randomUUID();
    let rec = this.sessions.get(id);
    if (!rec) {
      rec = {
        id,
        principal,
        createdAt: new Date().toISOString(),
        sseResponses: new Set(),
      };
      this.sessions.set(id, rec);
    }
    return rec;
  }

  attachSse(sessionId: string, res: Response): void {
    const rec = this.createOrGet(sessionId, "stream-subscriber");
    rec.sseResponses.add(res);
    res.on("close", () => {
      rec.sseResponses.delete(res);
    });
  }

  broadcast(eventName: string, data: unknown): void {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const rec of this.sessions.values()) {
      for (const res of rec.sseResponses) {
        try {
          res.write(frame);
        } catch {
          rec.sseResponses.delete(res);
        }
      }
    }
  }

  terminate(sessionId: string): boolean {
    const rec = this.sessions.get(sessionId);
    if (!rec) return false;
    for (const res of rec.sseResponses) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    this.sessions.delete(sessionId);
    return true;
  }
}

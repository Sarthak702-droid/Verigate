import { Injectable } from "@nestjs/common";

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

interface BreakerRecord {
  state: CircuitState;
  failureCount: number;
  successCount: number;
  openedAt: number;
}

/**
 * Finite State Machine circuit breaker (CLOSED -> OPEN -> HALF_OPEN)
 * protecting downstream CRM/ERP systems from cascading outages.
 */
@Injectable()
export class CircuitBreakerService {
  private readonly breakers = new Map<string, BreakerRecord>();
  private readonly failureThreshold = 3;
  private readonly cooldownMs = 30_000;

  private getKey(tenantId: string, systemName: string): string {
    return `cb:downstream:${tenantId}:${systemName}`;
  }

  private getRecord(tenantId: string, systemName: string): BreakerRecord {
    const key = this.getKey(tenantId, systemName);
    let rec = this.breakers.get(key);
    if (!rec) {
      rec = { state: "CLOSED", failureCount: 0, successCount: 0, openedAt: 0 };
      this.breakers.set(key, rec);
    }
    if (rec.state === "OPEN" && Date.now() - rec.openedAt >= this.cooldownMs) {
      rec.state = "HALF_OPEN";
      rec.successCount = 0;
    }
    return rec;
  }

  canExecute(tenantId: string, systemName: string): boolean {
    const rec = this.getRecord(tenantId, systemName);
    return rec.state !== "OPEN";
  }

  recordSuccess(tenantId: string, systemName: string): void {
    const rec = this.getRecord(tenantId, systemName);
    rec.failureCount = 0;
    rec.successCount += 1;
    if (rec.state === "HALF_OPEN") {
      rec.state = "CLOSED";
    }
  }

  recordFailure(tenantId: string, systemName: string): void {
    const rec = this.getRecord(tenantId, systemName);
    rec.failureCount += 1;
    if (rec.failureCount >= this.failureThreshold) {
      rec.state = "OPEN";
      rec.openedAt = Date.now();
    }
  }

  getState(tenantId: string, systemName: string): BreakerRecord {
    return { ...this.getRecord(tenantId, systemName) };
  }

  listAll(): Record<string, BreakerRecord> {
    const out: Record<string, BreakerRecord> = {};
    for (const [k, v] of this.breakers.entries()) {
      out[k] = { ...v };
    }
    return out;
  }
}

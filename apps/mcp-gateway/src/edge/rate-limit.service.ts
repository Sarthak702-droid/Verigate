import { Injectable } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";
import { StateStoreService } from "../storage/state-store.service";

@Injectable()
export class RateLimitService {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly store: StateStoreService,
  ) {}

  checkAndConsume(principal: string, estimatedTokens = 500): {
    allowed: boolean;
    reason?: string;
  } {
    const windowKey = `rl:user:${this.cfg.config.defaultTenantId}:${principal}`;
    const underFreq = this.store.checkSlidingWindowRateLimit(
      windowKey,
      this.cfg.config.rateLimitRequestsPerMin,
      60_000,
    );
    if (!underFreq) {
      return {
        allowed: false,
        reason: `Per-principal rate limit exceeded (${this.cfg.config.rateLimitRequestsPerMin} req/min).`,
      };
    }

    const underBudget = this.store.consumeTokenBudget(
      principal,
      estimatedTokens,
      this.cfg.config.rateLimitDailyTokenBudget,
    );
    if (!underBudget) {
      return {
        allowed: false,
        reason: `Daily token spend budget exceeded (${this.cfg.config.rateLimitDailyTokenBudget} tokens/day).`,
      };
    }
    return { allowed: true };
  }
}

import { Injectable } from "@nestjs/common";
import { GatewayConfigService } from "../config/gateway-config.service";

export interface PaginationResult<T> {
  items: T[];
  pagination: {
    showing: number;
    total_matched: number;
    hard_cap: number;
    requested_limit: number;
    clamped: boolean;
    next_cursor: string | null;
    summary: string;
  };
}

/**
 * Deterministic keyset pagination clamper (hard cap 25–50 rows).
 * Eliminates Denial-of-Wallet and context-window overflow from unbounded queries.
 */
@Injectable()
export class PaginationClamperService {
  constructor(private readonly cfg: GatewayConfigService) {}

  clampAndPaginate<T>(
    rows: T[],
    requestedLimit: number | undefined,
    toolCap: number,
    cursor?: string | null,
  ): PaginationResult<T> {
    const hardCap = Math.min(50, Math.max(1, Math.min(toolCap, this.cfg.config.paginationHardCap)));
    const rawLimit =
      typeof requestedLimit === "number" && Number.isFinite(requestedLimit) && requestedLimit > 0
        ? Math.floor(requestedLimit)
        : hardCap;
    const effectiveLimit = Math.min(rawLimit, hardCap);
    const clamped = rawLimit > hardCap;

    let offset = 0;
    if (cursor && typeof cursor === "string") {
      try {
        const decoded = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as {
          offset?: number;
        };
        if (typeof decoded.offset === "number" && decoded.offset >= 0) {
          offset = decoded.offset;
        }
      } catch {
        offset = 0;
      }
    }

    const slice = rows.slice(offset, offset + effectiveLimit);
    const nextOffset = offset + slice.length;
    const nextCursor =
      nextOffset < rows.length
        ? Buffer.from(JSON.stringify({ offset: nextOffset }), "utf8").toString("base64url")
        : null;

    return {
      items: slice,
      pagination: {
        showing: slice.length,
        total_matched: rows.length,
        hard_cap: hardCap,
        requested_limit: rawLimit,
        clamped,
        next_cursor: nextCursor,
        summary: `Showing ${slice.length} of ${rows.length} | Hard cap: ${hardCap} rows${
          clamped ? ` (clamped from ${rawLimit})` : ""
        }`,
      },
    };
  }
}

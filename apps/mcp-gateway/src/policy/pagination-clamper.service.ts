import { BadRequestException, Injectable } from "@nestjs/common";
import { constantTimeHexEqual, hmacSha256Hex } from "@verigate/shared-types";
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
 * Deterministic keyset pagination clamper (hard cap 25–50 rows) with
 * HMAC-SHA256 signed opaque cursors and maxCursorOffset loop protection.
 * Eliminates Denial-of-Wallet, context-window overflow & cursor forgery.
 */
@Injectable()
export class PaginationClamperService {
  constructor(private readonly cfg: GatewayConfigService) {}

  signCursor(offset: number, scope = "default"): string {
    const safeOffset = Math.max(0, Math.floor(offset));
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const payload = Buffer.from(
      JSON.stringify({ o: safeOffset, s: scope, exp }),
      "utf8",
    ).toString("base64url");
    const sig = hmacSha256Hex(this.cfg.config.hitlHmacSecret, payload);
    return `${payload}.${sig}`;
  }

  verifyCursor(cursor: string, scope = "default"): number {
    const parts = cursor.split(".");
    if (parts.length !== 2) {
      throw new BadRequestException("Invalid pagination cursor format");
    }
    const [payload, sig] = parts;
    const expected = hmacSha256Hex(this.cfg.config.hitlHmacSecret, payload);
    if (!constantTimeHexEqual(sig, expected)) {
      throw new BadRequestException("Invalid pagination cursor signature");
    }

    let decoded: { o?: number; s?: string; exp?: number };
    try {
      decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
        o?: number;
        s?: string;
        exp?: number;
      };
    } catch {
      throw new BadRequestException("Malformed pagination cursor payload");
    }

    if (decoded.s !== scope) {
      throw new BadRequestException("Pagination cursor scope mismatch");
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof decoded.exp !== "number" || decoded.exp < nowSec) {
      throw new BadRequestException("Pagination cursor expired");
    }
    if (typeof decoded.o !== "number" || !Number.isInteger(decoded.o) || decoded.o < 0) {
      throw new BadRequestException("Invalid pagination cursor offset");
    }
    if (decoded.o > this.cfg.config.maxCursorOffset) {
      throw new BadRequestException(
        `Pagination depth limit exceeded (max offset ${this.cfg.config.maxCursorOffset})`,
      );
    }
    return decoded.o;
  }

  clampAndPaginate<T>(
    rows: T[],
    requestedLimit: number | undefined,
    toolCap: number,
    cursor?: string | null,
    scope = "tool_read",
  ): PaginationResult<T> {
    const hardCap = Math.min(50, Math.max(1, Math.min(toolCap, this.cfg.config.paginationHardCap)));
    const rawLimit =
      typeof requestedLimit === "number" && Number.isFinite(requestedLimit) && requestedLimit > 0
        ? Math.floor(requestedLimit)
        : hardCap;
    const effectiveLimit = Math.min(rawLimit, hardCap);
    const clamped = rawLimit > hardCap;

    const offset = cursor && typeof cursor === "string" ? this.verifyCursor(cursor, scope) : 0;

    const slice = rows.slice(offset, offset + effectiveLimit);
    const nextOffset = offset + slice.length;
    const hasMore = nextOffset < rows.length && nextOffset <= this.cfg.config.maxCursorOffset;
    const nextCursor = hasMore ? this.signCursor(nextOffset, scope) : null;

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

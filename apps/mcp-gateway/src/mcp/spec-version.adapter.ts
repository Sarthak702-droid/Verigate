import { Injectable } from "@nestjs/common";

export const SUPPORTED_MCP_REVISIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
] as const;

export type SupportedMcpRevision = (typeof SUPPORTED_MCP_REVISIONS)[number];

/**
 * Protocol Abstraction Adapter insulating business logic from the bi-annual
 * Model Context Protocol (MCP) specification revision cycle.
 */
@Injectable()
export class SpecVersionAdapter {
  negotiate(requested?: string): SupportedMcpRevision {
    if (requested && (SUPPORTED_MCP_REVISIONS as readonly string[]).includes(requested)) {
      return requested as SupportedMcpRevision;
    }
    return "2025-11-25";
  }

  supportsStreamableHttp(revision: SupportedMcpRevision): boolean {
    return revision === "2025-11-25" || revision === "2025-06-18" || revision === "2025-03-26";
  }

  supportsClientIdMetadata(revision: SupportedMcpRevision): boolean {
    return revision === "2025-11-25";
  }
}

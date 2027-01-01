export interface ConnectorReadContext {
  tenantId: string;
  humanPrincipal: string;
  idpGroups: string[];
  delegatedToken?: string;
  limit: number;
  cursor?: string | null;
}

export interface ConnectorDiffPreview {
  resourceId: string | null;
  diff: Record<string, unknown>;
  blastRadius: string;
}

export interface McpDownstreamConnector {
  readonly systemName: string;
  readonly supportsOboRfc8693: boolean;
  healthCheck(): Promise<boolean>;
  read(
    operation: string,
    args: Record<string, unknown>,
    ctx: ConnectorReadContext,
  ): Promise<Array<Record<string, unknown>>>;
  buildDiffPreview?(
    operation: string,
    args: Record<string, unknown>,
  ): Promise<ConnectorDiffPreview>;
  executeWrite?(
    operation: string,
    args: Record<string, unknown>,
    idempotencyKey: string,
  ): Promise<Record<string, unknown>>;
}

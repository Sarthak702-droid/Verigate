import {
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  Post,
  Req,
  Res,
} from "@nestjs/common";
import type { Request, Response } from "express";
import { MCP_ERROR_CODES, sha256Hex } from "@verigate/shared-types";
import { JwksVerifierService, type AuthenticatedPrincipal } from "../auth/jwks-verifier.service";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";
import { GatewayConfigService } from "../config/gateway-config.service";
import { JsonRpcRouterService, type JsonRpcRequest } from "./json-rpc.router";
import { SessionManagerService } from "./session-manager.service";
import { SUPPORTED_MCP_REVISIONS, SpecVersionAdapter } from "./spec-version.adapter";

@Controller("mcp")
export class StreamableHttpController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly jwks: JwksVerifierService,
    private readonly router: JsonRpcRouterService,
    private readonly sessions: SessionManagerService,
    private readonly audit: TwelveFieldLoggerService,
    private readonly specAdapter: SpecVersionAdapter,
  ) {}

  private isOriginAllowed(origin: string | undefined): boolean {
    if (!origin) return true; // Non-browser CLI/desktop MCP clients omit Origin
    return this.cfg.config.allowedOrigins.includes(origin);
  }

  private rejectOrigin(res: Response, id: unknown = null) {
    return res.status(403).json({
      jsonrpc: "2.0",
      id: id ?? null,
      error: {
        code: MCP_ERROR_CODES.FORBIDDEN_RBAC.jsonRpcCode,
        message: "Origin header rejected by gateway allowlist (DNS rebinding protection).",
        data: { error_code: "FORBIDDEN_ORIGIN" },
      },
    });
  }

  private async authenticateRequest(
    authHeader: string | undefined,
    requestId: string,
    targetLabel: string,
    res: Response,
    id: unknown = null,
  ): Promise<AuthenticatedPrincipal | null> {
    try {
      return await this.jwks.verifyBearerToken(authHeader);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Unauthorized";
      await this.audit.log({
        agent_client_id: "unauthenticated-client",
        human_principal: "anonymous",
        delegation_chain: {
          idp_provider: this.cfg.config.idpProvider,
          issuer: this.cfg.config.oauthIssuer,
          subject: "anonymous",
          email: "anonymous",
          groups: [],
          token_mode: "SCOPED_GROUP_SERVICE_ACCOUNT",
          delegated_scope: "none",
          request_id: requestId,
        },
        tool_name: targetLabel,
        sanitized_param_hash: sha256Hex("{}"),
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: "oauth2_pkce_v1",
        allow_deny: "DENY",
        decision_reason: msg.slice(0, 512),
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: 1,
      });
      // RFC 9728 OAuth 2.0 Protected Resource Metadata discovery header
      res.setHeader(
        "WWW-Authenticate",
        `Bearer resource_metadata="${this.cfg.config.publicBaseUrl}/.well-known/oauth-protected-resource"`,
      );
      res.status(401).json({
        jsonrpc: "2.0",
        id: id ?? null,
        error: {
          code: MCP_ERROR_CODES.UNAUTHENTICATED.jsonRpcCode,
          message: msg,
          data: { error_code: MCP_ERROR_CODES.UNAUTHENTICATED.code },
        },
      });
      return null;
    }
  }

  @Post()
  async handlePost(
    @Headers("authorization") authHeader: string | undefined,
    @Headers("mcp-session-id") sessionIdHeader: string | undefined,
    @Headers("mcp-protocol-version") protocolHeader: string | undefined,
    @Headers("origin") originHeader: string | undefined,
    @Req() req: Request & { requestId?: string },
    @Body() rpcBody: JsonRpcRequest,
    @Res() res: Response,
  ) {
    if (!this.isOriginAllowed(originHeader)) {
      return this.rejectOrigin(res, rpcBody?.id);
    }

    if (
      protocolHeader &&
      !(SUPPORTED_MCP_REVISIONS as readonly string[]).includes(protocolHeader)
    ) {
      return res.status(400).json({
        jsonrpc: "2.0",
        id: rpcBody?.id ?? null,
        error: {
          code: -32600,
          message: `Unsupported MCP-Protocol-Version '${protocolHeader}'. Supported: ${SUPPORTED_MCP_REVISIONS.join(", ")}.`,
        },
      });
    }

    const requestId = req.requestId || String(req.headers["x-request-id"] || "req-unknown");
    const targetLabel = String(rpcBody?.params?.name || rpcBody?.method || "mcp");
    const principal = await this.authenticateRequest(
      authHeader,
      requestId,
      targetLabel,
      res,
      rpcBody?.id,
    );
    if (!principal) return;

    const tenantId = this.cfg.config.defaultTenantId;
    const ownerSub = principal.sub || principal.email;
    const lookup = this.sessions.createOrGet(sessionIdHeader, tenantId, ownerSub);
    if (lookup.forbidden || !lookup.session) {
      return res.status(403).json({
        jsonrpc: "2.0",
        id: rpcBody?.id ?? null,
        error: {
          code: MCP_ERROR_CODES.FORBIDDEN_RBAC.jsonRpcCode,
          message: "Session ID is bound to a different authenticated principal or tenant.",
          data: { error_code: "FORBIDDEN_SESSION_OWNER" },
        },
      });
    }

    res.setHeader("Mcp-Session-Id", lookup.session.id);
    res.setHeader("MCP-Protocol-Version", this.specAdapter.negotiate(protocolHeader));

    // Notifications return HTTP 202 with no JSON-RPC body per Streamable HTTP spec
    if (rpcBody?.method === "notifications/initialized") {
      return res.status(202).send();
    }

    const result = await this.router.handle(rpcBody || {}, principal, requestId);
    return res.status(result.httpStatus).json(result.body);
  }

  /** Authenticated Streamable HTTP SSE channel scoped strictly to the caller's session */
  @Get()
  async handleSse(
    @Headers("authorization") authHeader: string | undefined,
    @Headers("mcp-session-id") sessionIdHeader: string | undefined,
    @Headers("origin") originHeader: string | undefined,
    @Req() req: Request & { requestId?: string },
    @Res() res: Response,
  ) {
    if (!this.isOriginAllowed(originHeader)) {
      return this.rejectOrigin(res, null);
    }

    const requestId = req.requestId || String(req.headers["x-request-id"] || "req-sse");
    const principal = await this.authenticateRequest(authHeader, requestId, "mcp:sse", res, null);
    if (!principal) return;

    const tenantId = this.cfg.config.defaultTenantId;
    const ownerSub = principal.sub || principal.email;
    const attached = this.sessions.attachSse(sessionIdHeader, tenantId, ownerSub, res);
    if (attached.forbidden || !attached.session) {
      return res.status(403).json({
        error: "FORBIDDEN_SESSION_OWNER",
        message: "Cannot subscribe to an SSE session owned by another principal.",
      });
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("Mcp-Session-Id", attached.session.id);
    res.flushHeaders?.();

    res.write(
      `event: connected\ndata: ${JSON.stringify({ session_id: attached.session.id, protocol: "streamable-http" })}\n\n`,
    );

    const heartbeat = setInterval(() => {
      try {
        res.write(": keepalive\n\n");
      } catch {
        clearInterval(heartbeat);
      }
    }, 15_000);
    res.on("close", () => clearInterval(heartbeat));
  }

  /** Terminates ONLY the caller's own session; rate-limit counters remain intact. */
  @Delete()
  async handleDelete(
    @Headers("authorization") authHeader: string | undefined,
    @Headers("mcp-session-id") sessionIdHeader: string | undefined,
    @Headers("origin") originHeader: string | undefined,
    @Req() req: Request & { requestId?: string },
    @Res() res: Response,
  ) {
    if (!this.isOriginAllowed(originHeader)) {
      return this.rejectOrigin(res, null);
    }

    const requestId = req.requestId || String(req.headers["x-request-id"] || "req-del");
    const principal = await this.authenticateRequest(
      authHeader,
      requestId,
      "mcp:session_delete",
      res,
      null,
    );
    if (!principal) return;

    if (!sessionIdHeader) {
      return res.status(400).json({ ok: false, message: "Missing Mcp-Session-Id header." });
    }

    const outcome = this.sessions.terminate(
      sessionIdHeader,
      this.cfg.config.defaultTenantId,
      principal.sub || principal.email,
    );
    if (outcome.status === "forbidden") {
      return res.status(403).json({
        ok: false,
        error: "FORBIDDEN_SESSION_OWNER",
        message: "Cannot terminate a session owned by another principal.",
      });
    }
    return res.status(outcome.ok ? 200 : 404).json({
      ok: outcome.ok,
      session_id: sessionIdHeader,
      quotas_preserved: true,
    });
  }
}

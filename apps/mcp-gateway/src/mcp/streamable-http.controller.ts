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
import { JwksVerifierService } from "../auth/jwks-verifier.service";
import { TwelveFieldLoggerService } from "../audit/twelve-field-logger.service";
import { GatewayConfigService } from "../config/gateway-config.service";
import { JsonRpcRouterService, type JsonRpcRequest } from "./json-rpc.router";
import { SessionManagerService } from "./session-manager.service";

@Controller("mcp")
export class StreamableHttpController {
  constructor(
    private readonly cfg: GatewayConfigService,
    private readonly jwks: JwksVerifierService,
    private readonly router: JsonRpcRouterService,
    private readonly sessions: SessionManagerService,
    private readonly audit: TwelveFieldLoggerService,
  ) {}

  @Post()
  async handlePost(
    @Headers("authorization") authHeader: string | undefined,
    @Headers("mcp-session-id") sessionIdHeader: string | undefined,
    @Req() req: Request & { requestId?: string },
    @Body() rpcBody: JsonRpcRequest,
    @Res() res: Response,
  ) {
    const requestId = req.requestId || String(req.headers["x-request-id"] || "req-unknown");
    let principal;
    try {
      principal = await this.jwks.verifyBearerToken(authHeader);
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
        tool_name: String(rpcBody?.params?.name || rpcBody?.method || "mcp"),
        sanitized_param_hash: sha256Hex("{}"),
        resource_id: null,
        normalized_action: "DENY",
        policy_id_version: "oauth2_pkce_v1",
        allow_deny: "DENY",
        decision_reason: msg,
        execution_outcome: "BLOCKED_RBAC",
        latency_ms: 1,
      });
      res.setHeader(
        "WWW-Authenticate",
        `Bearer resource_metadata="${this.cfg.config.publicBaseUrl}/.well-known/oauth-protected-resource"`,
      );
      return res.status(401).json({
        jsonrpc: "2.0",
        id: rpcBody?.id ?? null,
        error: {
          code: MCP_ERROR_CODES.UNAUTHENTICATED.jsonRpcCode,
          message: msg,
          data: { error_code: MCP_ERROR_CODES.UNAUTHENTICATED.code },
        },
      });
    }

    const session = this.sessions.createOrGet(sessionIdHeader, principal.email);
    res.setHeader("Mcp-Session-Id", session.id);

    const result = await this.router.handle(rpcBody || {}, principal, requestId);
    return res.status(result.httpStatus).json(result.body);
  }

  /** Streamable HTTP persistent SSE channel for async HITL resolution notifications */
  @Get()
  handleSse(
    @Headers("mcp-session-id") sessionIdHeader: string | undefined,
    @Res() res: Response,
  ) {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const session = this.sessions.createOrGet(sessionIdHeader, "sse-listener");
    this.sessions.attachSse(session.id, res);
    res.write(
      `event: connected\ndata: ${JSON.stringify({ session_id: session.id, protocol: "streamable-http" })}\n\n`,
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

  @Delete()
  handleDelete(@Headers("mcp-session-id") sessionIdHeader: string | undefined) {
    if (!sessionIdHeader) return { ok: false, message: "Missing Mcp-Session-Id header" };
    return { ok: this.sessions.terminate(sessionIdHeader), session_id: sessionIdHeader };
  }
}

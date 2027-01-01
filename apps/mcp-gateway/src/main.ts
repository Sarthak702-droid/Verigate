import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { Logger } from "@nestjs/common";
import { json, urlencoded } from "express";
import type { NextFunction, Request, Response } from "express";
import { AppModule } from "./app.module";
import { GatewayConfigService } from "./config/gateway-config.service";

async function bootstrap() {
  const app = await NestFactory.create(AppModule, {
    logger: ["log", "warn", "error"],
    rawBody: true,
    bodyParser: false,
  });
  const cfg = app.get(GatewayConfigService);

  const captureRawBody = (req: Request & { rawBody?: Buffer }, _res: Response, buf: Buffer) => {
    if (buf && buf.length > 0) {
      req.rawBody = Buffer.from(buf);
    }
  };

  // Explicit 1MB body caps + rawBody capture for Slack/webhook HMAC verification (Issue #7)
  app.use(json({ limit: "1mb", verify: captureRawBody }));
  app.use(urlencoded({ extended: true, limit: "1mb", verify: captureRawBody }));

  // Baseline security headers at gateway layer (in addition to Caddy edge)
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    next();
  });

  const allowedOrigins = new Set(cfg.config.allowedOrigins);
  app.enableCors({
    origin: (origin, callback) => {
      // Allow non-browser requests with no Origin header (e.g., CLI/mTLS/MCP hosts)
      if (!origin) return callback(null, true);
      if (allowedOrigins.has(origin)) return callback(null, true);
      return callback(new Error(`Origin not allowed by CORS policy: ${origin}`), false);
    },
    credentials: true,
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "Mcp-Session-Id",
      "MCP-Protocol-Version",
      "X-Request-Id",
      "X-Slack-Request-Timestamp",
      "X-Slack-Signature",
    ],
    exposedHeaders: ["Mcp-Session-Id", "X-Request-Id"],
  });

  await app.listen(cfg.config.port, "0.0.0.0");
  const logger = new Logger("VerigateGateway");
  logger.log(
    `Verigate Zero-Trust MCP Gateway listening on http://0.0.0.0:${cfg.config.port} (region=${cfg.config.residencyRegion}, storage=${cfg.config.storageMode})`,
  );
  logger.log(`Streamable HTTP endpoint: ${cfg.config.mcpResourceUri}`);
  logger.log(
    `OAuth 2.1 Discovery: ${cfg.config.publicBaseUrl}/.well-known/oauth-authorization-server`,
  );
}

void bootstrap();

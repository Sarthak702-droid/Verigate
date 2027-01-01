import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import { Logger } from "@nestjs/common";
import { AppModule } from "./app.module";
import { GatewayConfigService } from "./config/gateway-config.service";

async function bootstrap() {
  const app = await NestFactory.create(AppModule, { logger: ["log", "warn", "error"] });
  const cfg = app.get(GatewayConfigService);

  app.enableCors({
    origin: true,
    credentials: true,
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "Mcp-Session-Id",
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

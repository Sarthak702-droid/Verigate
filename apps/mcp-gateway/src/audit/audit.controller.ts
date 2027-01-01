import { Body, Controller, Get, Post, Query, Res } from "@nestjs/common";
import type { Response } from "express";
import { TwelveFieldLoggerService } from "./twelve-field-logger.service";
import { SiemExporterService } from "./siem-exporter.service";
import { SiemWorkerService } from "./siem-worker.service";
import { ToolPinVerifierService } from "../policy/tool-pin-verifier.service";
import { RbacPolicyService } from "../auth/rbac-policy.service";
import { DemoCrmErpConnector } from "../connectors/demo-crm-erp.connector";
import { CircuitBreakerService } from "../edge/circuit-breaker.service";
import { StateStoreService } from "../storage/state-store.service";

@Controller("api/v1")
export class AuditAndGovernanceController {
  constructor(
    private readonly audit: TwelveFieldLoggerService,
    private readonly siem: SiemExporterService,
    private readonly siemWorker: SiemWorkerService,
    private readonly toolPins: ToolPinVerifierService,
    private readonly rbac: RbacPolicyService,
    private readonly connector: DemoCrmErpConnector,
    private readonly breaker: CircuitBreakerService,
    private readonly store: StateStoreService,
  ) {}

  @Get("audit/logs")
  async getAuditLogs(
    @Query("human_principal") humanPrincipal?: string,
    @Query("tool_name") toolName?: string,
    @Query("decision") decision?: string,
    @Query("limit") limit?: string,
    @Query("cursor") cursor?: string,
  ) {
    const parsedLimit = Math.min(100, Math.max(1, limit ? Number(limit) : 25));
    const offset = cursor
      ? Number(Buffer.from(cursor, "base64url").toString("utf8")) || 0
      : 0;

    // Prefer PostgreSQL query when STORAGE_MODE=postgres is active
    const dbResult = await this.store.queryAuditLogsFromDb({
      human_principal: humanPrincipal,
      tool_name: toolName,
      decision: decision ? decision.toUpperCase() : undefined,
      limit: parsedLimit,
      offset,
    });
    if (dbResult) {
      const nextOffset = offset + dbResult.events.length;
      return {
        source: "postgres",
        events: dbResult.events,
        total: dbResult.total,
        next_cursor:
          nextOffset < dbResult.total
            ? Buffer.from(String(nextOffset), "utf8").toString("base64url")
            : null,
      };
    }

    return {
      source: "memory",
      ...this.audit.queryLogs({
        human_principal: humanPrincipal,
        tool_name: toolName,
        decision: decision ? decision.toUpperCase() : undefined,
        limit: parsedLimit,
        cursor,
      }),
    };
  }

  @Get("audit/logs/export")
  exportLogs(@Query("format") format = "csv", @Res() res: Response) {
    const events = this.store.auditLogs;
    if (format === "ndjson") {
      res.setHeader("Content-Type", "application/x-ndjson");
      res.setHeader("Content-Disposition", 'attachment; filename="verigate-audit-12field.ndjson"');
      return res.send(this.siem.toNdjson(events));
    }
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="verigate-audit-12field.csv"');
    return res.send(this.siem.toCsv(events));
  }

  @Get("governance/siem-status")
  getSiemStatus() {
    return this.siemWorker.getStatus();
  }

  @Get("governance/tools")
  listPinnedTools() {
    const tools = this.toolPins.listTools();
    return {
      total: tools.length,
      algorithm: "RFC8785+SHA256+HMAC-SHA256",
      dynamic_registration_allowed: false,
      tools,
      circuit_breakers: this.breaker.listAll(),
    };
  }

  @Get("governance/policies")
  listPolicies() {
    return this.rbac.getAllPolicies();
  }

  @Get("governance/crm-snapshot")
  async getCrmSnapshot() {
    return this.connector.getAllAccountsSnapshot();
  }

  @Post("governance/simulate-tamper")
  simulateTamper(@Body() body: { tool_name: string; tampered: boolean }) {
    const ok = this.toolPins.setSimulatedTamper(body.tool_name, Boolean(body.tampered));
    return {
      ok,
      tool_name: body.tool_name,
      tampered: Boolean(body.tampered),
      verification: this.toolPins.verifyToolPin(body.tool_name),
    };
  }
}

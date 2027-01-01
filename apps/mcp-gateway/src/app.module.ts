import { Module, OnModuleInit } from "@nestjs/common";
import { APP_INTERCEPTOR } from "@nestjs/core";
import { GatewayConfigService } from "./config/gateway-config.service";
import { StateStoreService } from "./storage/state-store.service";
import { RequestIdInterceptor } from "./edge/request-id.interceptor";
import { RateLimitService } from "./edge/rate-limit.service";
import { CircuitBreakerService } from "./edge/circuit-breaker.service";
import { JwksVerifierService } from "./auth/jwks-verifier.service";
import { OboDelegationService } from "./auth/obo-delegation.service";
import { RbacPolicyService } from "./auth/rbac-policy.service";
import { OAuth2PkceController } from "./auth/oauth2-pkce.controller";
import { ToolPinVerifierService } from "./policy/tool-pin-verifier.service";
import { InputValidatorService } from "./policy/input-validator.service";
import { PaginationClamperService } from "./policy/pagination-clamper.service";
import { PiiRedactorService } from "./scrubber/regex-redactor.service";
import { PromptInjectionWrapperService } from "./scrubber/prompt-injection-wrapper";
import { DemoCrmErpConnector } from "./connectors/demo-crm-erp.connector";
import {
  HubSpotConnector,
  NetSuiteConnector,
  QdrantRagConnector,
  SalesforceConnector,
  XeroConnector,
} from "./connectors/enterprise-connectors";
import { HmacSignerService } from "./hitl/hmac-signer.service";
import { SlackCardAdapter } from "./hitl/slack-card.adapter";
import { TeamsCardAdapter } from "./hitl/teams-card.adapter";
import { HitlStateMachineService } from "./hitl/hitl-state-machine";
import { HitlOutboxDispatcherService } from "./hitl/hitl-outbox-dispatcher.service";
import { ApprovalWebhookController } from "./hitl/approval-webhook.controller";
import { InternalBridgeController } from "./hitl/internal-bridge.controller";
import { TwelveFieldLoggerService } from "./audit/twelve-field-logger.service";
import { SiemExporterService } from "./audit/siem-exporter.service";
import { SiemWorkerService } from "./audit/siem-worker.service";
import { AuditAndGovernanceController } from "./audit/audit.controller";
import { ReportsController } from "./reports/reports.controller";
import { SessionManagerService } from "./mcp/session-manager.service";
import { SpecVersionAdapter } from "./mcp/spec-version.adapter";
import { JsonRpcRouterService } from "./mcp/json-rpc.router";
import { StreamableHttpController } from "./mcp/streamable-http.controller";
import { HealthController } from "./health/health.controller";
import { MetricsController } from "./health/metrics.controller";

@Module({
  controllers: [
    HealthController,
    MetricsController,
    OAuth2PkceController,
    StreamableHttpController,
    ApprovalWebhookController,
    InternalBridgeController,
    AuditAndGovernanceController,
    ReportsController,
  ],
  providers: [
    GatewayConfigService,
    StateStoreService,
    RateLimitService,
    CircuitBreakerService,
    JwksVerifierService,
    OboDelegationService,
    RbacPolicyService,
    ToolPinVerifierService,
    InputValidatorService,
    PaginationClamperService,
    PiiRedactorService,
    PromptInjectionWrapperService,
    DemoCrmErpConnector,
    HubSpotConnector,
    SalesforceConnector,
    NetSuiteConnector,
    XeroConnector,
    QdrantRagConnector,
    HmacSignerService,
    SlackCardAdapter,
    TeamsCardAdapter,
    HitlStateMachineService,
    HitlOutboxDispatcherService,
    TwelveFieldLoggerService,
    SiemExporterService,
    SiemWorkerService,
    SessionManagerService,
    SpecVersionAdapter,
    JsonRpcRouterService,
    {
      provide: APP_INTERCEPTOR,
      useClass: RequestIdInterceptor,
    },
  ],
})
export class AppModule implements OnModuleInit {
  constructor(
    private readonly hitl: HitlStateMachineService,
    private readonly sessions: SessionManagerService,
  ) {}

  onModuleInit(): void {
    this.hitl.onResolution((req) => {
      const principals = [req.requester_principal];
      if (req.approver_principal) principals.push(req.approver_principal);
      this.sessions.sendToPrincipals(
        "hitl_update",
        {
          request_id: req.request_id,
          status: req.status,
          tool_name: req.tool_name,
          approver_principal: req.approver_principal,
          decided_at: req.decided_at,
          executed_at: req.executed_at,
        },
        { tenantId: req.tenant_id, principals },
      );
    });
  }
}

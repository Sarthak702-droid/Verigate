import { Injectable } from "@nestjs/common";
import type { AuditEvent12Field } from "@verigate/shared-types";

function escapeCsvCell(val: unknown): string {
  const s = val === null || val === undefined ? "" : String(val);
  if (s.includes(",") || s.includes('"') || s.includes("\n")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

@Injectable()
export class SiemExporterService {
  toNdjson(events: AuditEvent12Field[]): string {
    return events.map((e) => JSON.stringify(e)).join("\n") + (events.length ? "\n" : "");
  }

  toCsv(events: AuditEvent12Field[]): string {
    const headers = [
      "event_id",
      "timestamp",
      "agent_client_id",
      "human_principal",
      "delegation_chain",
      "tool_name",
      "sanitized_param_hash",
      "resource_id",
      "normalized_action",
      "policy_id_version",
      "allow_deny",
      "decision_reason",
      "execution_outcome",
      "latency_ms",
      "pii_redacted_count",
      "records_impacted_count",
    ];
    const lines = [headers.join(",")];
    for (const e of events) {
      lines.push(
        [
          e.event_id,
          e.timestamp,
          e.agent_client_id,
          e.human_principal,
          JSON.stringify(e.delegation_chain),
          e.tool_name,
          e.sanitized_param_hash,
          e.resource_id ?? "",
          e.normalized_action,
          e.policy_id_version,
          e.allow_deny,
          e.decision_reason ?? "",
          e.execution_outcome,
          e.latency_ms,
          e.pii_redacted_count,
          e.records_impacted_count,
        ]
          .map(escapeCsvCell)
          .join(","),
      );
    }
    return lines.join("\n") + "\n";
  }
}

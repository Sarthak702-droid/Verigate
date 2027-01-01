-- Verigate — ClickHouse Analytical Audit Schema (Tier 2/3 High-Volume)

CREATE DATABASE IF NOT EXISTS mcp_analytics;

CREATE TABLE IF NOT EXISTS mcp_analytics.audit_logs_12field_ch (
    event_id UUID,
    tenant_id UUID,
    timestamp DateTime64(3, 'UTC'),
    agent_client_id LowCardinality(String),
    human_principal String,
    delegation_chain String,
    tool_name LowCardinality(String),
    sanitized_param_hash FixedString(64),
    resource_id String,
    normalized_action LowCardinality(String),
    policy_id_version LowCardinality(String),
    allow_deny LowCardinality(String),
    decision_reason String,
    execution_outcome LowCardinality(String),
    latency_ms UInt32,
    pii_redacted_count UInt32
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, timestamp, tool_name, human_principal)
TTL toDateTime(timestamp) + INTERVAL 365 DAY
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS mcp_analytics.daily_governance_stats (
    stat_date Date,
    tenant_id UUID,
    tool_name LowCardinality(String),
    total_calls UInt64,
    blocked_calls UInt64,
    pii_redacted_events UInt64,
    sum_latency UInt64,
    p95_latency_state AggregateFunction(quantiles(0.95), UInt32)
)
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMM(stat_date)
ORDER BY (tenant_id, stat_date, tool_name);

CREATE MATERIALIZED VIEW IF NOT EXISTS mcp_analytics.mv_daily_governance_stats
TO mcp_analytics.daily_governance_stats AS
SELECT
    toDate(timestamp) AS stat_date,
    tenant_id,
    tool_name,
    count() AS total_calls,
    countIf(allow_deny = 'DENY') AS blocked_calls,
    countIf(pii_redacted_count > 0) AS pii_redacted_events,
    sum(latency_ms) AS sum_latency,
    quantilesState(0.95)(latency_ms) AS p95_latency_state
FROM mcp_analytics.audit_logs_12field_ch
GROUP BY stat_date, tenant_id, tool_name;

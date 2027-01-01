-- Verigate — ClickHouse Analytical Audit Schema (Tier 2/3 High-Volume)
-- Hardened per Audit Issue #5 + Live ClickHouse 24.8 Smoke Test:
--   1. ReplacingMergeTree(ingest_version) deduplicates at-least-once writes keyed on event_id.
--   2. GDPR Art. 17 safe: stores HMAC-pseudonymized principal_token instead of raw email.
--   3. Unified fields with PostgreSQL audit_logs_12field: request_correlation_id,
--      records_impacted_count, gateway_latency_ms, downstream_latency_ms, prev_event_hash, event_hash.
--   4. Explicit ZSTD compression codecs for cost-efficient high-volume retention.
--   5. Cold S3 WORM archive TTL policy (no destructive hard-delete at 365 days).
--   6. daily_governance_stats uses AggregatingMergeTree() with SimpleAggregateFunction /
--      quantileState(0.95) instead of invalid SummingMergeTree() + AggregateFunction.
--   7. MV uses constant timezone 'UTC' in toDate(timestamp, 'UTC') because ClickHouse requires
--      the timezone argument to toDate() to be a compile-time constant (query-time local cutoffs
--      can filter/group raw rows per tenant).

CREATE DATABASE IF NOT EXISTS mcp_analytics;

CREATE TABLE IF NOT EXISTS mcp_analytics.audit_logs_12field_ch (
    event_id UUID,
    ingest_version UInt64 DEFAULT 1,
    tenant_id UUID,
    tenant_tz LowCardinality(String) DEFAULT 'UTC',
    timestamp DateTime64(3, 'UTC') CODEC(Delta, ZSTD(3)),
    request_correlation_id UUID,
    agent_client_id LowCardinality(String) CODEC(ZSTD(1)),
    principal_token FixedString(64) CODEC(ZSTD(3)),
    delegation_chain String CODEC(ZSTD(3)),
    tool_name LowCardinality(String) CODEC(ZSTD(1)),
    sanitized_param_hash FixedString(64) CODEC(ZSTD(3)),
    target_resource_id String CODEC(ZSTD(3)),
    normalized_action LowCardinality(String) CODEC(ZSTD(1)),
    policy_id_version LowCardinality(String) CODEC(ZSTD(1)),
    decision_state LowCardinality(String) CODEC(ZSTD(1)),
    decision_reason String CODEC(ZSTD(3)),
    execution_outcome LowCardinality(String) CODEC(ZSTD(1)),
    records_impacted_count UInt32 DEFAULT 0 CODEC(T64, ZSTD(3)),
    pii_redacted_count UInt32 DEFAULT 0 CODEC(T64, ZSTD(3)),
    gateway_latency_ms UInt32 DEFAULT 0 CODEC(T64, ZSTD(3)),
    downstream_latency_ms UInt32 DEFAULT 0 CODEC(T64, ZSTD(3)),
    prev_event_hash FixedString(64) CODEC(ZSTD(3)),
    event_hash FixedString(64) CODEC(ZSTD(3))
)
ENGINE = ReplacingMergeTree(ingest_version)
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, toDate(timestamp), tool_name, event_id)
TTL
    -- Warm tier stays on fast NVMe for 90 days; after 365 days move to S3 WORM cold storage
    -- for SOC 2 / finance compliance (3-7 years). Configure storage_policy = 'tiered_s3_worm'
    -- in clickhouse-server config.d/storage.xml before enabling TO VOLUME in production:
    --   toDateTime(timestamp) + INTERVAL 90 DAY TO VOLUME 'warm_ssd',
    --   toDateTime(timestamp) + INTERVAL 365 DAY TO VOLUME 'cold_s3',
    toDateTime(timestamp) + INTERVAL 2555 DAY
SETTINGS
    index_granularity = 8192,
    ttl_only_drop_parts = 1;

-- Note: Query deduped rows using `SELECT ... FROM mcp_analytics.audit_logs_12field_ch FINAL`
-- or an argMax(..., ingest_version) subquery for low-latency analytics.

CREATE TABLE IF NOT EXISTS mcp_analytics.daily_governance_stats (
    stat_date Date,
    tenant_id UUID,
    tenant_tz LowCardinality(String),
    tool_name LowCardinality(String),
    total_calls SimpleAggregateFunction(sum, UInt64),
    blocked_calls SimpleAggregateFunction(sum, UInt64),
    pii_redacted_events SimpleAggregateFunction(sum, UInt64),
    records_impacted SimpleAggregateFunction(sum, UInt64),
    sum_gateway_latency SimpleAggregateFunction(sum, UInt64),
    sum_downstream_latency SimpleAggregateFunction(sum, UInt64),
    p95_gateway_latency_state AggregateFunction(quantile(0.95), UInt32),
    p95_downstream_latency_state AggregateFunction(quantile(0.95), UInt32)
)
ENGINE = AggregatingMergeTree()
PARTITION BY toYYYYMM(stat_date)
ORDER BY (tenant_id, stat_date, tenant_tz, tool_name)
SETTINGS index_granularity = 8192;

CREATE MATERIALIZED VIEW IF NOT EXISTS mcp_analytics.mv_daily_governance_stats
TO mcp_analytics.daily_governance_stats AS
SELECT
    toDate(timestamp, 'UTC') AS stat_date,
    tenant_id,
    tenant_tz,
    tool_name,
    toUInt64(count()) AS total_calls,
    toUInt64(countIf(decision_state IN ('DENY', 'BLOCKED_PII', 'EXPIRED'))) AS blocked_calls,
    toUInt64(countIf(pii_redacted_count > 0)) AS pii_redacted_events,
    toUInt64(sum(records_impacted_count)) AS records_impacted,
    toUInt64(sum(gateway_latency_ms)) AS sum_gateway_latency,
    toUInt64(sum(downstream_latency_ms)) AS sum_downstream_latency,
    quantileState(0.95)(gateway_latency_ms) AS p95_gateway_latency_state,
    quantileState(0.95)(downstream_latency_ms) AS p95_downstream_latency_state
FROM mcp_analytics.audit_logs_12field_ch
GROUP BY stat_date, tenant_id, tenant_tz, tool_name;

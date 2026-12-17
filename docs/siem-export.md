# SIEM and audit export

Audit events can be streamed to an OTLP/HTTP collector, a syslog UDP receiver, or a signed
webhook. Configure targets in the portal/API with `GET/POST /v1/audit-exports` and
`DELETE /v1/audit-exports/{id}` (owner/admin).

## Target kinds

- `otlp_http` — POSTs an OTLP Logs JSON payload (`resourceLogs`) to an HTTPS endpoint, with
  `service.name=tessera-api`, `tessera.org_id`, `audit.action`, and `audit.target` attributes.
- `syslog_udp` — sends RFC 5424-style UDP datagrams (`host:port`) with the JSON audit event.
- `webhook` — signed? standard JSON webhook via the SSRF-safe webhook sender with
  `x-tessera-event: audit`.

Exports are best-effort and asynchronous; the audit log in Postgres remains the source of truth.

## Collector templates

### Splunk (HTTP Event Collector via OTLP bridge or webhook)

Use a `webhook` target pointing at your HEC proxy, or an `otlp_http` target pointing at the
Splunk OpenTelemetry Collector HTTP receiver (`/v1/logs`). Search on `audit.action`,
`audit.target`, and `tessera.org_id`.

### Datadog

Point `otlp_http` at the Datadog Agent/OTLP collector `/v1/logs` endpoint, or forward the JSON
webhook payload to a Datadog log intake function. Map `audit.action` to the `service:tessera`
facet.

### Microsoft Sentinel

Use an `otlp_http` target through the Azure Monitor OpenTelemetry exporter or a `webhook` target
to a Logic App / Azure Function that writes to the Logs Ingestion API (`AuditLogs_CL` table).

## Retention and legal hold

Org retention (`PATCH /v1/org/retention`) controls control-plane action/audit retention.
Evidence archives support S3 Object Lock (`EVIDENCE_S3_OBJECT_LOCK_MODE=GOVERNANCE|COMPLIANCE`,
`EVIDENCE_S3_OBJECT_LOCK_DAYS`) and pack-level legal-hold metadata. SIEM targets are external;
configure their retention independently.


## Durable delivery and retry

Each audit event is enqueued once per enabled target in `audit_export_deliveries` and attempted
immediately. Failed attempts stay queued with exponential backoff (30s, 1m, 2m, … capped at 1h,
up to 8 attempts) and are retried by the background worker every 10 seconds. Rows that exhaust
retries are marked `dead`; owners/admins can inspect the queue at
`GET /v1/audit-exports/deliveries` and requeue dead/pending deliveries with
`POST /v1/audit-exports/deliveries/retry`. The Postgres `audit_log` remains the source of truth.

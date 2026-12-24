# Architecture

## Phase 0

FastAPI is the application entry point. SQLAlchemy models map a normalized
PostgreSQL domain and Alembic owns reversible migrations. Redis is reserved for
cache and future Streams orchestration. The React application is a separate
container behind its own static server.

## Planned pipeline

`Ingest -> Normalize -> Dedupe/Link -> Enrich -> Extract -> Validate -> Score ->
Build Remediation -> Explain -> Persist -> Notify`

Every processing stage will be idempotent and emit provenance and audit records.
The ingestion queue is isolated behind a connector interface so Redis Streams
can later be replaced with Kafka.

## Trust boundaries

- Source payloads are untrusted data.
- Official, extracted, and predicted values remain distinct.
- Remediation claims require source citations.
- Prompt-injection-bearing text must never affect control flow.

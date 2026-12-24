# VulnIntel

Defensive, provenance-first vulnerability intelligence platform.

## Phase 0

The current repository phase provides tooling, container infrastructure, the
normalized PostgreSQL schema, migrations, baseline API health/security headers,
and a React scaffold. It does not ingest or display vulnerability data.

## Local development

1. Copy `.env.example` to `.env`.
2. Run `docker compose up --build`.
3. Open `http://localhost:5173`.
4. API docs are at `http://localhost:8000/docs`.

## Commands

```bash
make install
make migrate
make test
make lint
make security
make demo
```

## Phase 1

The MVP ingestion pipeline includes connector interfaces for NVD, cvelistV5,
CISA KEV, FIRST EPSS, and OSV. It normalizes official payloads, deduplicates
aliases, uses content hashes for idempotency, and exposes vulnerability
list/detail endpoints. Unit tests use recorded fixtures and make no live source calls.

No live source data is used in unit tests.

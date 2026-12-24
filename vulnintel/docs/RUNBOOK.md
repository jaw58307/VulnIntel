# Runbook

## Start

```bash
cp .env.example .env
docker compose up --build
make migrate
```

## Health

Check `GET http://localhost:8000/health`. Database and Redis readiness are
checked by Docker Compose health checks.

## Migration

```bash
cd vulnintel/backend
alembic upgrade head
alembic downgrade -1
```

Back up PostgreSQL before production migrations. Never edit an applied
migration; add a new numbered revision.

## Troubleshooting

- Backend configuration: inspect environment variables, never logs/secrets.
- Database: verify `POSTGRES_*` values and `pgvector/pgvector:pg16`.
- Redis: verify `REDIS_URL` and container readiness.

## Phase 5 operations

- SBOM ingestion: POST CycloneDX or SPDX JSON to `/assets/sbom`.
- Asset findings are deterministic PURL/CPE matches; validate the result before
  production use.
- Early-signal records are marked `unverified` and must not be treated as
  official CVE or KEV evidence.
- Run the local load probe with `make load-test` against a running API.

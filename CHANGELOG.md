# Changelog

## 0.6.0 - Phase 5

- Added vendor and low-trust early-signal connector scaffolds.
- Added CycloneDX/SPDX parsing and deterministic PURL/CPE asset matching.
- Added asset finding storage, priority scoring, rate limiting, SSRF tests, and load probe.

## 0.5.0 - Phase 4

- Added CVSS 3.1 and CVSS 4.0 calculators.
- Added predicted CVSS vectors, confidence, and model version metadata.
- Added provisional-ID creation and official-CVE validation/linking.
- Added time-based CVSS training/evaluation scaffold and model registry migration.

## 0.4.0 - Phase 3

- Added provider-agnostic, schema-validated LLM extraction interface.
- Added source-cited remediation templates and grounded layman explanations.
- Added review queue API/UI and prompt-injection defenses.
- Added prompt and LLM call provenance structures plus golden-set evaluation metrics.

## 0.3.0 - Phase 2

- Added deterministic structured extraction for CPE, PURL, CWE, OS, product, component, and ranges.
- Added enrichment persistence for KEV, EPSS, affected products, OS, CWE, and components.
- Added enriched detail records, glossary, SSE stream, webhook alert subscriptions, and live dashboard filters.

## 0.2.0 - Phase 1

- Added NVD, CVE List, CISA KEV, EPSS, and OSV connector contracts.
- Added normalization, CVE/alias dedupe, idempotent persistence, checkpoints, and dead letters.
- Added vulnerability list/detail API and daily digest generation.
- Added defensive URL allowlisting and output filtering tests.

## 0.1.0 - Phase 0

- Added backend, frontend, database, migration, Docker, CI, and quality-tool scaffolding.
- Added the initial normalized vulnerability domain schema.
- Added `/health` and defensive HTTP security headers.
- Added Phase 0 architecture and operations documentation.

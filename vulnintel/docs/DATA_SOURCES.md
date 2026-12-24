# Data Sources

Phase 0 defines no live connectors. Future connectors must implement:

```text
fetch(since) -> Iterator[RawRecord]
```

Planned sources: NVD 2.0, CVEProject/cvelistV5, CISA KEV, FIRST EPSS, OSV,
GitHub Security Advisories, vendor RSS/CSAF/VEX feeds, oss-security archives,
and low-trust early-signal feeds.

All connectors require rate limiting, exponential backoff, checkpoints,
health reporting, terms-of-service review, provenance fields, and recorded
fixtures for tests.

## Phase 1 implementation

The MVP provides fixture-testable implementations for NVD 2.0, CVEProject
cvelistV5, CISA KEV, FIRST EPSS, and OSV. Live connectors use allowlisted HTTPS
hosts, timeouts, retries, and source checkpoints. Unit tests do not perform
network requests.

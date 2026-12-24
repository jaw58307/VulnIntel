# Security

## Defensive rules

- Exploit or PoC code must never be generated, stored, or rendered. Only a
  boolean public-PoC status and reference URL are permitted.
- Ingested text is untrusted and may never trigger tools or network requests.
- Every value carries source, retrieval time, confidence, and origin.
- Remediation steps require source support and citations.
- CVE IDs must come from official sources; no ID guessing is allowed.

## Baseline controls

Phase 0 provides restrictive content headers, CORS allowlisting, environment-
based configuration, and non-credential `.env.example` defaults.

## Future controls

Add SSRF allowlisting and private-address blocking, size/time limits, sandboxed
HTML/PDF parsing, API authentication, least-privilege database roles, secret
manager integration, audit logging, and prompt-injection tests.

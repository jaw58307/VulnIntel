import json
import re
from datetime import datetime
from hashlib import sha256
from typing import Any

from pydantic import BaseModel, Field

from app.connectors.base import RawRecord

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


class NormalizedVulnerability(BaseModel):
    cve_id: str | None = None
    internal_id: str
    title: str
    description: str
    published_at: datetime | None = None
    modified_at: datetime
    aliases: list[str] = Field(default_factory=list)
    source: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    origin: str
    payload_hash: str
    payload: dict[str, Any]


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def stable_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return sha256(encoded.encode("utf-8")).hexdigest()


def extract_cve(payload: dict[str, Any], external_id: str) -> str | None:
    raw_candidate = (
        payload.get("cve_id")
        or payload.get("cveID")
        or payload.get("id")
        or external_id
    )
    candidate: str | None = raw_candidate if isinstance(raw_candidate, str) else None
    aliases = payload.get("aliases")
    candidates = [candidate]
    if isinstance(aliases, list):
        candidates.extend(alias for alias in aliases if isinstance(alias, str))
    for candidate in candidates:
        if isinstance(candidate, str):
            match = CVE_PATTERN.search(candidate.upper())
            if match:
                return match.group(0)
    return None


def normalize(record: RawRecord) -> NormalizedVulnerability:
    payload = record.payload
    cve_id = extract_cve(payload, record.external_id)
    internal_id = cve_id or f"VI-{sha256(record.external_id.encode()).hexdigest()[:16]}"

    if record.source == "nvd":
        raw_descriptions = payload.get("descriptions")
        descriptions = raw_descriptions if isinstance(raw_descriptions, list) else []
        raw_text = next(
            (
                item.get("value")
                for item in descriptions
                if isinstance(item, dict)
                and item.get("lang") == "en"
                and isinstance(item.get("value"), str)
            ),
            "",
        )
        text = raw_text if isinstance(raw_text, str) else ""
        title = text[:500] or record.external_id
        description = text
        published = _parse_datetime(payload.get("published"))
        modified = _parse_datetime(payload.get("lastModified")) or record.retrieved_at
    elif record.source == "cisa_kev":
        title = str(payload.get("vulnerabilityName") or record.external_id)
        description = str(payload.get("shortDescription") or "")
        published = _parse_datetime(payload.get("dateAdded"))
        modified = record.retrieved_at
    elif record.source == "epss":
        title = cve_id or record.external_id
        description = "EPSS exploit prediction record"
        published = None
        modified = record.retrieved_at
    else:
        title = str(payload.get("summary") or payload.get("title") or record.external_id)
        description = str(payload.get("details") or payload.get("summary") or "")
        published = _parse_datetime(payload.get("published"))
        modified = _parse_datetime(payload.get("modified")) or record.retrieved_at

    aliases = [value for value in (cve_id, record.external_id) if value and value != internal_id]
    if record.source == "epss":
        aliases = [record.external_id]

    return NormalizedVulnerability(
        cve_id=cve_id,
        internal_id=internal_id,
        title=title,
        description=description,
        published_at=published,
        modified_at=modified,
        aliases=list(dict.fromkeys(aliases)),
        source=record.source,
        confidence=record.confidence,
        origin=record.origin,
        payload_hash=stable_hash(payload),
        payload=payload,
    )

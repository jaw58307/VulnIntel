from sqlalchemy.orm import Session

from app.models.domain import AuditLog, SourceRecord
from app.pipeline.dedupe import find_or_create_vulnerability, record_already_exists
from app.pipeline.normalize import NormalizedVulnerability


def persist_normalized(
    session: Session,
    normalized: NormalizedVulnerability,
) -> tuple[str, bool]:
    if record_already_exists(session, normalized.payload_hash):
        return normalized.internal_id, False

    vulnerability = find_or_create_vulnerability(session, normalized)
    session.add(
        SourceRecord(
            vulnerability_id=vulnerability.id,
            source=normalized.source,
            retrieved_at=normalized.modified_at,
            payload=normalized.payload,
            payload_hash=normalized.payload_hash,
            confidence=normalized.confidence,
            origin=normalized.origin,
        )
    )
    session.add(
        AuditLog(
            action="vulnerability.persisted",
            actor=f"connector:{normalized.source}",
            details={
                "payload_hash": normalized.payload_hash,
                "internal_id": vulnerability.internal_id,
            },
        )
    )
    session.commit()
    return vulnerability.internal_id, True

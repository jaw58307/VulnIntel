from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.domain import Alias, SourceRecord, Vulnerability
from app.pipeline.normalize import NormalizedVulnerability


def find_or_create_vulnerability(
    session: Session,
    normalized: NormalizedVulnerability,
) -> Vulnerability:
    vulnerability: Vulnerability | None = None
    if normalized.cve_id:
        vulnerability = session.scalar(
            select(Vulnerability).where(Vulnerability.cve_id == normalized.cve_id)
        )

    if vulnerability is None:
        alias_values = [
            value
            for value in normalized.aliases
            if session.scalar(select(Alias).where(Alias.value == value))
        ]
        if alias_values:
            alias = session.scalar(select(Alias).where(Alias.value.in_(alias_values)))
            if alias is not None:
                vulnerability = session.get(Vulnerability, alias.vulnerability_id)

    if vulnerability is None:
        vulnerability = Vulnerability(
            cve_id=normalized.cve_id,
            internal_id=normalized.internal_id,
            title=normalized.title,
            description=normalized.description,
            published_at=normalized.published_at,
            modified_at=normalized.modified_at,
        )
        session.add(vulnerability)
        session.flush()
    else:
        vulnerability.modified_at = normalized.modified_at

    for alias_value in normalized.aliases:
        existing = session.scalar(
            select(Alias).where(Alias.type == "alias", Alias.value == alias_value)
        )
        if existing is None:
            session.add(
                Alias(
                    vulnerability_id=vulnerability.id,
                    type="alias",
                    value=alias_value,
                    source=normalized.source,
                    retrieved_at=normalized.modified_at,
                    confidence=normalized.confidence,
                    origin=normalized.origin,
                )
            )

    return vulnerability


def record_already_exists(session: Session, payload_hash: str) -> bool:
    return session.scalar(
        select(SourceRecord.id).where(SourceRecord.payload_hash == payload_hash)
    ) is not None

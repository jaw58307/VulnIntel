from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.domain import CVSSScore, Vulnerability


def replace_predicted_cvss(
    session: Session,
    vulnerability_id: int,
    version: str,
    vector: str,
    base_score: float,
    source: str,
) -> None:
    vulnerability = session.get(Vulnerability, vulnerability_id)
    if vulnerability is None:
        return
    official_exists = session.scalar(
        select(CVSSScore).where(
            CVSSScore.vulnerability_id == vulnerability_id,
            CVSSScore.origin == "official",
            CVSSScore.version == version,
        )
    )
    if official_exists is not None:
        return
    from datetime import UTC, datetime

    session.add(
        CVSSScore(
            vulnerability_id=vulnerability_id,
            version=version,
            vector=vector,
            base_score=base_score,
            source=source,
            retrieved_at=datetime.now(UTC),
            confidence=1.0,
            origin="official",
        )
    )

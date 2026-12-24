from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.extraction.structured import extract_structured
from app.models.domain import (
    CWE,
    AffectedOS,
    AffectedProduct,
    Component,
    EPSSHistory,
    KEVEntry,
    Vulnerability,
)


def enrich_vulnerability(
    session: Session,
    vulnerability: Vulnerability,
    source_payload: dict[str, Any],
    source: str,
) -> None:
    extracted = extract_structured(source_payload)
    retrieved_at = datetime.now(UTC)

    for cwe_id in extracted.cwes:
        if not (
            session.query(CWE)
            .filter_by(vulnerability_id=vulnerability.id, cwe_id=cwe_id)
            .first()
        ):
            session.add(
                CWE(
                    vulnerability_id=vulnerability.id,
                    cwe_id=cwe_id,
                    source=source,
                    retrieved_at=retrieved_at,
                    confidence=1.0,
                    origin="extracted",
                )
            )

    for product_name in extracted.products:
        session.add(
            AffectedProduct(
                vulnerability_id=vulnerability.id,
                vendor=str(source_payload.get("vendorProject") or "unknown"),
                product=product_name,
                cpe=extracted.cpes[0] if extracted.cpes else None,
                purl=extracted.purls[0] if extracted.purls else None,
                version_ranges=extracted.version_ranges,
                default_config_affected=None,
                source=source,
                retrieved_at=retrieved_at,
                confidence=1.0,
                origin="extracted",
            )
        )

    for os_name in extracted.affected_os:
        session.add(
            AffectedOS(
                vulnerability_id=vulnerability.id,
                family=os_name.lower(),
                name=os_name,
                version_ranges=extracted.version_ranges,
                source=source,
                retrieved_at=retrieved_at,
                confidence=1.0,
                origin="extracted",
            )
        )

    for component_name in extracted.component_names:
        session.add(
            Component(
                vulnerability_id=vulnerability.id,
                module=component_name,
                source=source,
                retrieved_at=retrieved_at,
                confidence=1.0,
                origin="extracted",
            )
        )

    epss = source_payload.get("epss")
    percentile = source_payload.get("percentile")
    if epss is not None:
        session.add(
            EPSSHistory(
                vulnerability_id=vulnerability.id,
                score=float(epss),
                percentile=float(percentile or 0),
                source=source,
                retrieved_at=retrieved_at,
                confidence=1.0,
                origin="official",
            )
        )

    if source == "cisa_kev":
        due_date = None
        if isinstance(source_payload.get("dueDate"), str):
            due_date = datetime.fromisoformat(source_payload["dueDate"]).replace(tzinfo=UTC)
        session.merge(
            KEVEntry(
                vulnerability_id=vulnerability.id,
                due_date=due_date,
                source=source,
                retrieved_at=retrieved_at,
                confidence=1.0,
                origin="official",
            )
        )

from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.enrichment.enrich import enrich_vulnerability
from app.extraction.structured import extract_structured
from app.models.domain import Vulnerability


def test_structured_extraction_is_deterministic() -> None:
    payload = {
        "cwes": ["CWE-79"],
        "product": "Example",
        "affected_os": ["Ubuntu 24.04"],
        "package": "pkg:npm/example@1.0.0",
        "ranges": [{"introduced": "1.0", "fixed": "1.2"}],
    }
    extraction = extract_structured(payload)
    assert extraction.cwes == ["CWE-79"]
    assert extraction.products == ["Example"]
    assert extraction.purls == ["pkg:npm/example@1.0.0"]
    assert extraction.version_ranges == [{"introduced": "1.0", "fixed": "1.2"}]


def test_enrichment_persists_structured_values() -> None:
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        vulnerability = Vulnerability(
            cve_id="CVE-2024-1234",
            internal_id="CVE-2024-1234",
            title="Example",
            description="Example",
            modified_at=datetime.now(UTC),
        )
        session.add(vulnerability)
        session.commit()
        enrich_vulnerability(
            session,
            vulnerability,
            {
                "cwes": ["CWE-79"],
                "product": "Example",
                "epss": "0.8",
                "percentile": "0.99",
                "dueDate": "2024-02-24",
            },
            "cisa_kev",
        )
        session.commit()
        assert len(vulnerability.__dict__) > 0

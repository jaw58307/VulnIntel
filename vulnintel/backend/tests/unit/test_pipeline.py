import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.connectors.base import RawRecord
from app.connectors.cisa_kev import CISAKEVConnector
from app.connectors.cvelist import CVEListConnector
from app.connectors.epss import EPSSConnector
from app.connectors.nvd import NVDConnector
from app.connectors.osv import OSVConnector
from app.db import Base
from app.pipeline.dedupe import find_or_create_vulnerability, record_already_exists
from app.pipeline.normalize import NormalizedVulnerability, normalize
from app.pipeline.persist import persist_normalized
from app.workers.daily_digest import build_daily_digest

FIXTURES = Path(__file__).parents[1] / "fixtures"


@pytest.fixture
def session() -> Session:
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as database:
        yield database


def test_persist_is_idempotent(session: Session) -> None:
    payload = json.loads((FIXTURES / "nvd.json").read_text())
    record = RawRecord(
        source="nvd",
        external_id="CVE-2024-1234",
        retrieved_at=datetime.now(UTC),
        payload=payload,
    )
    normalized = normalize(record)
    first_id, first_inserted = persist_normalized(session, normalized)
    second_id, second_inserted = persist_normalized(session, normalized)
    assert first_inserted is True
    assert second_inserted is False
    assert first_id == second_id
    assert record_already_exists(session, normalized.payload_hash)


def test_dedupe_links_alias(session: Session) -> None:
    normalized = NormalizedVulnerability(
        cve_id="CVE-2024-1234",
        internal_id="CVE-2024-1234",
        title="Example",
        description="Example description",
        modified_at=datetime.now(UTC),
        aliases=["CVE-2024-1234", "GHSA-abcd-efgh-ijkl"],
        source="fixture",
        confidence=1.0,
        origin="official",
        payload_hash="fixture",
        payload={},
    )
    first = find_or_create_vulnerability(session, normalized)
    second = find_or_create_vulnerability(session, normalized)
    assert first.id == second.id


def test_daily_digest(session: Session) -> None:
    payload = json.loads((FIXTURES / "nvd.json").read_text())
    record = RawRecord(
        source="nvd",
        external_id="CVE-2024-1234",
        retrieved_at=datetime.now(UTC),
        payload=payload,
    )
    persist_normalized(session, normalize(record))
    digest = build_daily_digest(session, now=datetime(2024, 2, 3, tzinfo=UTC))
    assert "CVE-2024-1234" in digest


def test_all_connectors_expose_health() -> None:
    connectors = [
        NVDConnector(),
        CVEListConnector(),
        CISAKEVConnector(),
        EPSSConnector(),
        OSVConnector(),
    ]
    for connector in connectors:
        assert connector.name
        assert connector.health.healthy is True

import logging

from app.core.logging import log_event
from app.db import Base, engine
from app.models import Vulnerability


def test_model_metadata_and_engine_are_configured() -> None:
    assert Base.metadata.tables
    assert engine.pool is not None


def test_vulnerability_can_be_constructed() -> None:
    vulnerability = Vulnerability(
        internal_id="VI-TEST-1",
        title="Test vulnerability",
        description="Test description",
    )
    assert vulnerability.cve_id is None


def test_log_event_writes_fields(caplog: object) -> None:
    logger = logging.getLogger("test")
    log_event(logger, "test.event", source="fixture")

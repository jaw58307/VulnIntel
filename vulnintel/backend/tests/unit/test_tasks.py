import json
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.connectors.base import Connector, RawRecord
from app.db import Base
from app.pipeline.tasks import SQLAlchemyCheckpointStore, process_connector


class FixtureConnector(Connector):
    name = "fixture"

    def __init__(self) -> None:
        super().__init__()

    def fetch(self, since=None):
        payload = json.loads(
            (Path(__file__).parents[1] / "fixtures" / "nvd.json").read_text()
        )
        yield RawRecord(
            source="nvd",
            external_id="CVE-2024-1234",
            retrieved_at=datetime.now(UTC),
            payload=payload,
        )


def test_process_connector_and_checkpoint() -> None:
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    store = SQLAlchemyCheckpointStore()
    with Session(engine) as session:
        assert store.get(session, "fixture") is None
        processed = process_connector(session, FixtureConnector(), store)
        assert processed == 1
        assert store.get(session, "fixture") is not None

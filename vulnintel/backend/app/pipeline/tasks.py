from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.connectors.base import Connector
from app.models.domain import ConnectorCheckpoint
from app.pipeline.dead_letter import send_to_dead_letter
from app.pipeline.normalize import normalize
from app.pipeline.persist import persist_normalized


class CheckpointStore(Protocol):
    def get(self, session: Session, connector: str) -> datetime | None: ...
    def set(self, session: Session, connector: str, value: datetime) -> None: ...


class SQLAlchemyCheckpointStore:
    def get(self, session: Session, connector: str) -> datetime | None:
        checkpoint = session.scalar(
            select(ConnectorCheckpoint).where(ConnectorCheckpoint.connector == connector)
        )
        return checkpoint.checkpoint_at if checkpoint is not None else None

    def set(self, session: Session, connector: str, value: datetime) -> None:
        checkpoint = session.scalar(
            select(ConnectorCheckpoint).where(ConnectorCheckpoint.connector == connector)
        )
        if checkpoint is None:
            session.add(ConnectorCheckpoint(connector=connector, checkpoint_at=value))
        else:
            checkpoint.checkpoint_at = value
        session.commit()


def process_connector(
    session: Session,
    connector: Connector,
    checkpoint_store: CheckpointStore,
) -> int:
    since = checkpoint_store.get(session, connector.name)
    processed = 0
    for record in connector.fetch(since):
        try:
            normalized = normalize(record)
            _, inserted = persist_normalized(session, normalized)
            processed += int(inserted)
        except Exception as exc:
            send_to_dead_letter(
                session,
                source=record.source,
                external_id=record.external_id,
                payload=record.payload,
                reason=str(exc),
            )
    checkpoint_store.set(session, connector.name, datetime.now(UTC))
    return processed

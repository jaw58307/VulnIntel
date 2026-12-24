import json
from hashlib import sha256

from sqlalchemy.orm import Session

from app.models.domain import DeadLetter


def send_to_dead_letter(
    session: Session,
    source: str,
    external_id: str | None,
    payload: dict[str, object],
    reason: str,
) -> None:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    session.add(
        DeadLetter(
            source=source,
            external_id=external_id,
            payload_hash=sha256(encoded.encode("utf-8")).hexdigest(),
            reason=reason,
            payload=payload,
        )
    )
    session.commit()

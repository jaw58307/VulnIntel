import logging
from typing import Any


def configure_logging() -> None:
    """Configure structured application logging."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def log_event(logger: Any, event: str, **fields: object) -> None:
    """Emit a JSON-compatible key/value log event."""
    logger.info("%s %s", event, " ".join(f"{key}={value}" for key, value in fields.items()))

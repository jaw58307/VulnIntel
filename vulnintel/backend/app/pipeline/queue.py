from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import Any, cast

import redis


class MessageQueue(ABC):
    @abstractmethod
    def publish(self, stream: str, message: dict[str, Any]) -> str:
        """Publish a message and return its event ID."""

    @abstractmethod
    def read(self, stream: str, count: int = 100) -> Iterator[tuple[str, dict[str, Any]]]:
        """Read new messages from a stream."""


class RedisStreamQueue(MessageQueue):
    def __init__(self, url: str) -> None:
        self.client = redis.Redis.from_url(url, decode_responses=True)

    def publish(self, stream: str, message: dict[str, Any]) -> str:
        serialized = {str(key): str(value) for key, value in message.items()}
        return str(self.client.xadd(stream, cast(Any, serialized)))

    def read(self, stream: str, count: int = 100) -> Iterator[tuple[str, dict[str, Any]]]:
        entries = cast(
            list[tuple[str, list[tuple[str, dict[str, str]]]]],
            self.client.xread({stream: "0-0"}, count=count),
        )
        for _, records in entries:
            for event_id, fields in records:
                yield str(event_id), dict(fields)

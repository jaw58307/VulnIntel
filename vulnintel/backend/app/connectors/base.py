from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field


class RawRecord(BaseModel):
    model_config = ConfigDict(extra="allow")

    source: str
    external_id: str
    retrieved_at: datetime
    payload: dict[str, Any]
    origin: str = "official"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class HealthStatus(BaseModel):
    name: str
    healthy: bool
    last_success_at: datetime | None = None
    last_error: str | None = None


class Connector(ABC):
    name: str

    def __init__(self, timeout: float = 30.0, max_retries: int = 3) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self.health = HealthStatus(name=self.name, healthy=True)

    @abstractmethod
    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        """Fetch source records changed after since."""

    def validate_url(self, url: str) -> None:
        parsed = urlsplit(url)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("URL must be absolute HTTP(S)")
        host = parsed.hostname
        if host in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Local network destinations are forbidden")
        try:
            address = ip_address(host)
            if address.is_private or address.is_loopback or address.is_link_local:
                raise ValueError("Private network destinations are forbidden")
        except ValueError:
            if host not in self.allowed_hosts():
                raise ValueError("Host is not allowlisted") from None

    def allowed_hosts(self) -> set[str]:
        return set()

    def get(self, url: str, params: dict[str, Any] | None = None) -> httpx.Response:
        self.validate_url(url)
        last_error: Exception | None = None
        for _attempt in range(self.max_retries):
            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                    response = client.get(url, params=params)
                    response.raise_for_status()
                    self.health = self.health.model_copy(
                        update={"healthy": True, "last_success_at": datetime.now().astimezone()}
                    )
                    return response
            except (httpx.HTTPError, httpx.TimeoutException) as exc:
                last_error = exc
        self.health = self.health.model_copy(
            update={"healthy": False, "last_error": str(last_error)}
        )
        raise RuntimeError(f"{self.name} fetch failed") from last_error

from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord


class EPSSConnector(Connector):
    name = "epss"

    def allowed_hosts(self) -> set[str]:
        return {"api.first.org"}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        response = self.get("https://api.first.org/data/v1/epss")
        for payload in response.json().get("data", []):
            cve_id = payload.get("cve")
            if isinstance(cve_id, str):
                yield RawRecord(
                    source="epss",
                    external_id=cve_id,
                    retrieved_at=datetime.now().astimezone(),
                    payload=payload,
                )

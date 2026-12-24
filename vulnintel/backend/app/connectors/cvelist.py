from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord


class CVEListConnector(Connector):
    name = "cvelist"

    def allowed_hosts(self) -> set[str]:
        return {"raw.githubusercontent.com"}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        response = self.get(
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cve_metadata.json"
        )
        records = response.json()
        if isinstance(records, dict):
            records = [records]
        for payload in records:
            if not isinstance(payload, dict):
                continue
            cve_id = str(payload.get("cveMetadata", {}).get("cveId", "")).strip()
            if not cve_id:
                continue
            yield RawRecord(
                source="cvelist",
                external_id=cve_id,
                retrieved_at=datetime.now().astimezone(),
                payload=payload,
            )

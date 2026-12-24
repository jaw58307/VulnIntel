from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord


class OSVConnector(Connector):
    name = "osv"

    def allowed_hosts(self) -> set[str]:
        return {"api.osv.dev"}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        modified_after = since.isoformat() if since is not None else ""
        response = self.get(
            "https://api.osv.dev/v1/vulnerabilities",
            params={"modifiedAfter": modified_after} if modified_after else None,
        )
        records = response.json()
        if isinstance(records, dict):
            records = records.get("vulns", [records])
        for payload in records:
            if not isinstance(payload, dict):
                continue
            external_id = str(payload.get("id", "")).strip()
            if external_id:
                yield RawRecord(
                    source="osv",
                    external_id=external_id,
                    retrieved_at=datetime.now().astimezone(),
                    payload=payload,
                )

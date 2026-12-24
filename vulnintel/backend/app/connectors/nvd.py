from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord


class NVDConnector(Connector):
    name = "nvd"

    def allowed_hosts(self) -> set[str]:
        return {"services.nvd.nist.gov"}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        params: dict[str, str] = {}
        if since is not None:
            params["lastModStartDate"] = since.isoformat()
        response = self.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params)
        for item in response.json().get("vulnerabilities", []):
            payload = item.get("cve", item)
            cve_id = payload.get("id")
            if not isinstance(cve_id, str):
                continue
            yield RawRecord(
                source="nvd",
                external_id=cve_id,
                retrieved_at=datetime.now().astimezone(),
                payload=payload,
            )

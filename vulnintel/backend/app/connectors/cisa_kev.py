from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord


class CISAKEVConnector(Connector):
    name = "cisa_kev"

    def allowed_hosts(self) -> set[str]:
        return {"www.cisa.gov"}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        for payload in self.get(url).json().get("vulnerabilities", []):
            cve_id = payload.get("cveID")
            if isinstance(cve_id, str):
                yield RawRecord(
                    source="cisa_kev",
                    external_id=cve_id,
                    retrieved_at=datetime.now().astimezone(),
                    payload=payload,
                )

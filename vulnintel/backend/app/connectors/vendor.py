from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord

VENDOR_FEEDS = {
    "microsoft": "https://api.msrc.microsoft.com/cvrf/v2.0/updates",
    "redhat": "https://access.redhat.com/hydra/rest/securitydata/cve.json",
    "ubuntu": "https://ubuntu.com/security/notices/rss.xml",
    "debian": "https://www.debian.org/security/dsa",
    "cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "fortinet": "https://www.fortiguard.com/rss/ir.xml",
    "paloalto": "https://security.paloaltonetworks.com/rss.xml",
}


class VendorConnector(Connector):
    def __init__(self, vendor: str) -> None:
        self.vendor = vendor
        self.name = f"vendor_{vendor}"
        super().__init__()

    def allowed_hosts(self) -> set[str]:
        from urllib.parse import urlsplit

        return {urlsplit(VENDOR_FEEDS[self.vendor]).hostname or ""}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        payload = self.get(VENDOR_FEEDS[self.vendor]).json()
        records = payload if isinstance(payload, list) else [payload]
        for item in records:
            if not isinstance(item, dict):
                continue
            external_id = str(
                item.get("id")
                or item.get("CVE")
                or item.get("cve")
                or item.get("title")
                or "unknown"
            )
            yield RawRecord(
                source=f"vendor_{self.vendor}",
                external_id=external_id,
                retrieved_at=datetime.now().astimezone(),
                payload=item,
                origin="official",
                confidence=0.9,
            )

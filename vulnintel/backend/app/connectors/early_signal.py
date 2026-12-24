from collections.abc import Iterator
from datetime import datetime

from app.connectors.base import Connector, RawRecord

EARLY_FEEDS = {
    "security_blog": "https://feeds.feedburner.com/TheHackersNews",
    "github": "https://github.com/security/advisories.atom",
    "mastodon": "https://mastodon.social/tags/security.rss",
}


class EarlySignalConnector(Connector):
    def __init__(self, source: str) -> None:
        self.source_name = source
        self.name = f"early_{source}"
        super().__init__()

    def allowed_hosts(self) -> set[str]:
        from urllib.parse import urlsplit

        return {urlsplit(EARLY_FEEDS[self.source_name]).hostname or ""}

    def fetch(self, since: datetime | None = None) -> Iterator[RawRecord]:
        url = EARLY_FEEDS[self.source_name]
        response = self.get(url)
        external_id = f"{self.source_name}-{datetime.now().timestamp():.0f}"
        yield RawRecord(
            source=self.source_name,
            external_id=external_id,
            retrieved_at=datetime.now().astimezone(),
            payload={"text": response.text, "tier": "unverified"},
            origin="extracted",
            confidence=0.2,
        )

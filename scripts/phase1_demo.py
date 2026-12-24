"""Phase 1 demonstration using only the recorded fixture."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vulnintel" / "backend"))

from app.connectors.base import RawRecord
from app.pipeline.normalize import normalize


def main() -> None:
    fixture = ROOT / "vulnintel" / "backend" / "tests" / "fixtures" / "nvd.json"
    payload = json.loads(fixture.read_text())
    record = RawRecord(
        source="nvd",
        external_id="CVE-2024-1234",
        retrieved_at=datetime.now(UTC),
        payload=payload,
    )
    normalized = normalize(record)
    print("VulnIntel Phase 1")
    print(f"Identifier: {normalized.cve_id or normalized.internal_id}")
    print(f"Payload hash: {normalized.payload_hash}")
    print(f"Origin: {normalized.origin}")


if __name__ == "__main__":
    main()

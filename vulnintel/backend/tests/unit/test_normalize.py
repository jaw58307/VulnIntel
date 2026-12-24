import json
from datetime import UTC, datetime
from pathlib import Path

from app.connectors.base import RawRecord
from app.pipeline.normalize import normalize, stable_hash

FIXTURES = Path(__file__).parents[1] / "fixtures"


def test_nvd_normalization() -> None:
    payload = json.loads((FIXTURES / "nvd.json").read_text())
    record = RawRecord(
        source="nvd",
        external_id="CVE-2024-1234",
        retrieved_at=datetime.now(UTC),
        payload=payload,
    )
    normalized = normalize(record)
    assert normalized.cve_id == "CVE-2024-1234"
    assert normalized.internal_id == "CVE-2024-1234"
    assert normalized.description.startswith("A remote attacker")


def test_epss_normalization() -> None:
    payload = json.loads((FIXTURES / "epss.json").read_text())
    record = RawRecord(
        source="epss",
        external_id="CVE-2024-1234",
        retrieved_at=datetime.now(UTC),
        payload=payload,
    )
    normalized = normalize(record)
    assert normalized.cve_id == "CVE-2024-1234"
    assert stable_hash(payload) != ""


def test_osv_provisional_alias_does_not_invent_cve() -> None:
    payload = json.loads((FIXTURES / "osv.json").read_text())
    record = RawRecord(
        source="osv",
        external_id="GHSA-abcd-efgh-ijkl",
        retrieved_at=datetime.now(UTC),
        payload=payload,
        origin="official",
    )
    normalized = normalize(record)
    assert normalized.cve_id == "CVE-2024-1234"

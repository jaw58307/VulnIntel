import httpx
import pytest

from app.connectors.base import Connector
from app.connectors.early_signal import EarlySignalConnector
from app.connectors.vendor import VendorConnector
from app.matching.sbom import SBOMComponent, match_component, parse_sbom


class DummyConnector(Connector):
    name = "dummy"

    def fetch(self, since=None):
        return iter(())


def test_sbom_parse_and_asset_match() -> None:
    sbom = parse_sbom(
        {
            "components": [
                {"name": "example", "version": "1.0.0", "purl": "pkg:npm/example@1.0.0"}
            ]
        }
    )
    assert sbom.format == "cyclonedx"
    finding = match_component(
        "asset-1",
        "CVE-2024-1234",
        SBOMComponent(name="example", version="1.0.0", purl="pkg:npm/example@1.0.0"),
        "pkg:npm/example@1.0.0",
        cvss=9.8,
        epss=0.9,
        kev=True,
        asset_criticality=1.0,
        internet_exposed=True,
    )
    assert finding is not None
    assert finding.priority_score >= 9.0


def test_ssrf_private_ip_is_blocked() -> None:
    connector = DummyConnector()
    with pytest.raises(ValueError):
        connector.validate_url("http://169.254.169.254/latest/meta-data")


def test_vendor_connector_uses_fixture_payload() -> None:
    connector = VendorConnector("ubuntu")
    request = httpx.Request("GET", "https://example.test")
    response = httpx.Response(200, json={"title": "USN-1234-1"}, request=request)
    connector.get = lambda *_args, **_kwargs: response  # type: ignore[method-assign]
    records = list(connector.fetch())
    assert records[0].source == "vendor_ubuntu"
    assert records[0].confidence == 0.9


def test_early_signal_is_unverified() -> None:
    connector = EarlySignalConnector("security_blog")
    request = httpx.Request("GET", "https://example.test")
    response = httpx.Response(200, text="untrusted early signal", request=request)
    connector.get = lambda *_args, **_kwargs: response  # type: ignore[method-assign]
    record = next(connector.fetch())
    assert record.origin == "extracted"
    assert record.confidence == 0.2
    assert record.payload["tier"] == "unverified"

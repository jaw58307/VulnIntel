import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from app.connectors.cisa_kev import CISAKEVConnector
from app.connectors.cvelist import CVEListConnector
from app.connectors.epss import EPSSConnector
from app.connectors.nvd import NVDConnector
from app.connectors.osv import OSVConnector

FIXTURES = Path(__file__).parents[1] / "fixtures"


def response(payload: object) -> httpx.Response:
    request = httpx.Request("GET", "https://example.test")
    return httpx.Response(200, json=payload, request=request)


@pytest.mark.parametrize(
    ("connector", "payload"),
    [
        (
            NVDConnector(),
            {"vulnerabilities": [{"cve": json.loads((FIXTURES / "nvd.json").read_text())}]},
        ),
        (
            CISAKEVConnector(),
            {"vulnerabilities": [json.loads((FIXTURES / "cisa_kev.json").read_text())]},
        ),
        (EPSSConnector(), {"data": [json.loads((FIXTURES / "epss.json").read_text())]}),
        (CVEListConnector(), json.loads((FIXTURES / "nvd.json").read_text())),
        (OSVConnector(), {"vulns": [json.loads((FIXTURES / "osv.json").read_text())]}),
    ],
)
def test_connector_fixture_fetch(connector: object, payload: object) -> None:
    connector.get = lambda *_args, **_kwargs: response(payload)  # type: ignore[attr-defined,method-assign]
    records = list(connector.fetch(datetime.now(UTC)))  # type: ignore[attr-defined]
    assert isinstance(records, list)

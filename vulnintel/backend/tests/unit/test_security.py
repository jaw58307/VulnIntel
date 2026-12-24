from app.connectors.base import Connector
from app.core.output_filter import enforce_defensive_output


class DummyConnector(Connector):
    name = "test"

    def fetch(self, since=None):
        return iter(())


def test_private_url_is_forbidden() -> None:
    connector = DummyConnector()
    try:
        connector.validate_url("http://127.0.0.1/admin")
    except ValueError:
        return
    raise AssertionError("Private URL was accepted")


def test_output_filter_removes_exploit_language() -> None:
    output = enforce_defensive_output("A proof of concept payload was published.")
    assert "proof of concept" not in output.lower()
    assert "payload" not in output.lower()

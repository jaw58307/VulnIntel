"""Phase 0 demonstration: import the app and print OpenAPI health route."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vulnintel" / "backend"))

from app.main import app


def main() -> None:
    schema = app.openapi()
    health = schema["paths"]["/health"]
    print("VulnIntel Phase 0")
    print(f"OpenAPI title: {schema['info']['title']}")
    print(f"Health operation: {health['get']['operationId']}")


if __name__ == "__main__":
    main()

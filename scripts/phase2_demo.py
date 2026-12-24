"""Phase 2 demonstration using a deterministic fixture."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vulnintel" / "backend"))

from app.extraction.structured import extract_structured


def main() -> None:
    payload = {
        "cwes": ["CWE-79"],
        "product": "Example",
        "affected_os": ["Ubuntu 24.04"],
        "package": "pkg:npm/example@1.0.0",
    }
    result = extract_structured(payload)
    print("VulnIntel Phase 2")
    print(f"CWEs: {', '.join(result.cwes)}")
    print(f"Products: {', '.join(result.products)}")
    print(f"OS: {', '.join(result.affected_os)}")
    print(f"PURLs: {', '.join(result.purls)}")


if __name__ == "__main__":
    main()

"""Phase 5 SBOM matching demonstration."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vulnintel" / "backend"))

from app.matching.sbom import SBOMComponent, match_component


def main() -> None:
    finding = match_component(
        "asset-1",
        "CVE-2024-1234",
        SBOMComponent(name="example", version="1.2.0", purl="pkg:npm/example@1.2.0"),
        "pkg:npm/example",
        cvss=9.8,
        epss=0.8,
        kev=True,
        asset_criticality=1.0,
        internet_exposed=True,
    )
    print("VulnIntel Phase 5")
    print(f"Finding: {finding}")


if __name__ == "__main__":
    main()

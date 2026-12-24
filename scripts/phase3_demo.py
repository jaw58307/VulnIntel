"""Phase 3 deterministic demonstration."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vulnintel" / "backend"))

from app.explain.layman import build_layman_explanation
from app.remediation.builder import build_remediation


def main() -> None:
    remediation = build_remediation("ubuntu", "fixture-advisory", "fixture://source/1")
    explanation = build_layman_explanation(
        "Example vulnerability",
        "A supported software package is affected.",
        ["Example"],
        False,
    )
    print("VulnIntel Phase 3")
    print(remediation.text)
    print(remediation.verification)
    print(explanation.text)


if __name__ == "__main__":
    main()

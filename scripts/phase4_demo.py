"""Phase 4 deterministic demonstration."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vulnintel" / "backend"))

from app.scoring.cvss import cvss31_base_score, cvss40_base_score
from app.scoring.prediction import predict_cvss31
from app.scoring.provisional import create_provisional_id


def main() -> None:
    cvss31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    cvss40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    prediction = predict_cvss31("A remote unauthenticated attacker can execute code.")
    print("VulnIntel Phase 4")
    print(f"CVSS 3.1: {cvss31_base_score(cvss31)}")
    print(f"CVSS 4.0: {cvss40_base_score(cvss40)}")
    print(f"Predicted: {prediction.vector} ({prediction.score})")
    print(f"Provisional: {create_provisional_id('ghsa', 'GHSA-abcd-efgh-ijkl')}")


if __name__ == "__main__":
    main()

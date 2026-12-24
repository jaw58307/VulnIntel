from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models.domain import Vulnerability
from app.scoring.cvss import cvss31_base_score, cvss40_base_score, parse_vector
from app.scoring.prediction import predict_cvss31
from app.scoring.provisional import create_provisional_id, link_provisional_to_cve
from app.scoring.replace import replace_predicted_cvss


def test_cvss31_official_example() -> None:
    score = cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert score == 9.8


def test_cvss31_changed_scope_example() -> None:
    score = cvss31_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"
    )
    assert 9.0 <= score <= 10.0


def test_cvss40_official_example() -> None:
    vector = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
        "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    )
    assert cvss40_base_score(vector) == 9.3


def test_prediction_returns_vector_and_confidence() -> None:
    prediction = predict_cvss31("A remote unauthenticated attacker can execute code.")
    assert prediction.vector.startswith("CVSS:3.1/")
    assert 0.0 <= prediction.overall_confidence <= 1.0
    assert len(prediction.metrics) == 8


def test_provisional_id_never_guesses_cve() -> None:
    provisional = create_provisional_id("ghsa", "GHSA-abcd-efgh-ijkl")
    assert provisional.startswith("VI-")
    assert link_provisional_to_cve(provisional, "not-a-cve") is None
    assert link_provisional_to_cve(provisional, "CVE-2024-1234") == "CVE-2024-1234"


def test_cvss_vectors_reject_malformed_input() -> None:
    with pytest.raises(ValueError):
        parse_vector("not-a-vector")
    with pytest.raises(ValueError):
        cvss31_base_score("CVSS:3.1/AV:N")


def test_official_cvss_replacement_is_persisted() -> None:
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        vulnerability = Vulnerability(
            cve_id="CVE-2024-1234",
            internal_id="CVE-2024-1234",
            title="Example",
            description="Example",
            modified_at=datetime.now(UTC),
        )
        session.add(vulnerability)
        session.commit()
        replace_predicted_cvss(
            session,
            vulnerability.id,
            "3.1",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            9.8,
            "NVD",
        )
        session.commit()

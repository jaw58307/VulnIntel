from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.db import Base, get_db
from app.main import app
from app.models.domain import Vulnerability


def test_vulnerability_api_filters_and_detail() -> None:
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(
            Vulnerability(
                cve_id="CVE-2024-1234",
                internal_id="CVE-2024-1234",
                title="Example",
                description="Example description",
                published_at=datetime.now(UTC),
                modified_at=datetime.now(UTC),
            )
        )
        session.commit()

    def override_db():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    try:
        listed = client.get("/vulnerabilities?page=1&page_size=10")
        assert listed.status_code == 200
        assert listed.json()["total"] == 1
        detail = client.get("/vulnerabilities/CVE-2024-1234")
        assert detail.status_code == 200
        assert detail.json()["cve_id"] == "CVE-2024-1234"
        missing = client.get("/vulnerabilities/CVE-2025-9999")
        assert missing.status_code == 404
    finally:
        app.dependency_overrides.clear()

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.domain import Vulnerability


def build_daily_digest(session: Session, now: datetime | None = None) -> str:
    current = now or datetime.now(UTC)
    cutoff = current - timedelta(hours=24)
    vulnerabilities = session.scalars(
        select(Vulnerability)
        .where(Vulnerability.modified_at >= cutoff)
        .order_by(Vulnerability.modified_at.desc())
    ).all()
    lines = [f"VulnIntel Daily Digest - {current.date().isoformat()}"]
    for item in vulnerabilities:
        identifier = item.cve_id or item.internal_id
        lines.append(f"- {identifier}: {item.title}")
    if not vulnerabilities:
        lines.append("- No vulnerability updates in the last 24 hours.")
    return "\n".join(lines)

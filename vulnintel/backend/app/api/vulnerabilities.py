import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.domain import (
    CWE,
    AffectedOS,
    AffectedProduct,
    Alias,
    EPSSHistory,
    KEVEntry,
    Vulnerability,
)
from app.schemas.vulnerability import Page, VulnerabilityDetail, VulnerabilitySummary

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("/stream")
async def stream_vulnerabilities(
    db: Annotated[Session, Depends(get_db)],
) -> StreamingResponse:
    async def events() -> AsyncIterator[str]:
        cursor = datetime.now(UTC)
        while True:
            items = list(
                db.scalars(
                    select(Vulnerability)
                    .where(Vulnerability.modified_at >= cursor)
                    .order_by(Vulnerability.modified_at.desc())
                )
            )
            cursor = datetime.now(UTC)
            for item in items:
                payload = {
                    "id": item.id,
                    "cve_id": item.cve_id,
                    "internal_id": item.internal_id,
                    "title": item.title,
                    "modified_at": item.modified_at.isoformat(),
                }
                yield f"event: vulnerability\ndata: {json.dumps(payload)}\n\n"
            yield ": keepalive\n\n"
            await asyncio.sleep(2)

    return StreamingResponse(events(), media_type="text/event-stream")


@router.get("", response_model=Page[VulnerabilitySummary])
def list_vulnerabilities(
    db: Annotated[Session, Depends(get_db)],
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    cve: str | None = Query(default=None, min_length=5, max_length=32),
    product: str | None = Query(default=None, min_length=1, max_length=255),
    since: str | None = Query(default=None),
) -> Page[VulnerabilitySummary]:
    statement = select(Vulnerability)
    if cve:
        statement = statement.where(Vulnerability.cve_id == cve.upper())
    if product:
        statement = statement.join(Alias, Alias.vulnerability_id == Vulnerability.id).where(
            Alias.value.ilike(f"%{product}%")
        )
    if since:
        from datetime import datetime

        try:
            modified_since = datetime.fromisoformat(since.replace("Z", "+00:00"))
        except ValueError:
            modified_since = None
        if modified_since is not None:
            statement = statement.where(Vulnerability.modified_at >= modified_since)

    total = len(db.scalars(statement).all())
    statement = statement.order_by(Vulnerability.modified_at.desc()).offset(
        (page - 1) * page_size
    ).limit(page_size)
    items = [
        VulnerabilitySummary(
            id=item.id,
            cve_id=item.cve_id,
            internal_id=item.internal_id,
            title=item.title,
            published_at=item.published_at,
            modified_at=item.modified_at,
        )
        for item in db.scalars(statement)
    ]
    return Page(items=items, page=page, page_size=page_size, total=total)


@router.get("/{vulnerability_id}", response_model=VulnerabilityDetail)
def get_vulnerability(
    vulnerability_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> VulnerabilityDetail:
    if vulnerability_id.upper().startswith("CVE-"):
        item = db.scalar(
            select(Vulnerability).where(Vulnerability.cve_id == vulnerability_id.upper())
        )
    else:
        item = db.scalar(
            select(Vulnerability).where(Vulnerability.internal_id == vulnerability_id)
        )
    if item is None:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="Vulnerability not found")
    kev = db.scalar(select(KEVEntry).where(KEVEntry.vulnerability_id == item.id)) is not None
    epss = db.scalar(
        select(EPSSHistory)
        .where(EPSSHistory.vulnerability_id == item.id)
        .order_by(EPSSHistory.retrieved_at.desc())
    )
    cwes = list(
        db.scalars(select(CWE.cwe_id).where(CWE.vulnerability_id == item.id).distinct())
    )
    products = list(
        db.scalars(
            select(AffectedProduct.product)
            .where(AffectedProduct.vulnerability_id == item.id)
            .distinct()
        )
    )
    os_names = list(
        db.scalars(
            select(AffectedOS.name).where(AffectedOS.vulnerability_id == item.id).distinct()
        )
    )
    return VulnerabilityDetail(
        id=item.id,
        cve_id=item.cve_id,
        internal_id=item.internal_id,
        title=item.title,
        published_at=item.published_at,
        modified_at=item.modified_at,
        description=item.description,
        kev=kev,
        epss=epss.score if epss else None,
        epss_percentile=epss.percentile if epss else None,
        cwes=cwes,
        affected_products=products,
        affected_os=os_names,
    )

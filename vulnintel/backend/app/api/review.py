from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.domain import ReviewQueue

router = APIRouter(prefix="/review", tags=["review"])


@router.get("/queue")
def review_queue(
    db: Annotated[Session, Depends(get_db)],
) -> list[dict[str, object]]:
    items = db.scalars(
        select(ReviewQueue).where(ReviewQueue.status == "pending").order_by(ReviewQueue.created_at)
    ).all()
    return [
        {
            "id": item.id,
            "vulnerability_id": item.vulnerability_id,
            "reason": item.reason,
            "status": item.status,
        }
        for item in items
    ]

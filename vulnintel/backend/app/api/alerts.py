from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.domain import AlertSubscription

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertSubscriptionCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    webhook_url: str = Field(min_length=8, max_length=2048)
    min_epss: float | None = Field(default=None, ge=0, le=1)
    kev_only: bool = False
    products: list[str] = Field(default_factory=list)


@router.post("/subscriptions", status_code=201)
def create_subscription(
    body: AlertSubscriptionCreate,
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    if not body.webhook_url.startswith("https://"):
        from fastapi import HTTPException

        raise HTTPException(status_code=400, detail="Webhook must use HTTPS")
    subscription = AlertSubscription(
        name=body.name,
        webhook_url=body.webhook_url,
        min_epss=body.min_epss,
        kev_only=body.kev_only,
        products=body.products,
    )
    db.add(subscription)
    db.commit()
    db.refresh(subscription)
    return {"id": subscription.id}

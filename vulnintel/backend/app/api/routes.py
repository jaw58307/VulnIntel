from datetime import UTC, datetime

from fastapi import APIRouter

from app.core.config import get_settings
from app.schemas.common import HealthResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return basic service health."""
    return HealthResponse(
        status="ok",
        environment=get_settings().environment,
        timestamp=datetime.now(UTC),
    )

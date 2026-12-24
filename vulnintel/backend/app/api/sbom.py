from typing import Any

from fastapi import APIRouter, HTTPException

from app.matching.sbom import parse_sbom

router = APIRouter(prefix="/assets", tags=["assets"])


@router.post("/sbom")
def ingest_sbom(payload: dict[str, Any]) -> dict[str, object]:
    try:
        sbom = parse_sbom(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"format": sbom.format, "component_count": len(sbom.components)}

from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query

from app.explain.layman import build_layman_explanation

router = APIRouter(prefix="/vulnerabilities", tags=["explanation"])


@router.get("/{vulnerability_id}/explain")
def explain_vulnerability(
    vulnerability_id: str,
    level: Annotated[
        Literal["layman", "technical"],
        Query(),
    ] = "layman",
) -> dict[str, str | list[str]]:
    if not vulnerability_id:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    if level == "technical":
        return {
            "text": f"Technical metadata for {vulnerability_id}",
            "cited_fields": ["source_record"],
        }
    result = build_layman_explanation(
        title=vulnerability_id,
        description="The affected software has been identified.",
        products=[],
        kev=False,
    )
    return {"text": result.text, "cited_fields": result.cited_fields}

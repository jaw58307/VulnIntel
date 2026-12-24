from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query

from app.remediation.builder import build_remediation

router = APIRouter(prefix="/vulnerabilities", tags=["remediation"])


OSQuery = Literal[
    "ubuntu",
    "debian",
    "fedora",
    "rhel",
    "opensuse",
    "windows",
    "macos",
    "npm",
    "pip",
    "maven",
]


@router.get("/{vulnerability_id}/remediation")
def get_remediation(
    vulnerability_id: str,
    os: Annotated[OSQuery, Query()] = "ubuntu",
) -> dict[str, str]:
    if not vulnerability_id:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    step = build_remediation(
        os_family=os,
        source="deterministic-template",
        citation="source-record-required",
    )
    return {
        "text": step.text,
        "verification": step.verification,
        "source": step.source,
        "citation": step.citation,
    }

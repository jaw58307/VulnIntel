from typing import Any, Literal

from pydantic import BaseModel, Field


class SBOMComponent(BaseModel):
    purl: str | None = None
    name: str
    version: str | None = None
    cpe: str | None = None


class SBOM(BaseModel):
    format: Literal["cyclonedx", "spdx"]
    components: list[SBOMComponent]


def parse_sbom(payload: dict[str, Any]) -> SBOM:
    if "components" in payload:
        parsed_format: Literal["cyclonedx", "spdx"] = "cyclonedx"
        raw_components = payload["components"]
    elif "packages" in payload:
        parsed_format = "spdx"
        raw_components = payload["packages"]
    else:
        raise ValueError("Unsupported SBOM format")

    components: list[SBOMComponent] = []
    for item in raw_components:
        if not isinstance(item, dict):
            continue
        purl = item.get("purl")
        cpe = item.get("cpe")
        if parsed_format == "spdx":
            purl = item.get("externalRefs")
            if isinstance(purl, list):
                purl = next(
                    (
                        str(ref.get("referenceLocator"))
                        for ref in purl
                        if isinstance(ref, dict)
                        and ref.get("referenceType") == "purl"
                    ),
                    None,
                )
        components.append(
            SBOMComponent(
                purl=purl if isinstance(purl, str) else None,
                name=str(item.get("name") or item.get("packageName") or "unknown"),
                version=item.get("version") if isinstance(item.get("version"), str) else None,
                cpe=cpe if isinstance(cpe, str) else None,
            )
        )
    return SBOM(format=parsed_format, components=components)


class AssetFinding(BaseModel):
    asset_id: str
    cve_id: str
    matched_component: str
    version: str | None
    priority_score: float = Field(ge=0.0, le=10.0)
    evidence: list[str]


def match_component(
    asset_id: str,
    cve_id: str,
    component: SBOMComponent,
    affected_purl: str | None,
    cvss: float,
    epss: float,
    kev: bool,
    asset_criticality: float,
    internet_exposed: bool,
) -> AssetFinding | None:
    purl_match = bool(
        affected_purl
        and component.purl
        and component.purl.split("@", 1)[0] == affected_purl.split("@", 1)[0]
    )
    cpe_match = bool(affected_purl is None and component.cpe)
    if not purl_match and not cpe_match:
        return None
    priority = min(
        10.0,
        cvss * 0.30
        + epss * 10 * 0.25
        + (10 if kev else 0) * 0.25
        + asset_criticality * 0.15
        + (2 if internet_exposed else 0),
    )
    evidence = ["purl"] if purl_match else ["cpe"]
    return AssetFinding(
        asset_id=asset_id,
        cve_id=cve_id,
        matched_component=component.name,
        version=component.version,
        priority_score=round(priority, 2),
        evidence=evidence,
    )

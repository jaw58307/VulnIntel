import re
from typing import Any

from pydantic import BaseModel, Field

CPE_PATTERN = re.compile(r"cpe:2\.3:[aho]:[^:\s]+:[^:\s]+:[^:\s]*")
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
PURL_PATTERN = re.compile(r"\bpkg:[a-z0-9.+-]+/[^\s'\"}\]]+", re.IGNORECASE)


class StructuredExtraction(BaseModel):
    cpes: list[str] = Field(default_factory=list)
    purls: list[str] = Field(default_factory=list)
    cwes: list[str] = Field(default_factory=list)
    affected_os: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    component_names: list[str] = Field(default_factory=list)
    version_ranges: list[dict[str, str]] = Field(default_factory=list)


def extract_structured(payload: dict[str, Any]) -> StructuredExtraction:
    serialized = str(payload)
    cpes = list(dict.fromkeys(CPE_PATTERN.findall(serialized)))
    purls = list(dict.fromkeys(PURL_PATTERN.findall(serialized)))
    cwes = list(dict.fromkeys(cwe.upper() for cwe in CWE_PATTERN.findall(serialized)))

    products: list[str] = []
    for key in ("product", "vendorProject"):
        value = payload.get(key)
        if isinstance(value, str):
            products.append(value)

    affected_os: list[str] = []
    for key in ("affected_os", "os", "platform"):
        value = payload.get(key)
        if isinstance(value, list):
            affected_os.extend(str(item) for item in value)
        elif isinstance(value, str):
            affected_os.append(value)

    components: list[str] = []
    for key in ("module", "component", "package"):
        value = payload.get(key)
        if isinstance(value, str):
            components.append(value)

    ranges: list[dict[str, str]] = []
    for range_item in payload.get("ranges", []) if isinstance(payload.get("ranges"), list) else []:
        if isinstance(range_item, dict):
            ranges.append(
                {
                    "introduced": str(range_item.get("introduced", "")),
                    "fixed": str(range_item.get("fixed", "")),
                }
            )

    return StructuredExtraction(
        cpes=cpes,
        purls=purls,
        cwes=cwes,
        affected_os=list(dict.fromkeys(affected_os)),
        products=list(dict.fromkeys(products)),
        component_names=list(dict.fromkeys(components)),
        version_ranges=ranges,
    )

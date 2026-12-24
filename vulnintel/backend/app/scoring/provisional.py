import re
from hashlib import sha256

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def create_provisional_id(source: str, external_id: str) -> str:
    digest = sha256(f"{source}:{external_id}".encode()).hexdigest()[:16].upper()
    return f"VI-{digest}"


def validate_official_cve(value: str) -> str | None:
    match = CVE_PATTERN.fullmatch(value.strip().upper())
    return match.group(0) if match else None


def link_provisional_to_cve(provisional_id: str, official_cve: str) -> str | None:
    if not provisional_id.startswith("VI-"):
        return None
    return validate_official_cve(official_cve)

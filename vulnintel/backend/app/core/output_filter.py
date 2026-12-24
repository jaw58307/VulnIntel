import re

EXPLOIT_PATTERNS = (
    re.compile(r"\b(exploit code|proof of concept|payload|reverse shell)\b", re.IGNORECASE),
)


def enforce_defensive_output(text: str) -> str:
    """Remove imperative exploit/PoC phrases rather than echoing them."""
    filtered = text
    for pattern in EXPLOIT_PATTERNS:
        filtered = pattern.sub("[filtered defensive reference]", filtered)
    return filtered

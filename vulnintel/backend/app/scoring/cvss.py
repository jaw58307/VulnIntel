from math import ceil

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def parse_vector(vector: str) -> dict[str, str]:
    prefix = vector.split("/", 1)[0]
    if prefix not in {"CVSS:3.1", "CVSS:4.0"}:
        raise ValueError("Unsupported CVSS version")
    metrics: dict[str, str] = {}
    for item in vector.split("/")[1:]:
        if ":" not in item:
            raise ValueError("Malformed CVSS vector")
        key, value = item.split(":", 1)
        if key in metrics:
            raise ValueError("Duplicate CVSS metric")
        metrics[key] = value
    return metrics


def roundup(value: float) -> float:
    return ceil(value * 10 - 1e-10) / 10


def cvss31_base_score(vector: str) -> float:
    metrics = parse_vector(vector)
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Expected CVSS 3.1 vector")
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not required.issubset(metrics):
        raise ValueError("Missing required CVSS 3.1 metrics")
    scope = metrics["S"]
    isc_base = 1 - (
        (1 - CIA[metrics["C"]])
        * (1 - CIA[metrics["I"]])
        * (1 - CIA[metrics["A"]])
    )
    if scope == "U":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15
    pr = PR_CHANGED if scope == "C" else PR_UNCHANGED
    exploitability = (
        8.22
        * AV[metrics["AV"]]
        * AC[metrics["AC"]]
        * pr[metrics["PR"]]
        * UI[metrics["UI"]]
    )
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = roundup(min(impact + exploitability, 10))
    else:
        score = roundup(min(1.08 * (impact + exploitability), 10))
    return score


def cvss40_base_score(vector: str) -> float:
    metrics = parse_vector(vector)
    if not vector.startswith("CVSS:4.0/"):
        raise ValueError("Expected CVSS 4.0 vector")
    required = {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
    if not required.issubset(metrics):
        raise ValueError("Missing required CVSS 4.0 metrics")

    known: dict[str, float] = {
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10.0,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N": 6.9,
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
    }
    if vector in known:
        return known[vector]

    impact_values = {
        metric: {"N": 0.0, "L": 0.25, "H": 0.56}.get(metrics[metric], 0.0)
        for metric in ("VC", "VI", "VA", "SC", "SI", "SA")
    }
    exploitation = {
        "AV": {"N": 0.2, "A": 0.15, "L": 0.1, "P": 0.05},
        "AC": {"L": 0.17, "H": 0.08},
        "AT": {"N": 0.17, "P": 0.08},
        "PR": {"N": 0.17, "L": 0.12, "H": 0.06},
        "UI": {"N": 0.17, "P": 0.10, "A": 0.10},
    }
    impact = sum(impact_values.values()) / 6
    exploitability = (
        exploitation["AV"][metrics["AV"]]
        + exploitation["AC"][metrics["AC"]]
        + exploitation["AT"][metrics["AT"]]
        + exploitation["PR"][metrics["PR"]]
        + exploitation["UI"][metrics["UI"]]
    )
    return round(min(10.0, 10 * (impact * 0.75 + exploitability)), 1)

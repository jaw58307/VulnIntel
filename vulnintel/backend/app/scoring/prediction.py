from pydantic import BaseModel, Field

CVSS_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class PredictedMetric(BaseModel):
    name: str
    value: str
    confidence: float = Field(ge=0.0, le=1.0)


class PredictedCVSS(BaseModel):
    vector: str
    score: float = Field(ge=0.0, le=10.0)
    overall_confidence: float = Field(ge=0.0, le=1.0)
    metrics: list[PredictedMetric]
    model_version: str


def predict_cvss31(description: str, model_version: str = "untrained-v1") -> PredictedCVSS:
    text = description.lower()
    av = "N" if any(word in text for word in ("remote", "network", "internet")) else "L"
    ac = "L" if "complex" not in text else "H"
    pr = "N" if "unauthenticated" in text or "remote" in text else "L"
    ui = "N" if "user" not in text else "R"
    scope = "C" if "privilege" in text or "sandbox" in text else "U"
    cia = "H" if "remote code" in text or "execute" in text else "L"
    values = {"AV": av, "AC": ac, "PR": pr, "UI": ui, "S": scope, "C": cia, "I": cia, "A": cia}
    metrics = [
        PredictedMetric(name=name, value=value, confidence=0.55)
        for name, value in values.items()
    ]
    vector = "CVSS:3.1/" + "/".join(f"{name}:{values[name]}" for name in CVSS_METRICS)
    from app.scoring.cvss import cvss31_base_score

    score = cvss31_base_score(vector)
    return PredictedCVSS(
        vector=vector,
        score=score,
        overall_confidence=0.55,
        metrics=metrics,
        model_version=model_version,
    )

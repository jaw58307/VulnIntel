import re

from pydantic import BaseModel, Field


class LaymanExplanation(BaseModel):
    text: str = Field(max_length=500)
    cited_fields: list[str] = Field(default_factory=list)


def build_layman_explanation(
    title: str,
    description: str,
    products: list[str],
    kev: bool,
) -> LaymanExplanation:
    clean_title = re.sub(r"\s+", " ", title).strip()
    risk = "It is listed by CISA as exploited." if kev else "No CISA exploitation status was found."
    affected = ", ".join(products) if products else "the affected software"
    text = (
        f"{clean_title}. This affects {affected}. {risk} "
        "Apply a vendor-provided update and verify the installed version."
    )
    return LaymanExplanation(
        text=text[:500],
        cited_fields=["title", "description", "affected_products", "kev"],
    )

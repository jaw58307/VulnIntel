from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/glossary", tags=["glossary"])


class GlossaryItem(BaseModel):
    term: str
    definition: str


@router.get("", response_model=list[GlossaryItem])
def list_glossary() -> list[GlossaryItem]:
    return [
        GlossaryItem(term="CVE", definition="A publicly assigned vulnerability identifier."),
        GlossaryItem(term="CVSS", definition="A vulnerability severity scoring framework."),
        GlossaryItem(term="EPSS", definition="A probability estimate of exploitation."),
        GlossaryItem(term="KEV", definition="CISA Known Exploited Vulnerabilities catalog."),
    ]

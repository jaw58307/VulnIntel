from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.alerts import router as alert_router
from app.api.explain import router as explain_router
from app.api.glossary import router as glossary_router
from app.api.remediation import router as remediation_router
from app.api.review import router as review_router
from app.api.routes import router
from app.api.sbom import router as sbom_router
from app.api.vulnerabilities import router as vulnerability_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimitMiddleware
from app.core.security import SecurityHeadersMiddleware

configure_logging()
settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="0.6.0",
    description="Defensive real-time vulnerability intelligence platform",
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware, limit=settings.rate_limit_per_minute)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "HEAD", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(router)
app.include_router(vulnerability_router)
app.include_router(alert_router)
app.include_router(glossary_router)
app.include_router(remediation_router)
app.include_router(explain_router)
app.include_router(review_router)
app.include_router(sbom_router)

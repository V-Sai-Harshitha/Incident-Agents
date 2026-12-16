import os
import time
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from prometheus_fastapi_instrumentator import Instrumentator

from incident_platform_api.api.applications import requests_router, router as applications_router
from incident_platform_api.api.auth import router as auth_router
from incident_platform_api.api.incidents import router as incident_router
from incident_platform_api.api.public_onboarding import router as public_onboarding_router
from incident_platform_api.api.temporal_trigger import router as temporal_trigger_router
from incident_platform_api.api.viewer import router as viewer_router
from incident_platform_api.core.database import create_tables
from incident_platform_api.core.logger import logger
from incident_platform_api.services.telemetry_access import telemetry_origins


app = FastAPI(
    title="AI Incident Response Platform",
    description="Incident ingestion, analysis, reporting, and approval API",
    version="1.0.0",
)

allowed_origins = [
    value.strip()
    for value in os.getenv("FRONTEND_ALLOWED_ORIGINS", "").split(",")
    if value.strip()
]
for origin in telemetry_origins():
    if origin not in allowed_origins:
        allowed_origins.append(origin)
if allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Correlation-ID",
            "X-Request-ID",
            "X-Trace-ID",
            "X-Incident-Telemetry-Key",
        ],
    )


@app.middleware("http")
async def correlation_headers(request: Request, call_next):
    response = await call_next(request)
    for header in ("x-request-id", "x-trace-id", "x-correlation-id"):
        value = request.headers.get(header)
        if value:
            response.headers[header] = value
    if request.url.path in ("/docs", "/openapi.json", "/redoc"):
        response.headers["Cache-Control"] = "no-store"
    return response


Instrumentator().instrument(app).expose(app)


@app.on_event("startup")
def startup() -> None:
    for attempt in range(10):
        try:
            create_tables()
            logger.info("Connected to Incident Platform MySQL")
            return
        except Exception as error:
            logger.exception(
                "Incident Platform MySQL not ready",
                extra={"attempt": attempt + 1, "error": str(error)},
            )
            if attempt == 9:
                raise
            time.sleep(5)


app.include_router(auth_router)
app.include_router(applications_router)
app.include_router(requests_router)
app.include_router(public_onboarding_router)
app.include_router(viewer_router)
app.include_router(incident_router)
app.include_router(temporal_trigger_router)
package_root = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=package_root / "static"), name="static")
client_assets = package_root.parents[1] / "client-assets"
app.mount("/client-assets", StaticFiles(directory=client_assets), name="client-assets")


@app.get("/")
def root() -> dict[str, str]:
    return {"message": "AI Incident Response Platform Running"}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "UP"}


# Public onboarding pages (no login): the only unauthenticated HTML the API
# serves. They are static files with strict cache rules because the
# credentials page handles one-time secrets.
@app.get("/request-access", include_in_schema=False)
def request_access_page() -> FileResponse:
    return FileResponse(package_root / "static" / "request-access.html")


@app.get("/verify/{token}", include_in_schema=False)
def verify_page(token: str) -> FileResponse:
    return FileResponse(package_root / "static" / "verify.html")


@app.get("/credentials/{token}", include_in_schema=False)
def credentials_page(token: str) -> FileResponse:
    return FileResponse(
        package_root / "static" / "credentials.html",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


# Read-only incident view for application owners. One page serves both the
# email form and the sign-in link target; it handles session tokens, so it is
# never cached.
@app.get("/welcome/{token}", include_in_schema=False)
def welcome_page(token: str) -> FileResponse:
    return FileResponse(package_root / "static" / "welcome.html")


@app.get("/my-incidents", include_in_schema=False)
@app.get("/my-incidents/sign-in/{token}", include_in_schema=False)
def my_incidents_page(token: str | None = None) -> FileResponse:
    return FileResponse(
        package_root / "static" / "my-incidents.html",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"},
    )

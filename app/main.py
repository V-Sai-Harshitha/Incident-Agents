import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse
from prometheus_fastapi_instrumentator import Instrumentator

from app.core.logger import logger

from app.api.orders import router as order_router
from app.core.database import create_tables
from app.api.incidents import router as incident_router
from app.services.incident_trigger import trigger_incident

app = FastAPI(
    title="AI Incident Response Platform",
    description="FastAPI Application for AI-driven Incident Response",
    version="1.0.0",
)

Instrumentator().instrument(app).expose(app)


# Incident with intension for testing#
# @app.get("/test/error")
# async def test_error():
#     raise RuntimeError(
#         "CRITICAL: Database connection pool exhausted"
#     )

# @app.get("/test/incident/timeout")
# async def test_timeout():
#     time.sleep(30)
#     return {"status": "completed"}

# @app.get("/test/incident/db-sql")
# async def test_db_sql():
#     cursor = db.cursor()
#     cursor.execute(
#         "SELECT * FROM table_that_does_not_exist"
#     )
#     return {"status": "ok"}

# Incident with intension for testing#

@app.on_event("startup")
def startup():

    max_retries = 10

    for attempt in range(max_retries):

        try:
            logger.info(f"Connecting to MySQL... Attempt {attempt + 1}")

            create_tables()

            logger.info("Connected to MySQL successfully!")

            break

        except Exception as e:

            logger.exception(
                "MySQL not ready",
                extra={"attempt": attempt + 1, "error": str(e)}
            )

            if attempt == max_retries - 1:
                raise

            time.sleep(5)


app.include_router(order_router)
app.include_router(incident_router)


@app.get("/")
def root():
    return {
        "message": "AI Incident Response Platform Running"
    }


@app.get("/health")
def health():
    return {
        "status": "UP"
    }



@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception,
):

    if isinstance(exc, HTTPException):
        return await http_exception_handler(
            request,
            exc,
        )

    logger.exception(
        "Unhandled application exception",
        extra={
            "path": str(request.url),
            "method": request.method,
        },
    )

    # --------------------------------------------------------
    # Automatically create incident
    # --------------------------------------------------------

    try:

        incident = await trigger_incident(
            source="order-service",
            event_type="application_error",
            component="order-service",
            message=(
                f"Unhandled exception: {exc}"
            ),
            severity="HIGH",
            metadata={
                "path": str(request.url),
                "method": request.method,
                "exception_type": type(exc).__name__,
            },
        )

        logger.info(
            "Incident workflow started",
            extra={
                "incident_id": incident["incident_id"],
                "workflow_id": incident["workflow_id"],
            },
        )

    except Exception as incident_exc:

        # Don't hide the original 500 error if
        # Temporal itself fails.
        logger.exception(
            "Failed to trigger incident workflow",
            extra={
                "error": str(incident_exc),
            },
        )

    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal Server Error"
        },
    )
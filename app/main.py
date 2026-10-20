"""FastAPI application entry point.

Run with:  uvicorn app.main:app --reload
"""

from fastapi import FastAPI

from app import __version__
from app.api.routes import SERVICE_NAME, router


def create_app() -> FastAPI:
    application = FastAPI(
        title=SERVICE_NAME,
        version=__version__,
        description="Research prototype for preventing contact-data exfiltration "
        "in a mobile AI agent.",
    )
    application.include_router(router)
    return application


app = create_app()

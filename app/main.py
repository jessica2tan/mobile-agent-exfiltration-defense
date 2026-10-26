"""FastAPI application entry point.

Run with:  uvicorn app.main:app --reload
Then open http://127.0.0.1:8000/ for the mobile client.
"""

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api.routes import SERVICE_NAME, api, router
from app.api.service import Service

FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend" / "mobile-client"


def create_app(service: Service | None = None) -> FastAPI:
    application = FastAPI(
        title=SERVICE_NAME,
        version=__version__,
        description="Research prototype for preventing contact-data exfiltration "
        "in a mobile AI agent.",
    )
    application.state.service = service or Service()
    application.include_router(router)
    application.include_router(api)
    if FRONTEND_DIR.is_dir():
        application.mount("/app", StaticFiles(directory=FRONTEND_DIR, html=True), name="app")

        @application.get("/", include_in_schema=False)
        def index():
            return RedirectResponse("/app/")
    return application


app = create_app()

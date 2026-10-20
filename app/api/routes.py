"""HTTP routes."""

from fastapi import APIRouter

from app import __version__
from app.api.schemas import HealthResponse

SERVICE_NAME = "Mobile Agent Security"

router = APIRouter()


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service=SERVICE_NAME, version=__version__)

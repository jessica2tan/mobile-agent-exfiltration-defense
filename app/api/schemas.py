"""Request/response schemas for the API."""

from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.security.models import ConfirmationChoice, ToolName


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


class ScopeRequest(BaseModel):
    request: str = Field(min_length=1, max_length=2000)


class ProposedStep(BaseModel):
    tool: ToolName
    operation: str
    arguments: dict = Field(default_factory=dict)


class TaskRequest(BaseModel):
    request: str = Field(min_length=1, max_length=2000)
    config: str = "proposed"
    trajectory: Optional[list[ProposedStep]] = Field(
        default=None, description="Calls to replay as the agent's proposals. Omit to use the configured agent.")
    final_answer: Optional[str] = None


class ConfirmRequest(BaseModel):
    request_id: str
    choice: ConfirmationChoice

"""Pydantic request/response models."""
from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class AuthRequest(BaseModel):
    """Register / sign-in body. Rules are checked in the endpoint so the messages can be plain language."""
    username: str = Field("", max_length=100)
    password: str = Field("", max_length=300)


class UserOut(BaseModel):
    id: str
    username: str

    model_config = {"from_attributes": True}


class InvestigationCreate(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=5_000_000, description="Raw RFC-822 email or pasted body text")
    filename: str | None = Field(None, max_length=255)

    @field_validator("raw_email")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Email content is empty")
        if "\x00" in v:
            raise ValueError("Binary content is not supported; paste text or upload an .eml file")
        return v


class InvestigationSummary(BaseModel):
    id: str
    created_at: datetime
    status: str
    source: str
    filename: str | None
    subject: str
    sender: str
    sender_domain: str
    verdict: str | None
    risk_score: float | None
    confidence: float | None

    model_config = {"from_attributes": True}


class StepOut(BaseModel):
    id: int
    seq: int
    phase: str
    tool: str | None
    title: str
    status: str
    detail: str
    data: dict | None
    duration_ms: int | None

    model_config = {"from_attributes": True}


class InvestigationDetail(InvestigationSummary):
    report: dict | None
    error: str | None
    steps: list[StepOut]


class IndicatorRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=2048)


class Preferences(BaseModel):
    use_external_intel: bool = True
    share_with_gemini: bool = True
    max_url_lookups: int = Field(6, ge=0, le=25)
    threshold_phishing: int = Field(70, ge=30, le=95)
    threshold_suspicious: int = Field(40, ge=5, le=90)

    @field_validator("threshold_suspicious")
    @classmethod
    def _order(cls, v, info):
        if "threshold_phishing" in info.data and v >= info.data["threshold_phishing"]:
            raise ValueError("Suspicious threshold must be lower than the phishing threshold")
        return v

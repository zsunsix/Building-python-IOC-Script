from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from libs.security.rbac import Role

IOCType = Literal["ip", "domain", "hash", "process", "ja3"]


class LoginIn(BaseModel):
    username: str
    password: str
    otp: str | None = None


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MFAEnrollOut(BaseModel):
    secret: str
    provisioning_uri: str


class MFAVerifyIn(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12)
    role: Role = Role.VIEWER
    tenant_id: int | None = None


class IOCIn(BaseModel):
    value: str = Field(min_length=1, max_length=512)
    type: IOCType
    confidence: int = Field(default=50, ge=0, le=100)
    source: str | None = None


class IOCOut(IOCIn):
    model_config = ConfigDict(from_attributes=True)
    id: int
    tenant_id: int | None
    created_at: datetime


class AlertIn(BaseModel):
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    risk_score: int = Field(ge=0, le=100)
    host: str | None = None
    agent_id: str | None = None
    details: str | None = None


class AlertOut(AlertIn):
    model_config = ConfigDict(from_attributes=True)
    id: int
    status: str
    case_id: int | None
    created_at: datetime


class AlertUpdate(BaseModel):
    status: Literal["new", "acknowledged", "closed"]


class AgentIn(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    hostname: str
    os: Literal["windows", "linux", "macos"]


class AgentOut(AgentIn):
    model_config = ConfigDict(from_attributes=True)
    last_seen: datetime


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    user: str
    action: str
    target: str | None
    timestamp: datetime

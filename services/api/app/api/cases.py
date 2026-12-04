"""Gestão de casos: agrupa alertas, comentários e ações de resposta de uma investigação."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.core.deps import DB, audit, require
from app.schemas import AlertOut
from libs.security.rbac import Role
from libs.storage.models import Alert, Case, CaseComment, ResponseAction, User

router = APIRouter(prefix="/cases", tags=["cases"])

Severity = Literal["info", "low", "medium", "high", "critical"]
CaseStatus = Literal["open", "in_progress", "closed"]


class CaseIn(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    description: str | None = None
    severity: Severity = "medium"
    assignee: str | None = None
    alert_ids: list[int] = []


class CaseUpdate(BaseModel):
    title: str | None = Field(None, min_length=1, max_length=256)
    description: str | None = None
    severity: Severity | None = None
    status: CaseStatus | None = None
    assignee: str | None = None


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    description: str | None
    status: str
    severity: str
    assignee: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=20000)


class CommentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    author: str
    body: str
    created_at: datetime


class CaseDetail(CaseOut):
    alerts: list[AlertOut]
    comments: list[CommentOut]
    actions: list[dict]


class LinkAlerts(BaseModel):
    alert_ids: list[int] = Field(min_length=1)


def get_case(db, case_id: int, user: User) -> Case:
    case = db.query(Case).filter_by(id=case_id, tenant_id=user.tenant_id).first()
    if case is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Caso não encontrado")
    return case


def link_alerts(db, case: Case, alert_ids: list[int]) -> int:
    alerts = db.query(Alert).filter(Alert.id.in_(alert_ids), Alert.tenant_id == case.tenant_id).all()
    if len(alerts) != len(set(alert_ids)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Algum alerta não existe neste tenant")
    for a in alerts:
        a.case_id = case.id
        if a.status == "new":
            a.status = "acknowledged"
    return len(alerts)


@router.get("", response_model=list[CaseOut])
def list_cases(
    db: DB,
    status_: CaseStatus | None = Query(None, alias="status"),
    assignee: str | None = None,
    limit: int = 100,
    user: User = Depends(require(Role.VIEWER)),
):
    q = db.query(Case).filter_by(tenant_id=user.tenant_id)
    if status_:
        q = q.filter_by(status=status_)
    if assignee:
        q = q.filter_by(assignee=assignee)
    return q.order_by(Case.id.desc()).limit(min(limit, 1000)).all()


@router.post("", response_model=CaseOut, status_code=201)
def create_case(body: CaseIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    case = Case(
        tenant_id=user.tenant_id,
        title=body.title,
        description=body.description,
        severity=body.severity,
        assignee=body.assignee,
        created_by=user.username,
    )
    db.add(case)
    db.flush()
    if body.alert_ids:
        link_alerts(db, case, body.alert_ids)
    audit(db, user, "case.create", str(case.id))
    db.commit()
    return case


@router.get("/{case_id}", response_model=CaseDetail)
def case_detail(case_id: int, db: DB, user: User = Depends(require(Role.VIEWER))):
    case = get_case(db, case_id, user)
    alerts = db.query(Alert).filter_by(case_id=case.id).order_by(Alert.id).all()
    comments = db.query(CaseComment).filter_by(case_id=case.id).order_by(CaseComment.id).all()
    actions = db.query(ResponseAction).filter_by(case_id=case.id).order_by(ResponseAction.id).all()
    return CaseDetail(
        **CaseOut.model_validate(case).model_dump(),
        alerts=[AlertOut.model_validate(a) for a in alerts],
        comments=[CommentOut.model_validate(c) for c in comments],
        actions=[
            {"id": a.id, "action": a.action, "agent_id": a.agent_id, "status": a.status, "result": a.result}
            for a in actions
        ],
    )


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(case_id: int, body: CaseUpdate, db: DB, user: User = Depends(require(Role.ANALYST))):
    case = get_case(db, case_id, user)
    changes = body.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(case, field, value)
    if changes.get("status") == "closed":
        case.closed_at = datetime.now(UTC)
        db.query(Alert).filter_by(case_id=case.id).update({"status": "closed"})
    elif "status" in changes:
        case.closed_at = None
    audit(db, user, "case.update", f"{case.id}:{','.join(changes)}")
    db.commit()
    return case


@router.post("/{case_id}/comments", response_model=CommentOut, status_code=201)
def add_comment(case_id: int, body: CommentIn, db: DB, user: User = Depends(require(Role.ANALYST))):
    case = get_case(db, case_id, user)
    comment = CaseComment(case_id=case.id, author=user.username, body=body.body)
    db.add(comment)
    audit(db, user, "case.comment", str(case.id))
    db.commit()
    return comment


@router.post("/{case_id}/alerts")
def add_alerts(case_id: int, body: LinkAlerts, db: DB, user: User = Depends(require(Role.ANALYST))):
    case = get_case(db, case_id, user)
    linked = link_alerts(db, case, body.alert_ids)
    audit(db, user, "case.link_alerts", f"{case.id}:{body.alert_ids}")
    db.commit()
    return {"linked": linked}

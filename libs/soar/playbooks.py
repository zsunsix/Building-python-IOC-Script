"""SOAR: playbooks em YAML disparados por alertas.

Exemplo (rules/playbooks/*.yml):

    name: Isolar host com malware crítico
    trigger:
      min_severity: critical
      engines: [yara, ioc]
    actions:
      - type: create_case
      - type: block_ioc
      - type: isolate_host          # exige aprovação de um manager por padrão
      - type: notify_webhook
        params: {url: https://hooks.exemplo.com/xdr}

Ações que mexem no endpoint (isolate_host, unisolate_host, kill_process) viram
ResponseAction com status `awaiting_approval`, a menos que `require_approval: false`.
"""

import json
import logging
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy.orm import Session

from libs.schemas.events import Detection
from libs.storage.models import IOC, Alert, Case, ResponseAction

log = logging.getLogger(__name__)

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
ENDPOINT_ACTIONS = {"isolate_host", "unisolate_host", "kill_process"}
ActionType = Literal["create_case", "block_ioc", "notify_webhook", "isolate_host", "unisolate_host", "kill_process"]


class Trigger(BaseModel):
    min_severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    min_risk: int | None = Field(None, ge=0, le=100)
    engines: list[str] | None = None  # pelo menos um match de algum destes motores
    rule_contains: str | None = None  # trecho do nome de alguma regra que casou
    event_types: list[str] | None = None


class ActionSpec(BaseModel):
    type: ActionType
    require_approval: bool | None = None
    params: dict[str, Any] = {}

    @property
    def needs_approval(self) -> bool:
        if self.require_approval is not None:
            return self.require_approval
        return self.type in ENDPOINT_ACTIONS


class Playbook(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True
    tenants: list[int] | None = None  # None = todos os tenants
    trigger: Trigger
    actions: list[ActionSpec] = Field(min_length=1)

    def matches(self, alert: Alert, det: Detection) -> bool:
        t = self.trigger
        if not self.enabled or (self.tenants is not None and alert.tenant_id not in self.tenants):
            return False
        if t.min_severity and SEVERITY_ORDER.index(alert.severity) < SEVERITY_ORDER.index(t.min_severity):
            return False
        if t.min_risk is not None and alert.risk_score < t.min_risk:
            return False
        if t.engines and not any(m.engine in t.engines for m in det.matches):
            return False
        if t.rule_contains and not any(t.rule_contains.lower() in m.rule.lower() for m in det.matches):
            return False
        if t.event_types and det.event.event_type not in t.event_types:
            return False
        return True


def load_playbooks(directory: str) -> list[Playbook]:
    out = []
    for path in sorted(Path(directory).glob("*.y*ml")):
        try:
            out.append(Playbook.model_validate(yaml.safe_load(path.read_text())))
        except (yaml.YAMLError, ValidationError, TypeError) as exc:
            log.warning("Playbook inválido ignorado %s: %s", path.name, exc)
    return out


class PlaybookRunner:
    def __init__(self, playbooks: list[Playbook], http: httpx.Client | None = None, default_webhook: str | None = None):
        self.playbooks = playbooks
        self.http = http or httpx.Client(timeout=10)
        self.default_webhook = default_webhook

    def run(self, db: Session, alert: Alert, det: Detection) -> list[dict]:
        """Executa os playbooks que casam com o alerta. Devolve um registro do que foi feito."""
        log_entries = []
        for pb in self.playbooks:
            if not pb.matches(alert, det):
                continue
            ctx = {"case_id": alert.case_id}
            for action in pb.actions:
                try:
                    result = getattr(self, f"_{action.type}")(db, alert, det, pb, action, ctx)
                except Exception as exc:  # uma ação com erro não pode derrubar o worker
                    log.exception("Playbook %s, ação %s falhou", pb.name, action.type)
                    result = f"erro: {exc}"
                log_entries.append({"playbook": pb.name, "action": action.type, "result": result})
            db.commit()
        return log_entries

    def _create_case(self, db, alert, det, pb, action, ctx) -> str:
        if alert.case_id:
            return f"alerta já está no caso {alert.case_id}"
        case = Case(
            tenant_id=alert.tenant_id,
            title=action.params.get("title") or f"[{pb.name}] {alert.title}"[:256],
            description=f"Criado automaticamente pelo playbook '{pb.name}'.",
            severity=alert.severity,
            assignee=action.params.get("assignee"),
            created_by=f"playbook:{pb.name}"[:64],
        )
        db.add(case)
        db.flush()
        alert.case_id, alert.status = case.id, "acknowledged"
        ctx["case_id"] = case.id
        return f"caso {case.id} criado"

    def _block_ioc(self, db, alert, det, pb, action, ctx) -> str:
        ev = det.event
        candidates = [("ip", ev.remote_ip), ("domain", ev.domain), ("hash", ev.file_hash), ("ja3", ev.ja3)]
        allowed = set(action.params.get("types") or ["ip", "domain", "hash", "ja3"])
        added = []
        for ioc_type, value in candidates:
            if not value or ioc_type not in allowed:
                continue
            value = value.strip().lower()
            exists = db.query(IOC).filter_by(tenant_id=alert.tenant_id, type=ioc_type, value=value).first()
            if exists is None:
                db.add(
                    IOC(
                        tenant_id=alert.tenant_id,
                        type=ioc_type,
                        value=value,
                        confidence=int(action.params.get("confidence", 80)),
                        source=f"playbook:{pb.name}"[:128],
                    )
                )
                added.append(f"{ioc_type}:{value}")
        return f"IOCs adicionados: {', '.join(added)}" if added else "nenhum observável novo"

    def _notify_webhook(self, db, alert, det, pb, action, ctx) -> str:
        url = action.params.get("url") or self.default_webhook
        if not url:
            return "sem URL de webhook configurada"
        host = alert.host or "-"
        payload = {
            "text": f"[XDR] {alert.severity.upper()} {alert.title} (host {host}, risco {alert.risk_score})",
            "playbook": pb.name,
            "alert_id": alert.id,
            "tenant_id": alert.tenant_id,
            "case_id": ctx.get("case_id"),
            "matches": [m.model_dump() for m in det.matches],
        }
        r = self.http.post(url, json=payload)
        return f"webhook HTTP {r.status_code}"

    def _endpoint_action(self, db, alert, det, pb, action, ctx) -> str:
        if not alert.agent_id:
            return "alerta sem agente: ação ignorada"
        params = dict(action.params)
        if action.type == "kill_process":
            pid = det.event.data.get("pid")
            if pid is None:
                return "evento sem PID: ação ignorada"
            params.update(pid=pid, exe=det.event.data.get("exe"), process=det.event.process)
        status = "awaiting_approval" if action.needs_approval else "pending"
        ra = ResponseAction(
            tenant_id=alert.tenant_id,
            agent_id=alert.agent_id,
            action=action.type,
            params=json.dumps(params),
            status=status,
            requested_by=f"playbook:{pb.name}"[:64],
            alert_id=alert.id,
            case_id=ctx.get("case_id"),
        )
        db.add(ra)
        db.flush()
        return f"ação {ra.id} {action.type} ({status})"

    _isolate_host = _endpoint_action
    _unisolate_host = _endpoint_action
    _kill_process = _endpoint_action

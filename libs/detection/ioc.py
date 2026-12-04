"""IOC matching: compara observáveis de um evento com o conjunto de IOCs conhecidos."""

from dataclasses import dataclass

from libs.schemas.events import Match, RawEvent

# Quais campos do evento são comparados com cada tipo de IOC.
FIELDS_BY_TYPE = {
    "ip": ("remote_ip",),
    "domain": ("domain",),
    "hash": ("file_hash",),
    "process": ("process",),
    "ja3": ("ja3",),
}


@dataclass(frozen=True)
class IOCEntry:
    value: str
    type: str
    confidence: int = 50
    source: str | None = None
    tenant_id: int | None = None  # None = global


class IOCIndex:
    """Índice em memória (O(1) por consulta). Valores normalizados em minúsculas."""

    def __init__(self, iocs: list[IOCEntry] | None = None) -> None:
        self._index: dict[tuple[int | None, str, str], IOCEntry] = {}
        for ioc in iocs or []:
            self.add(ioc)

    def add(self, ioc: IOCEntry) -> None:
        self._index[(ioc.tenant_id, ioc.type, ioc.value.strip().lower())] = ioc

    def __len__(self) -> int:
        return len(self._index)

    def lookup(self, ioc_type: str, value: str | None, tenant_id: int | None = None) -> IOCEntry | None:
        """Procura primeiro nos IOCs do tenant, depois nos globais."""
        if not value:
            return None
        key = value.strip().lower()
        if tenant_id is not None and (hit := self._index.get((tenant_id, ioc_type, key))):
            return hit
        return self._index.get((None, ioc_type, key))

    def match_event(self, event: RawEvent) -> list[Match]:
        matches = []
        for ioc_type, fields in FIELDS_BY_TYPE.items():
            for field in fields:
                hit = self.lookup(ioc_type, getattr(event, field), event.tenant_id)
                if hit:
                    matches.append(
                        Match(
                            engine="ioc",
                            rule=f"{hit.type}:{hit.value}",
                            score=hit.confidence,
                            detail=f"source={hit.source}",
                        )
                    )
        return matches

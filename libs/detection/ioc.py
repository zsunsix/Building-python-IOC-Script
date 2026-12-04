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


class IOCIndex:
    """Índice em memória (O(1) por consulta). Valores normalizados em minúsculas."""

    def __init__(self, iocs: list[IOCEntry] | None = None) -> None:
        self._index: dict[tuple[str, str], IOCEntry] = {}
        for ioc in iocs or []:
            self.add(ioc)

    def add(self, ioc: IOCEntry) -> None:
        self._index[(ioc.type, ioc.value.strip().lower())] = ioc

    def __len__(self) -> int:
        return len(self._index)

    def lookup(self, ioc_type: str, value: str | None) -> IOCEntry | None:
        if not value:
            return None
        return self._index.get((ioc_type, value.strip().lower()))

    def match_event(self, event: RawEvent) -> list[Match]:
        matches = []
        for ioc_type, fields in FIELDS_BY_TYPE.items():
            for field in fields:
                hit = self.lookup(ioc_type, getattr(event, field))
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

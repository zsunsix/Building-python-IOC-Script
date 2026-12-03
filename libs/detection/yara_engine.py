"""YARA engine (Fase 1: compila e escaneia arquivos; Fase 2 amplia o uso).

yara-python é opcional. Sem ele instalado, o engine fica desativado em vez de quebrar.
"""

from pathlib import Path

from libs.schemas.events import Match

try:
    import yara
except ImportError:  # pragma: no cover - depende do ambiente
    yara = None


class YaraEngine:
    def __init__(self, rules_dir: str) -> None:
        self.rules = None
        files = {p.stem: str(p) for p in sorted(Path(rules_dir).glob("*.yar"))}
        if yara is not None and files:
            self.rules = yara.compile(filepaths=files)

    @property
    def enabled(self) -> bool:
        return self.rules is not None

    def scan_file(self, path: str, score: int = 70) -> list[Match]:
        if not self.enabled:
            return []
        return [Match(engine="yara", rule=m.rule, score=score) for m in self.rules.match(path)]

    def scan_bytes(self, data: bytes, score: int = 70) -> list[Match]:
        if not self.enabled:
            return []
        return [Match(engine="yara", rule=m.rule, score=score) for m in self.rules.match(data=data)]

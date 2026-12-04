"""YARA engine (Fase 2).

Compila todas as regras `.yar`/`.yara` de um diretório (recursivo) em um único conjunto.
Usado em três lugares: no agente (escaneia executáveis de processos em execução), na API
(`POST /scan`, upload de amostra) e no worker (converte matches enviados pelo agente).

yara-python é opcional: sem ele, o engine fica desativado em vez de quebrar.
"""

import logging
from pathlib import Path

from libs.schemas.events import Match

try:
    import yara
except ImportError:  # pragma: no cover - depende do ambiente
    yara = None

log = logging.getLogger(__name__)

DEFAULT_SCORE = 70
SEVERITY_SCORE = {"low": 30, "medium": 50, "high": 70, "critical": 90}
MAX_SCAN_BYTES = 64 * 1024 * 1024  # não escaneia arquivos maiores que 64 MiB


def yara_available() -> bool:
    return yara is not None


def _score(meta: dict) -> int:
    """Usa `meta: score = N` ou `meta: severity = "high"` da regra, se existirem."""
    if isinstance(meta.get("score"), int):
        return max(0, min(int(meta["score"]), 100))
    return SEVERITY_SCORE.get(str(meta.get("severity", "")).lower(), DEFAULT_SCORE)


def validate_rule(source: str) -> str | None:
    """Devolve None se a regra compila, ou a mensagem de erro."""
    if yara is None:
        return "yara-python não instalado"
    try:
        yara.compile(source=source)
    except yara.Error as exc:
        return str(exc)
    return None


class YaraEngine:
    def __init__(self, rules_dir: str, timeout: int = 30) -> None:
        self.rules = None
        self.timeout = timeout
        self.files: dict[str, str] = {}
        if yara is None:
            log.warning("yara-python não instalado: YARA desativado")
            return
        for path in sorted(Path(rules_dir).rglob("*")):
            if path.suffix in (".yar", ".yara") and path.is_file():
                if (err := validate_rule(path.read_text())) is not None:
                    log.warning("Regra YARA ignorada %s: %s", path, err)
                    continue
                self.files[f"{path.parent.name}_{path.stem}"] = str(path)
        if self.files:
            self.rules = yara.compile(filepaths=self.files)

    @property
    def enabled(self) -> bool:
        return self.rules is not None

    def _to_matches(self, raw) -> list[Match]:
        return [Match(engine="yara", rule=m.rule, score=_score(m.meta), detail=m.meta.get("description")) for m in raw]

    def scan_file(self, path: str) -> list[Match]:
        if not self.enabled:
            return []
        try:
            if Path(path).stat().st_size > MAX_SCAN_BYTES:
                return []
            return self._to_matches(self.rules.match(path, timeout=self.timeout))
        except (OSError, yara.Error) as exc:
            log.debug("Falha ao escanear %s: %s", path, exc)
            return []

    def scan_bytes(self, data: bytes) -> list[Match]:
        if not self.enabled or len(data) > MAX_SCAN_BYTES:
            return []
        return self._to_matches(self.rules.match(data=data, timeout=self.timeout))

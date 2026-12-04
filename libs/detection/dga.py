"""Detector de DGA (domínios gerados por algoritmo).

Modelo de bigramas de caracteres treinado em um vocabulário embutido de palavras e nomes
de domínios legítimos, combinado com entropia, proporção de dígitos e sequências de
consoantes. Domínios gerados aleatoriamente têm baixa verossimilhança de bigramas e alta
entropia. Não pega DGAs baseados em dicionário (ex.: Suppobox); isso fica para um modelo
treinado com dados reais.
"""

import math
import re
from collections import Counter
from functools import lru_cache

from libs.schemas.events import Match, RawEvent

# Vocabulário de referência: palavras comuns em inglês/português e marcas de domínios populares.
_CORPUS = """
google facebook youtube amazon microsoft apple twitter instagram linkedin wikipedia netflix
yahoo bing office live outlook windows update github gitlab stackoverflow reddit whatsapp
mercadolivre globo uol terra americanas magazineluiza bradesco itau caixa santander nubank
correios gov receita detran banco brasil noticias esporte futebol jornal cloud server mail
login account secure service online store shop market news media video music photo travel
the and that have for not with you this but his from they say her she will one all would
there their what out about who get which when make can like time just him know take people
into year your good some could them see other than then now look only come its over think
also back after use two how our work first well way even new want because any these give day
most information business company system network software security data center group health
product search support international national community development research management
university school student education center service services public world home house city
casa trabalho cidade governo saude escola mundo dados empresa seguranca nuvem conta pagamento
compras sistema servico portal acesso cadastro consulta atendimento cliente produto loja
static content delivery images assets api cdn analytics tracking metrics telemetry download
"""
_ALLOWLIST_SUFFIXES = (
    "amazonaws.com", "cloudfront.net", "akamaiedge.net", "akamaized.net", "azureedge.net",
    "googleusercontent.com", "gstatic.com", "windows.net", "office365.com", "fastly.net",
    "cloudflare.net", "in-addr.arpa", "ip6.arpa",
)  # fmt: skip
_MULTI_SUFFIXES = {"com.br", "net.br", "org.br", "gov.br", "co.uk", "org.uk", "com.au", "co.jp", "com.ar", "com.mx"}
_VOWELS = set("aeiouy")


@lru_cache(maxsize=1)
def _model() -> tuple[dict[str, float], float]:
    counts: Counter[str] = Counter()
    for word in _CORPUS.split():
        w = f"^{word}$"
        counts.update(w[i : i + 2] for i in range(len(w) - 1))
    total = sum(counts.values())
    vocab = 40 * 40  # suavização de Laplace sobre o alfabeto estendido
    probs = {bg: math.log((c + 1) / (total + vocab)) for bg, c in counts.items()}
    return probs, math.log(1 / (total + vocab))


def registered_label(domain: str) -> str:
    """'a.b.evil.com.br' -> 'evil'."""
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return labels[-3]
    return labels[-2] if len(labels) >= 2 else labels[0]


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def dga_score(domain: str) -> float:
    """Probabilidade aproximada (0 a 1) de o domínio ser gerado por algoritmo."""
    domain = domain.lower().rstrip(".")
    if not domain or domain.endswith(_ALLOWLIST_SUFFIXES):
        return 0.0
    label = re.sub(r"[^a-z0-9]", "", registered_label(domain))
    if len(label) < 7:
        return 0.0
    probs, unseen = _model()
    w = f"^{label}$"
    bigrams = [w[i : i + 2] for i in range(len(w) - 1)]
    avg_ll = sum(probs.get(bg, unseen) for bg in bigrams) / len(bigrams)
    digits = sum(ch.isdigit() for ch in label) / len(label)
    vowels = sum(ch in _VOWELS for ch in label) / len(label)
    max_consonants = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", label)), default=0)

    # Combinação logística com pesos ajustados à mão sobre exemplos conhecidos (ver testes).
    z = (
        -1.6 * (avg_ll + 6.2)
        + 1.2 * (_entropy(label) - 3.2)
        + 4.0 * digits
        + 0.45 * max(0, max_consonants - 3)
        + 3.0 * max(0, 0.25 - vowels)
        + 0.06 * max(0, len(label) - 12)
        - 1.0
    )
    return 1 / (1 + math.exp(-z))


def detect_dga(event: RawEvent, threshold: float = 0.8, allowlist: tuple[str, ...] = ()) -> list[Match]:
    if not event.domain:
        return []
    domain = event.domain.lower().rstrip(".")
    if any(domain == a or domain.endswith("." + a) for a in allowlist):
        return []
    score = dga_score(event.domain)
    if score < threshold:
        return []
    return [Match(engine="dga", rule=f"domínio suspeito de DGA: {event.domain}", score=int(30 + 40 * score))]

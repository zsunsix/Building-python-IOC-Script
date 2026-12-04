"""Parser do EVE JSON do Suricata: TLS (JA3), DNS e alertas de IDS.

Use o Suricata como sensor de rede (span/tap) e envie o eve.json para `POST /ingest/suricata`.
JA3 precisa estar ligado no suricata.yaml (`app-layer.protocols.tls.ja3-fingerprints: yes`).
"""

SEVERITY_SCORE = {1: 80, 2: 50, 3: 25}


def parse_suricata(record: dict, agent_id: str, host: str | None = None) -> dict | None:
    if not isinstance(record, dict):
        return None
    kind = record.get("event_type")
    base = {
        "agent_id": agent_id,
        "host": host or record.get("host"),
        "remote_ip": record.get("dest_ip"),
        "data": {
            "src_ip": record.get("src_ip"),
            "src_port": record.get("src_port"),
            "remote_port": record.get("dest_port"),
            "proto": record.get("proto"),
            "sensor": "suricata",
        },
    }
    if kind == "tls":
        tls = record.get("tls") or {}
        ja3 = tls.get("ja3") or {}
        base.update(event_type="tls", domain=(tls.get("sni") or "").lower() or None, ja3=ja3.get("hash"))
        base["data"].update(ja3_string=ja3.get("string"), ja3s=(tls.get("ja3s") or {}).get("hash"))
        return base
    if kind == "dns":
        dns = record.get("dns") or {}
        query = dns.get("rrname") or next((q.get("rrname") for q in dns.get("queries") or []), None)
        if not query or dns.get("type") == "answer":
            return None
        base.update(event_type="dns", domain=query.lower().rstrip("."))
        return base
    if kind == "alert":
        alert = record.get("alert") or {}
        base.update(event_type="ids_alert")
        base["data"]["ids_alert"] = {
            "signature": alert.get("signature"),
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "severity": alert.get("severity"),
        }
        return base
    return None

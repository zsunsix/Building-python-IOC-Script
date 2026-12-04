# Roadmap

## Fase 1 (este esqueleto)
- [x] IOC engine (índice em memória, ip/domain/hash/process)
- [x] API FastAPI com /health, JWT, RBAC (viewer < analyst < manager < admin), MFA TOTP
- [x] PostgreSQL (SQLAlchemy 2, `create_all`; Alembic pendente)
- [x] Kafka (tópicos raw-events, detections, alerts, response)
- [x] Worker de detecção com risk score
- [x] OpenSearch (indexação de alertas)
- [x] Agentes psutil (Windows, Linux, macOS)

## Fase 2 (concluída)
- [x] Sigma completa: regras lidas pelo pySigma e avaliadas no stream (AND/OR/NOT, `1 of`, `all of`,
      curingas, contains/startswith/endswith/all/re/cidr/windash/exists/gt/lt/fieldref/cased),
      filtro por `logsource.product` e mapeamento de campos Sysmon. Fora: correlações (`count() by`).
- [x] YARA completa: agente calcula SHA-256 e escaneia executáveis no endpoint (`--yara-rules`),
      worker transforma os matches em alertas, API `POST /scan` para upload de amostras;
      score vem de `meta: severity`/`score` da regra.
- [x] MISP (`/attributes/restSearch`, to_ids), OTX (pulses assinados), TAXII 2.1 (indicadores STIX):
      serviço `intel` sincroniza para a tabela `iocs`, incremental, com estado por feed.
- [x] VirusTotal v3: `GET /enrich/{tipo}/{valor}` e no `/scan`, com cache no Redis (24 h) e
      tratamento do limite de 4 consultas/min.
- Tipos de IOC suportados pelos feeds: ip, domain, hash. URLs ainda são ignoradas.

## Fase 3
ETW, Sysmon, DGA, JA3, ML.

## Fase 4
SOAR (playbooks no tópico `response`), Threat Hunting, Case Management, Multi-tenant.

## Antes de produção
Hardening, pentest, cobertura de testes alta, migrações Alembic, credencial própria para
agentes (mTLS), cifrar segredos MFA em repouso, rate limiting no login, observabilidade
exportando para um coletor OTLP.

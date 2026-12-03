# Roadmap

## Fase 1 (este esqueleto)
- [x] IOC engine (índice em memória, ip/domain/hash/process)
- [x] API FastAPI com /health, JWT, RBAC (viewer < analyst < manager < admin), MFA TOTP
- [x] PostgreSQL (SQLAlchemy 2, `create_all`; Alembic pendente)
- [x] Kafka (tópicos raw-events, detections, alerts, response)
- [x] Worker de detecção com risk score
- [x] OpenSearch (indexação de alertas)
- [x] Agentes psutil (Windows, Linux, macOS)
- [~] Redis: no compose, ainda sem uso no código (cache/rate limit)
- [~] YARA: engine funcional, ainda não plugado ao worker (precisa de coleta de arquivos)
- [~] Sigma: stub com subconjunto mínimo

## Fase 2
YARA completa, Sigma completa (pySigma), MISP, OTX, TAXII, VirusTotal.

## Fase 3
ETW, Sysmon, DGA, JA3, ML.

## Fase 4
SOAR (playbooks no tópico `response`), Threat Hunting, Case Management, Multi-tenant.

## Antes de produção
Hardening, pentest, cobertura de testes alta, migrações Alembic, credencial própria para
agentes (mTLS), cifrar segredos MFA em repouso, rate limiting no login, observabilidade
exportando para um coletor OTLP.

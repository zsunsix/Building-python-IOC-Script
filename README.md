# Building-python-IOC-Script: MVP XDR

Python IOC from Threat Intelligence. Esqueleto executável de uma plataforma XDR: agentes
coletam eventos, a API publica no Kafka, o worker cruza com IOCs e regras Sigma, calcula
o risco e grava alertas no Postgres e no OpenSearch.

> Isto é uma fundação para desenvolvimento e homologação, não um XDR pronto para produção.
> Partes marcadas como **stub** estão indicadas no código e em [docs/roadmap.md](docs/roadmap.md).

```
agente (psutil) ──POST /events──▶ API ──▶ Kafka: raw-events ──▶ worker
                                                                 │ IOC + Sigma
                                                                 │ risk score
                               Postgres (alerts) ◀───────────────┤
                               OpenSearch (xdr-alerts) ◀─────────┤
                               Kafka: detections / alerts ◀──────┘
```

## Subir o ambiente

```bash
cp .env.example .env        # troque todos os CHANGE_ME
docker compose up -d --build
curl http://localhost:8000/health
```

Documentação interativa: http://localhost:8000/docs

### Teste ponta a ponta

```bash
TOKEN=$(curl -s -X POST localhost:8000/auth/login -H 'content-type: application/json' \
  -d '{"username":"admin","password":"SUA_SENHA"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

curl -X POST localhost:8000/iocs -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"value":"198.51.100.9","type":"ip","confidence":85,"source":"manual"}'

curl -X POST localhost:8000/events -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '[{"agent_id":"ag-1","host":"endpoint01","event_type":"network","remote_ip":"198.51.100.9"}]'

curl localhost:8000/alerts -H "Authorization: Bearer $TOKEN"
```

O worker recarrega os IOCs do banco a cada 60 s.

### Agente

```bash
pip install -r agent/requirements.txt
python -m agent.linux.agent --once                                   # só imprime
XDR_API_URL=http://localhost:8000 XDR_TOKEN=$TOKEN python -m agent.linux.agent
```

`agent.windows.agent` e `agent.macos.agent` funcionam igual.

## Desenvolvimento

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
ruff check . && bandit -r libs services agent -ll
```

Os testes usam SQLite e um barramento em memória, então não precisam de Docker.

## Estrutura

| Caminho | Conteúdo |
|---|---|
| `services/api/app` | FastAPI: rotas, schemas, dependências de auth/RBAC |
| `services/worker` | Consumidor Kafka de detecção |
| `libs/common` | Configuração (`.env`) e OpenTelemetry |
| `libs/security` | JWT, RBAC, senhas (bcrypt), MFA TOTP |
| `libs/events` | Barramento Kafka / em memória e nomes dos tópicos |
| `libs/schemas` | Modelos de evento (`RawEvent`, `Match`, `Detection`) |
| `libs/storage` | SQLAlchemy: `User`, `IOC`, `Alert`, `Agent`, `AuditLog`, `MFASecret` |
| `libs/detection` | IOC matching, correlação/risk score, YARA, Sigma (stub) |
| `agent/` | Agentes psutil por sistema operacional |
| `rules/` | Regras YARA e Sigma de exemplo |
| `tests/` | unit, integration, security |

## Endpoints

| Método | Rota | Papel mínimo |
|---|---|---|
| GET | `/health` | público |
| POST | `/auth/login` | público (com `otp` se MFA ativo) |
| POST | `/auth/mfa`, `/auth/mfa/verify` | autenticado |
| POST | `/auth/users` | admin |
| GET / POST | `/iocs` | viewer / analyst |
| GET / POST | `/alerts` | viewer / analyst |
| GET | `/detections` | viewer |
| GET / POST | `/agents` | viewer / analyst |
| POST | `/events` | analyst |
| GET | `/audit` | manager |

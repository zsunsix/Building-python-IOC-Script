# Building-python-IOC-Script: MVP XDR

Python IOC from Threat Intelligence. Esqueleto executável de uma plataforma XDR: agentes
coletam eventos, a API publica no Kafka, o worker cruza com IOCs e regras Sigma, calcula
o risco e grava alertas no Postgres e no OpenSearch.

> Isto é uma fundação para desenvolvimento e homologação, não um XDR pronto para produção.
> Partes ainda limitadas estão indicadas no código e em [docs/roadmap.md](docs/roadmap.md).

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

### Threat intelligence (Fase 2)

Preencha no `.env` as fontes que você usa (`MISP_URL`/`MISP_API_KEY`, `OTX_API_KEY`,
`TAXII_COLLECTION_URL`, `VIRUSTOTAL_API_KEY`). O serviço `intel` sincroniza os feeds para
a tabela de IOCs a cada `INTEL_SYNC_INTERVAL` segundos; um gerente pode forçar com
`POST /intel/sync`.

```bash
curl localhost:8000/intel/feeds -H "Authorization: Bearer $TOKEN"          # estado dos feeds
curl localhost:8000/enrich/hash/<sha256> -H "Authorization: Bearer $TOKEN"  # VirusTotal
curl -X POST localhost:8000/scan -H "Authorization: Bearer $TOKEN" -F file=@amostra.bin  # YARA + IOC + VT
python -m services.intel.sync_service --once                                # sincroniza uma vez
```

### Telemetria externa (Fase 3)

`POST /ingest/{sysmon|silketw|suricata}?agent_id=...&host=...` recebe uma lista de registros
e converte para o formato interno:

- **Sysmon**: XML do evento ou JSON do Winlogbeat. Ou rode o agente Windows com `--sysmon`.
- **ETW**: linhas JSON do [SilkETW](https://github.com/mandiant/SilkETW).
- **Suricata**: linhas do `eve.json` (TLS com JA3, DNS e alertas de IDS).

Além de IOC, Sigma e YARA, o worker roda o detector de **DGA**, compara **JA3** com IOCs
(o feed SSLBL da abuse.ch traz JA3 de malware) e mantém um **baseline por host** que
sinaliza pares de processos e conexões raros e linhas de comando atípicas.

### Fase 4: multi-tenant, casos, SOAR e hunting

- **Tenants**: o admin criado na primeira subida é superusuário da plataforma e cria novos
  tenants com `POST /tenants` (já com o admin do tenant). Cada usuário só vê os dados do seu tenant.
- **Casos**: `POST /cases` (com `alert_ids`), comentários em `/cases/{id}/comments`,
  `PATCH /cases/{id}` para status/responsável.
- **SOAR**: playbooks em `rules/playbooks/*.yml` rodam no worker a cada alerta. Ações no
  endpoint ficam em `awaiting_approval` até um manager aprovar
  (`POST /response/actions/{id}/approve`). O agente só executa com `--allow-response`.
- **Hunting**: `POST /hunt/query` com sintaxe Lucene (ex.: `process:powershell.exe AND host:WS01`)
  e `POST /hunt/sigma` para rodar uma regra Sigma sobre o histórico.
- **Banco**: as migrações (Alembic) rodam sozinhas na subida; bancos antigos são atualizados.

### Agente

```bash
pip install -r agent/requirements.txt
python -m agent.linux.agent --once                                   # só imprime
python -m agent.linux.agent --once --yara-rules rules/yara           # + YARA nos executáveis
XDR_API_URL=http://localhost:8000 XDR_TOKEN=$TOKEN python -m agent.linux.agent
sudo -E python -m agent.linux.agent --allow-response   # também executa ações de resposta aprovadas
```

`agent.windows.agent` e `agent.macos.agent` funcionam igual. No Windows, `--sysmon`
lê também o log do Sysmon (requer `pip install pywin32` e privilégio de administrador).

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
| `services/intel` | Sincronização de MISP, OTX e TAXII |
| `libs/common` | Configuração (`.env`) e OpenTelemetry |
| `libs/security` | JWT, RBAC, senhas (bcrypt), MFA TOTP |
| `libs/events` | Barramento Kafka / em memória e nomes dos tópicos |
| `libs/schemas` | Modelos de evento (`RawEvent`, `Match`, `Detection`) |
| `libs/storage` | Modelos SQLAlchemy e migrações Alembic |
| `libs/soar` | Playbooks e executor de ações |
| `libs/hunt` | Indexação de eventos e buscas no OpenSearch |
| `libs/detection` | IOC, correlação/risk score, YARA, Sigma (pySigma), DGA, JA3 |
| `libs/parsers` | Sysmon, SilkETW (ETW) e Suricata EVE |
| `libs/ml` | Baseline por host e outlier de linha de comando |
| `libs/intel` | Conectores MISP, OTX, TAXII 2.1, SSLBL (JA3), VirusTotal e sincronização |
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
| POST | `/ingest/{sysmon,silketw,suricata}` | analyst |
| GET | `/audit` | manager |
| GET / POST | `/tenants` | superusuário |
| GET / POST / PATCH | `/cases`, `/cases/{id}`, `/cases/{id}/comments`, `/cases/{id}/alerts` | viewer / analyst |
| PATCH | `/alerts/{id}` (status) | analyst |
| GET | `/playbooks` | viewer |
| GET / POST | `/response/actions` | viewer / analyst |
| POST | `/response/actions/{id}/approve`, `/reject` | manager |
| GET | `/response/agent/{agent_id}/pending` (usado pelo agente) | analyst |
| POST | `/hunt/query`, `/hunt/sigma`, `/hunt/saved`, `/hunt/saved/{id}/run` | analyst |
| GET | `/intel/feeds` | viewer |
| POST | `/intel/sync` | superusuário |
| GET | `/enrich/{ip,domain,hash}/{valor}` | analyst |
| POST | `/scan` (upload multipart) | analyst |

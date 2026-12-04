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

## Fase 3 (concluída)
- [x] Sysmon: parser (XML, Winlogbeat JSON ou plano) que mantém os campos originais, então
      regras Sigma para Sysmon funcionam direto; coletor no agente Windows (`--sysmon`,
      pywin32) com marcador do último EventRecordID; `POST /ingest/sysmon`.
- [x] ETW: ingestão da saída JSON do SilkETW (`POST /ingest/silketw`), com mapeamento de
      Kernel-Process, DNS-Client, PowerShell (ScriptBlockText) e Kernel-Network.
      Não há consumidor ETW nativo em Python no agente.
- [x] JA3: cálculo a partir do ClientHello (`libs/detection/ja3.py`), IOC do tipo `ja3`,
      feed abuse.ch SSLBL e ingestão do EVE JSON do Suricata (TLS/JA3, DNS e alertas de IDS).
- [x] DGA: modelo de bigramas + entropia, limiar e allowlist configuráveis. Não pega DGAs
      baseados em dicionário.
- [x] ML: baseline online por host (pares pai -> filho e processo -> porta raros, depois
      de um aquecimento) e outlier de linha de comando por processo (z-score de tamanho e
      entropia). Estado no Redis. Scores baixos de propósito: somam risco com outros motores.

## Fase 4 (concluída)
- [x] Migrações Alembic (`libs/storage/migrations`), aplicadas na subida. Bancos das fases 1-3
      são reconhecidos e atualizados sem perder dados.
- [x] Multi-tenant: tabela `tenants`, `tenant_id` em usuários, alertas, agentes, IOCs, casos,
      ações e auditoria. O tenant vem sempre do usuário autenticado. IOCs de feeds são globais.
      Superusuário da plataforma cria tenants (`POST /tenants`).
- [x] Gestão de casos: `/cases` com vínculo de alertas, comentários, responsável e status;
      fechar o caso fecha os alertas. Alertas ganharam status (new/acknowledged/closed).
- [x] SOAR: playbooks YAML em `rules/playbooks` (gatilho por severidade, risco, motor, regra,
      tipo de evento) com ações create_case, block_ioc, notify_webhook, isolate_host,
      unisolate_host e kill_process. Ações no endpoint exigem aprovação de manager por padrão.
- [x] Resposta no agente (`--allow-response`): mata processo conferindo o executável e
      recusando processos críticos; isola host via iptables (Linux) ou netsh (Windows),
      mantendo a API acessível para desfazer. macOS ainda não isola.
- [x] Threat hunting: worker indexa todos os eventos em `xdr-events-<tenant>` (OpenSearch);
      `/hunt/query` (Lucene), `/hunt/sigma` (regra Sigma retroativa) e buscas salvas.

## Próximos passos sugeridos
Dashboard web, SSO (OIDC/SAML), retenção e ILM dos índices, credencial própria para agentes
(mTLS), playbooks por tenant via API, testes de carga e hardening/pentest antes de produção.

## Antes de produção
Hardening, pentest, cobertura de testes alta, credencial própria para
agentes (mTLS), cifrar segredos MFA em repouso, rate limiting no login, observabilidade
exportando para um coletor OTLP.

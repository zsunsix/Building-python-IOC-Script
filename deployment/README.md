# Deployment (planejado)

- `kubernetes/`: manifests de api, worker, postgres, kafka e opensearch.
- `terraform/`: infraestrutura de nuvem.

Ainda vazios de propósito. Antes de produção: segredos em Vault/KMS, TLS entre serviços,
plugin de segurança do OpenSearch ligado, SASL no Kafka e Postgres gerenciado.

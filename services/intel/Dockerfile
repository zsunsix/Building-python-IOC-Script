# Contexto de build: raiz do repositório (ver docker-compose.yml).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY libs ./libs
COPY rules ./rules
COPY services/intel ./services/intel

RUN useradd --create-home --uid 10001 xdr
USER xdr

CMD ["python", "-m", "services.intel.sync_service"]

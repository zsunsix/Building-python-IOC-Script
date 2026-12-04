"""Aplica as migrações Alembic na subida dos serviços.

- Banco novo: cria tudo a partir da revisão 0001.
- Banco criado pelas fases 1 a 3 (via create_all, sem tabela alembic_version): marca como
  0001 e aplica só o que falta.
- No Postgres, um advisory lock impede que API, worker e intel migrem ao mesmo tempo.

Uso manual: python -m libs.storage.migrate
"""

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

log = logging.getLogger(__name__)
LOCK_ID = 727_001
MIGRATIONS = Path(__file__).parent / "migrations"


def _config(engine: Engine) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False).replace("%", "%%"))
    return cfg


def upgrade_db(engine: Engine) -> None:
    cfg = _config(engine)
    with engine.connect() as conn:
        is_pg = conn.dialect.name == "postgresql"
        if is_pg:
            conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": LOCK_ID})
        try:
            cfg.attributes["connection"] = conn
            tables = set(inspect(conn).get_table_names())
            if "users" in tables and "alembic_version" not in tables:
                log.info("Banco anterior às migrações detectado: marcando como revisão 0001")
                command.stamp(cfg, "0001")
            command.upgrade(cfg, "head")
            conn.commit()
        finally:
            if is_pg:
                conn.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": LOCK_ID})
                conn.commit()


if __name__ == "__main__":
    from libs.storage.db import engine

    logging.basicConfig(level=logging.INFO)
    upgrade_db(engine)

"""Serviço de sincronização de threat intelligence (MISP, OTX, TAXII).

Roda em loop: sincroniza todos os feeds configurados a cada INTEL_SYNC_INTERVAL segundos.
Com `--once`, sincroniza uma vez e sai (útil em cron ou CronJob do Kubernetes).
"""

import argparse
import logging
import time

from libs.common.config import get_settings
from libs.intel.sync import build_feeds, sync_all
from libs.storage.db import SessionLocal, engine
from libs.storage.migrate import upgrade_db

log = logging.getLogger("xdr.intel")


def main() -> None:
    parser = argparse.ArgumentParser(description="Sincroniza feeds de threat intelligence")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    upgrade_db(engine)
    names = [f.name for f in build_feeds(settings)]
    if not names:
        log.warning("Nenhum feed configurado (MISP_URL/MISP_API_KEY, OTX_API_KEY ou TAXII_COLLECTION_URL)")
    else:
        log.info("Feeds ativos: %s", ", ".join(names))

    while True:
        sync_all(settings, SessionLocal)
        if args.once:
            break
        time.sleep(settings.intel_sync_interval)


if __name__ == "__main__":
    main()

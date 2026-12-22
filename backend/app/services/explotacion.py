"""¿Se está usando esta falla en ataques reales?

- Catálogo KEV de CISA: fallas con ataques confirmados. Se descarga entero, así que no
  se le dice a nadie cuáles interesan.
- EPSS, de FIRST: probabilidad de que se ataque en los próximos 30 días. Se consulta con
  los identificadores de las fallas, sin datos del hogar.

Si no hay conexión se conserva lo que hubiera.
"""
import logging
import time
from datetime import datetime
from typing import Dict, Iterable, Optional

import requests
from sqlalchemy.orm import Session

from app.models.device_vulnerability import DeviceVulnerability
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_VALE_S = 12 * 3600
_kev: Dict[str, object] = {"cuando": None, "fechas": {}}


def _bajar(url: str, **params) -> Optional[dict]:
    try:
        r = requests.get(url, params=params or None, timeout=30)
        r.raise_for_status()
        return r.json()
    except (requests.RequestException, ValueError) as e:
        logger.warning("Sin respuesta de %s: %s", url, type(e).__name__)
        return None


def catalogo_kev() -> Dict[str, datetime]:
    ahora = time.monotonic()
    if _kev["cuando"] is None or ahora - _kev["cuando"] > KEV_VALE_S:
        datos = _bajar(KEV_URL)
        if datos and datos.get("vulnerabilities"):
            _kev["fechas"] = {v["cveID"]: datetime.fromisoformat(v["dateAdded"]) for v in datos["vulnerabilities"]}
            _kev["cuando"] = ahora
    return _kev["fechas"]


def actualizar(db: Session, vulns: Iterable[Vulnerability]) -> None:
    porid = {v.cve_id: v for v in vulns}
    if not porid:
        return
    kev = catalogo_kev()
    for cve, v in porid.items():
        if cve in kev:
            v.exploited_since = kev[cve]
    ids = sorted(porid)
    for i in range(0, len(ids), 80):
        datos = _bajar(EPSS_URL, cve=",".join(ids[i:i + 80]), limit=100)
        if datos is None:
            break
        for d in datos.get("data", []):
            if d.get("cve") in porid:
                porid[d["cve"]].epss = float(d["epss"])
    db.commit()


def actualizar_asociadas(db: Session) -> None:
    """Las que tiene algún aparato de la casa."""
    actualizar(db, db.query(Vulnerability).join(DeviceVulnerability).distinct(Vulnerability.id)
               .order_by(Vulnerability.id).all())

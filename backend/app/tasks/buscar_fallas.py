"""Busca en NVD las fallas publicadas del modelo de un aparato y las asocia.

A NVD solo se envían la marca y el modelo, nunca datos del hogar.
"""
import logging
import re
import threading
import time
from datetime import datetime

from app.config import settings
from app.database import SessionLocal
from app.models.device import Device
from app.services import explotacion
from app.services.correlation_service import CorrelationService
from app.services.nvd_service import NVDService
from app.services.reconocimiento import guardar_ficha

logger = logging.getLogger(__name__)

INTENTOS, PAUSA = 3, 10.0
# Una búsqueda cada vez: NVD limita las consultas por equipo.
_turno = threading.Lock()
_ultima_consulta = 0.0


def consultas(marca: str, modelo: str) -> list:
    """Muchas fallas nombran el modelo sin la marca («Tapo C200»): si el modelo es
    lo bastante concreto, se busca también solo."""
    lista = [f"{marca} {modelo}"]
    if " " in modelo and len(modelo) >= 8:
        lista.append(modelo)
    return [re.sub(r"[^\w\s\-.]", " ", c) for c in lista]


def _anotar_estado(db, device: Device, estado: str) -> None:
    guardar_ficha(device, busqueda={"estado": estado, "cuando": datetime.utcnow().isoformat()})
    db.commit()


def buscar_fallas(device_id: int) -> None:
    global _ultima_consulta
    with _turno:
        db = SessionLocal()
        try:
            device = db.get(Device, device_id)
            if device is None or not (device.manufacturer and device.model):
                return
            marca, modelo = device.manufacturer, device.model
            nvd = NVDService(db, api_key=settings.nvd_api_key)
            nvd.last_request_time = _ultima_consulta
            completa = True
            for consulta in consultas(marca, modelo):
                for intento in range(INTENTOS):
                    r = nvd.search_cves(keyword=consulta, results_per_page=200)
                    _ultima_consulta = nvd.last_request_time
                    if r is not None:
                        break
                    if intento < INTENTOS - 1:
                        time.sleep(PAUSA)
                if r is None:
                    completa = False
                    break
                for v in r.get("vulnerabilities", []):
                    nvd.save_cve_to_db(nvd.parse_cve_data(v))
            # Pudo borrarse o corregirse mientras se consultaba.
            db.expire_all()
            device = db.get(Device, device_id)
            if device is None:
                return
            correlacion = CorrelationService(db)
            explotacion.actualizar(db, correlacion.match_device_to_cves(device))
            nuevas, _ = correlacion.correlate_device(device_id)
            if (device.manufacturer, device.model) == (marca, modelo):
                _anotar_estado(db, device, "lista" if completa else "sin_conexion")
            logger.info("Fallas de %s %s: %s nuevas", marca, modelo, nuevas)
        except Exception as e:
            db.rollback()
            logger.error("Error buscando fallas del dispositivo %s: %s", device_id, e, exc_info=True)
        finally:
            db.close()

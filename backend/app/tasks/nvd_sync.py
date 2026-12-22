"""
Tarea programada para sincronización periódica de vulnerabilidades desde NVD.

Ejecuta:
1. Sincronización de CVEs IoT recientes desde la API de NVD
2. Correlación de vulnerabilidades con dispositivos registrados
3. Actualización de scores de riesgo de dispositivos
"""
import logging

from app.database import SessionLocal
from app.services import explotacion
from app.services.nvd_service import NVDService
from app.services.correlation_service import CorrelationService
from app.services.device_service import DeviceService
from app.config import settings

logger = logging.getLogger(__name__)


def scheduled_nvd_sync():
    """
    Tarea programada que sincroniza vulnerabilidades IoT desde NVD,
    correlaciona con dispositivos y actualiza scores de riesgo.
    """
    logger.info("Iniciando sincronización programada de NVD...")
    db = SessionLocal()
    try:
        # 1. Sincronizar CVEs IoT recientes
        nvd_service = NVDService(db, api_key=settings.nvd_api_key)
        nuevos, actualizados = nvd_service.sync_iot_vulnerabilities(days_back=7)
        logger.info(f"NVD sync: {nuevos} nuevos, {actualizados} actualizados")

        # 2. Correlacionar vulnerabilidades con dispositivos
        correlation_service = CorrelationService(db)
        correlation_result = correlation_service.correlate_all_devices(create_alerts=True)
        logger.info(f"Correlación completada: {correlation_result}")

        # Qué fallas se están atacando de verdad cambia cada día
        explotacion.actualizar_asociadas(db)

        # 3. Actualizar scores de riesgo
        device_service = DeviceService(db)
        updated_count = device_service.update_all_risk_scores()
        logger.info(f"Risk scores actualizados: {updated_count} dispositivos")

        # Commit final: esta tarea es dueña de su sesión; los servicios
        # solo hacen flush()
        db.commit()

    except Exception as e:
        db.rollback()
        logger.error(f"Error en sincronización programada de NVD: {e}", exc_info=True)
    finally:
        db.close()

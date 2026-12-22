"""
Tarea programada para reintento automático de notificaciones pendientes.

Una notificación queda en estado PENDING cuando su envío inmediato falla
(p. ej. timeout de red hacia la API de Telegram). Esta tarea las reintenta
periódicamente hasta max_attempts (3); superado el límite, el servicio las
marca como FAILED. Así "pendiente" es siempre un estado transitorio y
ninguna alerta queda sin notificar de forma silenciosa.
"""
import logging

from app.database import SessionLocal
from app.services.notification_service import NotificationService
from app.config import settings

logger = logging.getLogger(__name__)


def scheduled_notification_retry():
    """
    Tarea programada que procesa las notificaciones pendientes de envío.

    Respeta el master switch NOTIFICATION_SEND_ON_ALERT: si está apagado
    (entornos de desarrollo/test), no reintenta envíos reales.
    """
    if not settings.notification_send_on_alert:
        return

    db = SessionLocal()
    try:
        notification_service = NotificationService(db)
        stats = notification_service.process_pending_notifications()

        if stats["total"] > 0:
            logger.info(
                f"Reintento de notificaciones: {stats['sent']} enviadas, "
                f"{stats['failed']} fallidas de {stats['total']} pendientes"
            )

        # Commit final: esta tarea es dueña de su sesión
        db.commit()

    except Exception as e:
        db.rollback()
        logger.error(f"Error en reintento de notificaciones: {e}", exc_info=True)
    finally:
        db.close()

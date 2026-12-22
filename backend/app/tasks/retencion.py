"""Borrado de datos antiguos. Los plazos están en la configuración; 0 = no borrar.

Lo que sigue abierto y los aparatos no se borran nunca solos.
"""
import logging
from datetime import datetime, timedelta
from typing import Dict, Optional

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models.alert import Alert, AlertStatus
from app.models.classification_review import ClassificationReview
from app.models.notification import Notification
from app.models.recommendation import Recommendation
from app.models.security_event import SecurityEvent
from app.models.traffic_analysis import TrafficAnalysis
from app.services.historial import anotar, quien_es

logger = logging.getLogger(__name__)


def borrar_antiguos(db: Session, ahora: Optional[datetime] = None) -> Dict[str, int]:
    """Borra lo que pasó de plazo y lo anota en el historial. No hace commit."""
    ahora = ahora or datetime.utcnow()
    n = {"tráfico": 0, "alertas": 0, "historial": 0}

    if settings.retention_traffic_days:
        corte = ahora - timedelta(days=settings.retention_traffic_days)
        db.execute(delete(ClassificationReview).where(ClassificationReview.created_at < corte))
        n["tráfico"] = db.execute(delete(TrafficAnalysis).where(TrafficAnalysis.timestamp < corte)).rowcount

    if settings.retention_history_days:
        corte = ahora - timedelta(days=settings.retention_history_days)
        viejas = select(Alert.id).where(
            Alert.status.in_((AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE)),
            func.coalesce(Alert.resolved_at, Alert.created_at) < corte)
        db.execute(delete(Notification).where(or_(
            Notification.alert_id.in_(viejas),
            Notification.alert_id.is_(None) & (Notification.created_at < corte))))
        db.execute(delete(Recommendation).where(Recommendation.alert_id.in_(viejas)))
        n["alertas"] = db.execute(delete(Alert).where(Alert.id.in_(viejas))).rowcount
        n["historial"] = db.execute(delete(SecurityEvent).where(SecurityEvent.timestamp < corte)).rowcount

    if any(n.values()):
        anotar(db, "datos_antiguos_borrados", "Se borraron datos antiguos: "
               + ", ".join(f"{v} de {k}" for k, v in n.items() if v), **n)
    return n


def scheduled_retention() -> None:
    db = SessionLocal()
    try:
        quien_es(db, "automático", "este equipo")
        n = borrar_antiguos(db)
        db.commit()
        if any(n.values()):
            logger.info("Datos antiguos borrados: %s", n)
    except Exception as e:
        db.rollback()
        logger.error("Error borrando datos antiguos: %s", e, exc_info=True)
    finally:
        db.close()

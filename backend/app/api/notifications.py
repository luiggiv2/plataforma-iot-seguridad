"""
API REST - Gestión de Notificaciones

Endpoints para:
- Listar notificaciones
- Obtener detalles de una notificación
- Marcar como leída
- Enviar notificaciones pendientes
- Crear notificaciones manuales
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Path, Body
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime

from app.database import get_db
from app.services.historial import anotar
from app.services.notification_service import NotificationService
from app.models.notification import NotificationType, NotificationPriority
from app.utils.error_handling import internal_error, safe_error_payload
import logging

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


@router.get("/")
def list_notifications(
    db: Session = Depends(get_db),
    recipient: Optional[str] = Query(None, description="Filtrar por destinatario"),
    status: Optional[str] = Query(None, description="Filtrar por estado"),
    priority: Optional[str] = Query(None, description="Filtrar por prioridad"),
    notification_type: Optional[str] = Query(None, description="Filtrar por tipo"),
    unread_only: bool = Query(False, description="Solo no leídas"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0)
) -> Dict[str, Any]:
    """
    Lista todas las notificaciones con filtros opcionales.
    """
    try:
        from app.models.notification import Notification, NotificationStatus

        query = db.query(Notification)

        # Aplicar filtros
        if recipient:
            query = query.filter(Notification.recipient.ilike(f"%{recipient}%"))

        if status:
            query = query.filter(Notification.status == status.lower())

        if priority:
            query = query.filter(Notification.priority == priority.lower())

        if notification_type:
            query = query.filter(Notification.notification_type == notification_type.lower())

        if unread_only:
            query = query.filter(Notification.status != NotificationStatus.READ)

        # Total real (antes de paginar) para que el frontend pueda calcular páginas
        total = query.count()

        # Ordenar y paginar
        notifications = query.order_by(
            Notification.created_at.desc()
        ).offset(offset).limit(limit).all()

        # Formatear respuesta
        result = []
        for notif in notifications:
            try:
                result.append(notif.to_dict())
            except Exception as e:
                result.append({
                    "id": getattr(notif, 'id', 0),
                    "title": getattr(notif, 'title', 'Error'),
                    "error": safe_error_payload("Error al formatear", e)
                })

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "notifications": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error listando notificaciones", e)


@router.get("/stats")
def get_notification_stats(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Conteos globales para las tarjetas del centro de notificaciones.
    Calculados en SQL sobre toda la tabla, independientes de la paginación.
    """
    try:
        from sqlalchemy import func
        from app.models.notification import Notification, NotificationStatus

        rows = dict(
            db.query(Notification.status, func.count(Notification.id))
            .group_by(Notification.status)
            .all()
        )
        total = sum(rows.values())
        read = rows.get(NotificationStatus.READ, 0)

        # "Enviadas" cuenta por sent_at para no perder las que luego fueron leídas
        sent = db.query(func.count(Notification.id)).filter(
            Notification.sent_at.isnot(None)
        ).scalar() or 0

        return {
            "total": total,
            "unread": total - read,
            "read": read,
            "pending": rows.get(NotificationStatus.PENDING, 0),
            "sent": sent,
            "delivered": rows.get(NotificationStatus.DELIVERED, 0),
            "failed": rows.get(NotificationStatus.FAILED, 0),
        }

    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo estadísticas", e)


@router.get("/unread/count")
def get_unread_count(
    db: Session = Depends(get_db),
    recipient: Optional[str] = Query(None, description="Destinatario")
) -> Dict[str, int]:
    """
    Obtiene el conteo de notificaciones no leídas.
    """
    try:
        from app.models.notification import Notification, NotificationStatus
        
        query = db.query(Notification).filter(
            Notification.status != NotificationStatus.READ
        )
        
        if recipient:
            query = query.filter(Notification.recipient == recipient)
        
        count = query.count()
        
        return {"unread_count": count}
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo conteo", e)


@router.get("/pending")
def get_pending_notifications(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500)
) -> List[Dict[str, Any]]:
    """
    Obtiene notificaciones pendientes de envío.
    """
    try:
        notification_service = NotificationService(db)
        
        notifications = notification_service.get_pending_notifications(limit=limit)
        
        result = []
        for notif in notifications:
            try:
                result.append(notif.to_dict())
            except Exception as e:
                result.append({
                    "id": getattr(notif, 'id', 0),
                    "error": safe_error_payload("Error al formatear", e)
                })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo pendientes", e)


@router.get("/{notification_id}")
def get_notification_details(
    notification_id: int = Path(..., description="ID de la notificación"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene los detalles completos de una notificación.
    """
    try:
        from app.models.notification import Notification
        
        notification = db.query(Notification).filter(
            Notification.id == notification_id
        ).first()
        
        if not notification:
            raise HTTPException(status_code=404, detail=f"Notificación {notification_id} no encontrada")
        
        return notification.to_dict()
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo notificación", e)


@router.post("/{notification_id}/read")
def mark_as_read(
    notification_id: int = Path(..., description="ID de la notificación"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Marca una notificación como leída.
    """
    try:
        notification_service = NotificationService(db)
        
        success = notification_service.mark_as_read(notification_id)
        
        if not success:
            raise HTTPException(status_code=404, detail=f"Notificación {notification_id} no encontrada")
        
        return {
            "success": True,
            "message": "Notificación marcada como leída",
            "notification_id": notification_id
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error marcando como leída", e)


@router.post("/read-all")
def mark_all_as_read(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Marca todas las notificaciones no leídas como leídas en una sola operación.
    """
    try:
        from app.models.notification import Notification, NotificationStatus

        updated = db.query(Notification).filter(
            Notification.status != NotificationStatus.READ
        ).update(
            {
                Notification.status: NotificationStatus.READ,
                Notification.read_at: datetime.utcnow(),
            },
            synchronize_session=False,
        )

        return {
            "success": True,
            "message": f"{updated} notificaciones marcadas como leídas",
            "marked_read": updated,
        }

    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error marcando notificaciones", e)


@router.post("/{notification_id}/send")
def send_notification(
    notification_id: int = Path(..., description="ID de la notificación"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Envía una notificación pendiente.
    """
    try:
        notification_service = NotificationService(db)
        
        success = notification_service.send_notification(notification_id)
        
        return {
            "success": success,
            "message": "Notificación enviada" if success else "Fallo al enviar notificación",
            "notification_id": notification_id
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error enviando notificación", e)


@router.post("/process-pending")
def process_pending_notifications(
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Procesa todas las notificaciones pendientes.
    """
    try:
        notification_service = NotificationService(db)
        
        stats = notification_service.process_pending_notifications()
        
        return {
            "success": True,
            "message": "Procesamiento completado",
            "statistics": stats
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error procesando notificaciones", e)


@router.post("/create")
def create_notification(
    db: Session = Depends(get_db),
    notification_type: str = Body(..., description="Tipo de notificación"),
    priority: str = Body(..., description="Prioridad"),
    title: str = Body(..., description="Título"),
    message: str = Body(..., description="Mensaje"),
    recipient: str = Body(..., description="Destinatario"),
    alert_id: Optional[int] = Body(None, description="ID de alerta relacionada")
) -> Dict[str, Any]:
    """
    Crea una notificación manual.
    """
    try:
        from app.models.notification import Notification, NotificationType, NotificationPriority, NotificationStatus
        
        # Validar tipo y prioridad
        try:
            notif_type = NotificationType(notification_type.lower())
            notif_priority = NotificationPriority(priority.lower())
        except ValueError as e:
            # Fase 8B.2R: error de validacion esperado, no un fallo interno.
            # Se registra como advertencia, sin traceback ni identificador.
            logger.warning("Tipo o prioridad de notificación inválidos: %s", type(e).__name__)
            raise HTTPException(
                status_code=400,
                detail="Tipo o prioridad inválidos. Consulte los valores admitidos en la documentación de la API.",
            )
        
        # Crear notificación
        notification = Notification(
            notification_type=notif_type,
            priority=notif_priority,
            title=title,
            message=message,
            recipient=recipient,
            alert_id=alert_id,
            status=NotificationStatus.PENDING
        )
        
        db.add(notification)
        db.commit()
        db.refresh(notification)
        
        return {
            "success": True,
            "message": "Notificación creada exitosamente",
            "notification": notification.to_dict()
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error creando notificación", e)


@router.delete("/{notification_id}")
def delete_notification(
    notification_id: int = Path(..., description="ID de la notificación"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Elimina una notificación.
    """
    try:
        from app.models.notification import Notification
        
        notification = db.query(Notification).filter(
            Notification.id == notification_id
        ).first()
        
        if not notification:
            raise HTTPException(status_code=404, detail=f"Notificación {notification_id} no encontrada")
        
        db.delete(notification)
        anotar(db, "notificacion_eliminada", "Se eliminó una notificación", notification_id=notification_id)
        db.commit()
        
        return {
            "success": True,
            "message": "Notificación eliminada",
            "notification_id": notification_id
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error eliminando notificación", e)
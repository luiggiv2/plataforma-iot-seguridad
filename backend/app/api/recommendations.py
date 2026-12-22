"""
API REST - Gestión de Recomendaciones

Endpoints para:
- Listar recomendaciones
- Obtener detalles de una recomendación
- Actualizar estado de recomendaciones
- Marcar como completadas
- Generar nuevas recomendaciones
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Path, Body
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime

from app.database import get_db
from app.services.historial import anotar
from app.services.recommendation_service import RecommendationService
from app.services.alert_service import AlertService
from app.utils.error_handling import internal_error, safe_error_payload

router = APIRouter(prefix="/api/recommendations", tags=["recommendations"])


@router.get("/")
def list_recommendations(
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado: pending, in_progress, completed, dismissed"),
    priority: Optional[int] = Query(None, ge=1, le=5, description="Filtrar por prioridad (1=más alta)"),
    device_id: Optional[int] = Query(None, description="Filtrar por dispositivo"),
    recommendation_type: Optional[str] = Query(None, description="Filtrar por tipo"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0)
) -> Dict[str, Any]:
    """
    Lista todas las recomendaciones con filtros opcionales.
    """
    try:
        rec_service = RecommendationService(db)
        
        # Obtener recomendaciones (sin parámetro days)
        recommendations = rec_service.get_recommendations(
            status=status,
            limit=1000  # Obtener más para filtrar
        )
        
        # Aplicar filtros adicionales con manejo robusto
        filtered = []
        for r in recommendations:
            try:
                # Filtro por prioridad
                if priority is not None:
                    if not hasattr(r, 'priority') or r.priority != priority:
                        continue
                
                # Filtro por dispositivo
                if device_id is not None:
                    if not hasattr(r, 'device_id') or r.device_id != device_id:
                        continue
                
                # Filtro por tipo
                if recommendation_type:
                    if not hasattr(r, 'recommendation_type') or r.recommendation_type != recommendation_type:
                        continue
                
                filtered.append(r)
            except Exception:
                continue
        
        recommendations = filtered
        total = len(recommendations)
        
        # Ordenar por fecha más reciente primero, luego prioridad
        try:
            recommendations.sort(key=lambda x: (
                getattr(x, 'created_at', datetime.min),
                -getattr(x, 'priority', 999),
            ), reverse=True)
        except Exception:
            pass
        
        # Aplicar paginación
        recommendations = recommendations[offset:offset + limit]
        
        # Formatear respuesta con manejo de errores
        result = []
        for rec in recommendations:
            try:
                result.append(format_recommendation_summary(rec))
            except Exception as e:
                result.append({
                    "id": getattr(rec, 'id', 0),
                    "title": getattr(rec, 'title', 'Error al cargar recomendación'),
                    "priority": getattr(rec, 'priority', 5),
                    "status": "unknown",
                    "error": safe_error_payload("Error al formatear", e)
                })
        
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "recommendations": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error listando recomendaciones", e)


@router.get("/pending")
def get_pending_recommendations(
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200)
) -> List[Dict[str, Any]]:
    """
    Obtiene las recomendaciones pendientes ordenadas por prioridad.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendations = rec_service.get_pending_recommendations(limit=limit)
        
        result = []
        for rec in recommendations:
            try:
                result.append(format_recommendation_detail(rec))
            except Exception as e:
                result.append({
                    "id": getattr(rec, 'id', 0),
                    "title": getattr(rec, 'title', 'Error al cargar recomendación'),
                    "priority": getattr(rec, 'priority', 5),
                    "status": "pending",
                    "error": safe_error_payload("Error al formatear", e)
                })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo recomendaciones pendientes", e)


@router.get("/top")
def get_top_recommendations(
    db: Session = Depends(get_db),
    limit: int = Query(10, ge=1, le=50)
) -> List[Dict[str, Any]]:
    """
    Obtiene las recomendaciones más prioritarias.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendations = rec_service.get_top_recommendations(limit=limit)
        
        result = []
        for rec in recommendations:
            result.append(format_recommendation_detail(rec))
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo top recomendaciones", e)


@router.get("/statistics")
def get_recommendation_statistics(
    db: Session = Depends(get_db),
    days: int = Query(30, ge=1, le=365)
) -> Dict[str, Any]:
    """
    Obtiene estadísticas de recomendaciones.
    """
    try:
        rec_service = RecommendationService(db)
        
        stats = rec_service.get_recommendation_statistics(days=days)
        
        return {
            "period_days": days,
            "statistics": stats
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo estadísticas", e)


@router.get("/{recommendation_id}")
def get_recommendation_details(
    recommendation_id: int = Path(..., description="ID de la recomendación"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene los detalles completos de una recomendación específica.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendation = rec_service.get_recommendation_by_id(recommendation_id)
        if not recommendation:
            raise HTTPException(status_code=404, detail=f"Recomendación {recommendation_id} no encontrada")
        
        return format_recommendation_detail(recommendation)
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo recomendación", e)


ESTADOS = {"pending": "pendiente", "in_progress": "en progreso", "completed": "aplicada", "dismissed": "descartada"}


@router.patch("/{recommendation_id}/status")
def update_recommendation_status(
    recommendation_id: int = Path(..., description="ID de la recomendación"),
    db: Session = Depends(get_db),
    status: str = Body(..., description="Nuevo estado: pending, in_progress, completed, dismissed"),
    notes: Optional[str] = Body(None, description="Notas sobre el cambio de estado")
) -> Dict[str, Any]:
    """
    Actualiza el estado de una recomendación.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendation = rec_service.get_recommendation_by_id(recommendation_id)
        if not recommendation:
            raise HTTPException(status_code=404, detail=f"Recomendación {recommendation_id} no encontrada")
        
        # Validar estado
        valid_statuses = ['pending', 'in_progress', 'completed', 'dismissed']
        if status not in valid_statuses:
            raise HTTPException(status_code=400, detail=f"Estado inválido. Debe ser uno de: {', '.join(valid_statuses)}")
        
        # Actualizar estado
        old_status = recommendation.status
        recommendation.status = status
        
        if status == 'completed':
            recommendation.completed_at = datetime.utcnow()
        
        if notes:
            if not recommendation.rec_metadata:
                recommendation.rec_metadata = {}
            # Lista nueva: un append() sobre la lista guardada no se detecta
            recommendation.rec_metadata['status_history'] = [
                *recommendation.rec_metadata.get('status_history', []),
                {
                    'from': old_status,
                    'to': status,
                    'timestamp': datetime.utcnow().isoformat(),
                    'notes': notes
                },
            ]
        
        anotar(db, "recomendacion_cambiada", f"La recomendación «{recommendation.title}» pasó a «{ESTADOS[status]}»",
               recommendation_id=recommendation.id)
        db.commit()
        db.refresh(recommendation)
        
        return {
            "message": f"Estado actualizado de '{old_status}' a '{status}'",
            "recommendation": format_recommendation_summary(recommendation)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error actualizando estado", e)


@router.post("/{recommendation_id}/complete")
def complete_recommendation(
    recommendation_id: int = Path(..., description="ID de la recomendación"),
    db: Session = Depends(get_db),
    completion_notes: Optional[str] = Body(None, embed=True, description="Notas sobre la completación")
) -> Dict[str, Any]:
    """
    Marca una recomendación como completada.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendation = rec_service.get_recommendation_by_id(recommendation_id)
        if not recommendation:
            raise HTTPException(status_code=404, detail=f"Recomendación {recommendation_id} no encontrada")
        
        if recommendation.status == 'completed':
            return {
                "message": "La recomendación ya estaba completada",
                "recommendation": format_recommendation_summary(recommendation)
            }
        
        # Marcar como completada
        recommendation.status = 'completed'
        recommendation.completed_at = datetime.utcnow()
        
        if completion_notes:
            if not recommendation.rec_metadata:
                recommendation.rec_metadata = {}
            recommendation.rec_metadata['completion_notes'] = completion_notes
        
        anotar(db, "recomendacion_cambiada", f"La recomendación «{recommendation.title}» pasó a «aplicada»",
               recommendation_id=recommendation.id)
        db.commit()
        db.refresh(recommendation)
        
        return {
            "message": "Recomendación completada exitosamente",
            "recommendation": format_recommendation_summary(recommendation)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error completando recomendación", e)


@router.post("/{recommendation_id}/dismiss")
def dismiss_recommendation(
    recommendation_id: int = Path(..., description="ID de la recomendación"),
    db: Session = Depends(get_db),
    reason: str = Body(..., description="Razón para descartar la recomendación")
) -> Dict[str, Any]:
    """
    Descarta una recomendación.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendation = rec_service.get_recommendation_by_id(recommendation_id)
        if not recommendation:
            raise HTTPException(status_code=404, detail=f"Recomendación {recommendation_id} no encontrada")
        
        # Descartar
        recommendation.status = 'dismissed'
        
        if not recommendation.rec_metadata:
            recommendation.rec_metadata = {}
        recommendation.rec_metadata['dismissal_reason'] = reason
        recommendation.rec_metadata['dismissed_at'] = datetime.utcnow().isoformat()
        
        anotar(db, "recomendacion_cambiada", f"La recomendación «{recommendation.title}» pasó a «descartada»",
               recommendation_id=recommendation.id)
        db.commit()
        db.refresh(recommendation)
        
        return {
            "message": "Recomendación descartada",
            "recommendation": format_recommendation_summary(recommendation)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error descartando recomendación", e)


@router.post("/generate/alert/{alert_id}")
def generate_recommendations_from_alert(
    alert_id: int = Path(..., description="ID de la alerta"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Genera recomendaciones automáticas basadas en una alerta.
    """
    try:
        rec_service = RecommendationService(db)
        alert_service = AlertService(db)
        
        # Verificar que la alerta existe
        alert = alert_service.get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alerta {alert_id} no encontrada")
        
        # Generar recomendaciones
        recommendations = rec_service.generate_recommendations_from_alert(alert_id)
        
        result = []
        for rec in recommendations:
            result.append(format_recommendation_summary(rec))
        
        return {
            "message": f"Generadas {len(recommendations)} recomendaciones",
            "alert_id": alert_id,
            "recommendations": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error generando recomendaciones", e)


@router.get("/type/{recommendation_type}")
def get_recommendations_by_type(
    recommendation_type: str = Path(..., description="Tipo de recomendación"),
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado")
) -> List[Dict[str, Any]]:
    """
    Obtiene recomendaciones filtradas por tipo.
    """
    try:
        rec_service = RecommendationService(db)
        
        recommendations = rec_service.get_recommendations_by_type(recommendation_type)
        
        # Aplicar filtro de estado si se especifica
        if status:
            recommendations = [r for r in recommendations if r.status == status]
        
        # Ordenar por prioridad
        recommendations.sort(key=lambda x: x.priority)
        
        result = []
        for rec in recommendations:
            result.append(format_recommendation_summary(rec))
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo recomendaciones", e)


# Funciones auxiliares

def format_recommendation_summary(rec) -> Dict[str, Any]:
    """Formatea una recomendación para respuesta resumida."""
    try:
        device_hostname = None
        try:
            if rec.device:
                device_hostname = rec.device.hostname
        except:
            pass
        
        return {
            "id": rec.id,
            "title": rec.title,
            "description": rec.description,
            "action_items": rec.action_items or [],
            "recommendation_type": rec.recommendation_type,
            "priority": rec.priority,
            "device_id": rec.device_id,
            "device_hostname": device_hostname,
            "alert_id": rec.alert_id,
            "status": rec.status,
            "applied": getattr(rec, 'applied', False),
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
            "applied_at": rec.applied_at.isoformat() if hasattr(rec, 'applied_at') and rec.applied_at else None,
            "age_hours": (datetime.utcnow() - rec.created_at).total_seconds() / 3600 if rec.created_at else 0
        }
    except Exception as e:
        return {
            "id": getattr(rec, 'id', None),
            "title": getattr(rec, 'title', 'Error loading recommendation'),
            "recommendation_type": getattr(rec, 'recommendation_type', 'unknown'),
            "priority": getattr(rec, 'priority', 0),
            "device_id": getattr(rec, 'device_id', None),
            "device_hostname": None,
            "alert_id": getattr(rec, 'alert_id', None),
            "status": getattr(rec, 'status', 'unknown'),
            "applied": False,
            "created_at": datetime.utcnow().isoformat(),
            "applied_at": None,
            "age_hours": 0,
            "error": safe_error_payload("serializando respuesta", e)
        }


def format_recommendation_detail(rec) -> Dict[str, Any]:
    """Formatea una recomendación con todos los detalles."""
    try:
        device_info = None
        try:
            if rec.device:
                device_info = {
                    "id": rec.device.id,
                    "hostname": rec.device.hostname,
                    "ip_address": rec.device.ip_address,
                    "device_type": rec.device.device_type
                }
        except:
            pass
        
        alert_info = None
        try:
            if rec.alert:
                alert_info = {
                    "id": rec.alert.id,
                    "title": rec.alert.title,
                    "severity": rec.alert.severity.value if hasattr(rec.alert.severity, 'value') else str(rec.alert.severity),
                    "type": rec.alert.alert_type.value if hasattr(rec.alert.alert_type, 'value') else str(rec.alert.alert_type)
                }
        except:
            pass
        
        return {
            "id": rec.id,
            "title": rec.title,
            "description": rec.description,
            "recommendation_type": rec.recommendation_type,
            "priority": rec.priority,
            "device_id": rec.device_id,
            "device": device_info,
            "alert_id": rec.alert_id,
            "alert": alert_info,
            "action_items": rec.action_items if hasattr(rec, 'action_items') else [],
            "references": rec.references if hasattr(rec, 'references') else [],
            "status": rec.status,
            "applied": getattr(rec, 'applied', False),
            "created_at": rec.created_at.isoformat() if rec.created_at else None,
            "applied_at": rec.applied_at.isoformat() if hasattr(rec, 'applied_at') and rec.applied_at else None,
            "age_hours": (datetime.utcnow() - rec.created_at).total_seconds() / 3600 if rec.created_at else 0,
            "time_to_complete": (rec.applied_at - rec.created_at).total_seconds() / 3600
                               if hasattr(rec, 'applied_at') and rec.applied_at and rec.created_at else None
        }
    except Exception as e:
        return {
            "id": getattr(rec, 'id', None),
            "title": getattr(rec, 'title', 'Error loading recommendation'),
            "description": getattr(rec, 'description', ''),
            "recommendation_type": getattr(rec, 'recommendation_type', 'unknown'),
            "priority": getattr(rec, 'priority', 0),
            "device_id": getattr(rec, 'device_id', None),
            "device": None,
            "alert_id": getattr(rec, 'alert_id', None),
            "alert": None,
            "action_items": [],
            "references": [],
            "status": getattr(rec, 'status', 'unknown'),
            "applied": False,
            "created_at": datetime.utcnow().isoformat(),
            "applied_at": None,
            "age_hours": 0,
            "time_to_complete": None,
            "error": safe_error_payload("serializando respuesta", e)
        }
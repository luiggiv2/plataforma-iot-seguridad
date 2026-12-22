"""
API REST - Gestión de Alertas

Endpoints para:
- Listar alertas
- Obtener detalles de una alerta
- Reconocer alertas
- Resolver alertas
- Filtrar y buscar alertas
"""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Path, Body
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Literal, Optional
from datetime import datetime, timedelta

from app.database import get_db
from app.services import incidentes
from app.services.device_service import DeviceService
from app.services.historial import anotar
from app.services.alert_service import AlertService
from app.models.alert import AlertSeverity, AlertType
from app.utils.error_handling import internal_error, safe_error_payload

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class CreateAlertRequest(BaseModel):
    device_id: int
    alert_type: str = Field(..., description="Tipo: malicious_traffic, anomaly_detected, vulnerability_found, suspicious_behavior, device_compromised, policy_violation")
    title: str
    description: str
    severity: Optional[str] = Field(None, description="Severidad: critical, high, medium, low, info. Si no se envía se calcula automáticamente")
    metadata: Optional[Dict[str, Any]] = None


@router.post("/", status_code=201)
def create_alert(
    payload: CreateAlertRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Crea una nueva alerta de seguridad.
    Si notification_send_on_alert está habilitado, dispara notificaciones
    por Email y/o Telegram según la severidad (en segundo plano, tras la respuesta).
    """
    try:
        alert_service = AlertService(db, background_tasks)
        alert = alert_service.create_alert(
            device_id=payload.device_id,
            alert_type=payload.alert_type,
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            metadata=payload.metadata,
        )
        anotar(db, "alerta_creada", f"Se creó a mano la alerta «{alert.title}»", alert_id=alert.id)
        return {
            "message": "Alerta creada exitosamente",
            "alert": format_alert_detail(alert),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error creando alerta", e)


@router.get("/")
def list_alerts(
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado: ACTIVE, ACKNOWLEDGED, RESOLVED"),
    severity: Optional[str] = Query(None, description="Filtrar por severidad: CRITICAL, HIGH, MEDIUM, LOW, INFO"),
    alert_type: Optional[str] = Query(None, description="Filtrar por tipo de alerta"),
    device_id: Optional[int] = Query(None, description="Filtrar por dispositivo"),
    days: int = Query(30, ge=1, le=365, description="Días de historial"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0)
) -> Dict[str, Any]:
    """
    Lista todas las alertas con filtros opcionales.
    """
    try:
        alert_service = AlertService(db)

        # Calcular fecha de corte (filtro aplicado en SQL, no en Python)
        cutoff_date = datetime.utcnow() - timedelta(days=days)

        # Todos los filtros se pasan directamente al servicio → SQL WHERE clause
        alerts = alert_service.get_alerts(
            device_id=device_id,
            severity=severity,
            status=status,
            alert_type=alert_type,
            created_after=cutoff_date,
            limit=limit,
            offset=offset,
            order_by_priority=False,  # ordenado por created_at desc en el servicio
        )

        # Contar total con los mismos filtros (para paginación)
        total = alert_service.count_alerts(
            device_id=device_id,
            severity=severity,
            status=status,
            alert_type=alert_type,
            created_after=cutoff_date,
        )

        result = [format_alert_summary(a) for a in alerts]

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "alerts": result,
        }

    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error listando alertas", e)


@router.get("/active")
def get_active_alerts(
    db: Session = Depends(get_db),
    severity: Optional[str] = Query(None, description="Filtrar por severidad")
) -> List[Dict[str, Any]]:
    """
    Obtiene todas las alertas activas (no resueltas).
    """
    try:
        alert_service = AlertService(db)
        
        alerts = alert_service.get_active_alerts()
        
        # Filtrar por severidad si se especifica con manejo robusto
        if severity:
            filtered = []
            for a in alerts:
                try:
                    alert_severity = a.severity.value if hasattr(a.severity, 'value') else str(a.severity)
                    if alert_severity.upper() == severity.upper():
                        filtered.append(a)
                except Exception:
                    continue
            alerts = filtered
        
        # Ordenar por prioridad y fecha con manejo de errores
        try:
            alerts.sort(key=lambda x: (
                getattr(x, 'priority', 0),
                getattr(x, 'created_at', datetime.min)
            ), reverse=True)
        except Exception:
            pass
        
        result = []
        for alert in alerts:
            try:
                result.append(format_alert_detail(alert))
            except Exception as e:
                # Si falla el formateo, agregar versión básica
                result.append({
                    "id": getattr(alert, 'id', 0),
                    "title": getattr(alert, 'title', 'Error al cargar alerta'),
                    "severity": "UNKNOWN",
                    "status": "ACTIVE",
                    "error": safe_error_payload("Error al formatear", e)
                })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alertas activas", e)


@router.get("/statistics")
def get_alert_statistics(
    db: Session = Depends(get_db),
    days: int = Query(30, ge=1, le=365)
) -> Dict[str, Any]:
    """
    Obtiene estadísticas de alertas.
    """
    try:
        alert_service = AlertService(db)
        
        stats = alert_service.get_alert_statistics(days=days)
        
        return {
            "period_days": days,
            "statistics": stats
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo estadísticas", e)


@router.get("/{alert_id}")
def get_alert_details(
    alert_id: int = Path(..., description="ID de la alerta"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene los detalles completos de una alerta específica.
    """
    try:
        alert_service = AlertService(db)
        
        alert = alert_service.get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alerta {alert_id} no encontrada")
        
        hasta = incidentes.silencio_de(db, alert)
        return {**format_alert_detail(alert), "quiet_until": hasta.isoformat() if hasta else None}

    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alerta", e)


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int = Path(..., description="ID de la alerta"),
    db: Session = Depends(get_db),
    notes: Optional[str] = Body(None, embed=True, description="Notas sobre el reconocimiento")
) -> Dict[str, Any]:
    """
    Reconoce una alerta (marca como vista/en proceso).
    """
    try:
        alert_service = AlertService(db)
        
        alert = alert_service.get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alerta {alert_id} no encontrada")
        
        if alert.acknowledged:
            return {
                "message": "La alerta ya estaba reconocida",
                "alert": format_alert_summary(alert)
            }
        
        # Reconocer alerta
        from app.models.alert import AlertStatus
        alert.acknowledged = True
        alert.acknowledged_at = datetime.utcnow()
        alert.status = AlertStatus.ACKNOWLEDGED

        if notes:
            if not alert.alert_metadata:
                alert.alert_metadata = {}
            alert.alert_metadata['acknowledgement_notes'] = notes

        anotar(db, "alerta_reconocida", f"Se marcó como vista la alerta «{alert.title}»", alert_id=alert.id)
        db.commit()
        db.refresh(alert)

        return {
            "message": "Alerta reconocida exitosamente",
            "alert": format_alert_summary(alert)
        }

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error reconociendo alerta", e)


@router.post("/{alert_id}/resolve")
def resolve_alert(
    alert_id: int = Path(..., description="ID de la alerta"),
    db: Session = Depends(get_db),
    resolution_notes: Optional[str] = Body(None, embed=True, description="Notas sobre la resolución")
) -> Dict[str, Any]:
    """
    Resuelve una alerta (marca como completada).
    """
    try:
        alert_service = AlertService(db)

        alert = alert_service.get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alerta {alert_id} no encontrada")

        if alert.resolved:
            return {
                "message": "La alerta ya estaba resuelta",
                "alert": format_alert_summary(alert)
            }

        # Resolver alerta
        alert.resolved = True
        alert.resolved_at = datetime.utcnow()
        from app.models.alert import AlertStatus
        alert.status = AlertStatus.RESOLVED

        if not alert.alert_metadata:
            alert.alert_metadata = {}
        alert.alert_metadata['resolution_notes'] = resolution_notes
        db.flush()
        if alert.device_id:
            DeviceService(db).update_device_risk_score(alert.device_id)

        anotar(db, "alerta_resuelta", f"Se resolvió la alerta «{alert.title}»", alert_id=alert.id)
        db.commit()
        db.refresh(alert)
        
        return {
            "message": "Alerta resuelta exitosamente",
            "alert": format_alert_summary(alert)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error resolviendo alerta", e)


class Respuesta(BaseModel):
    verdict: Literal["attack", "false_alarm", "unsure"] = Field(
        ..., description="attack: fue un ataque; false_alarm: falsa alarma; unsure: no lo sé")


@router.post("/{alert_id}/verdict")
def judge_alert(
    respuesta: Respuesta,
    alert_id: int = Path(..., description="ID de la alerta"),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Guarda qué fue, según la casa. Una falsa alarma se cierra y deja de contar en el riesgo.
    """
    try:
        alert = AlertService(db).get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail=f"Alerta {alert_id} no encontrada")
        if not incidentes.se_puede_juzgar(alert):
            raise HTTPException(status_code=400, detail="Esta alerta no es de una detección: se responde en «Dispositivos»")
        incidentes.responder(alert, respuesta.verdict)
        db.flush()
        if alert.device_id:
            DeviceService(db).update_device_risk_score(alert.device_id)
        texto = {"attack": "fue un ataque", "false_alarm": "falsa alarma", "unsure": "no se sabe qué fue"}
        anotar(db, "respuesta_alerta", f"Alerta «{alert.title}»: {texto[respuesta.verdict]}",
               alert_id=alert.id, respuesta=respuesta.verdict)
        db.commit()
        db.refresh(alert)
        hasta = incidentes.silencio_de(db, alert)
        return {"message": "Respuesta guardada", "alert": format_alert_summary(alert),
                "quiet_until": hasta.isoformat() if hasta else None}

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error guardando la respuesta", e)


@router.post("/bulk/acknowledge")
def bulk_acknowledge_alerts(
    db: Session = Depends(get_db),
    alert_ids: List[int] = Body(..., description="Lista de IDs de alertas"),
    notes: Optional[str] = Body(None, description="Notas para todas las alertas")
) -> Dict[str, Any]:
    """
    Reconoce múltiples alertas a la vez.
    """
    try:
        alert_service = AlertService(db)
        
        acknowledged_count = 0
        already_acknowledged = 0
        not_found = 0
        
        for alert_id in alert_ids:
            alert = alert_service.get_alert_by_id(alert_id)
            if not alert:
                not_found += 1
                continue
            
            if alert.acknowledged:
                already_acknowledged += 1
                continue
            
            from app.models.alert import AlertStatus as _AlertStatus
            alert.acknowledged = True
            alert.acknowledged_at = datetime.utcnow()
            alert.status = _AlertStatus.ACKNOWLEDGED
            
            if notes:
                if not alert.alert_metadata:
                    alert.alert_metadata = {}
                alert.alert_metadata['acknowledgement_notes'] = notes

            acknowledged_count += 1
        
        if acknowledged_count:
            anotar(db, "alerta_reconocida", f"Se marcaron como vistas {acknowledged_count} alertas", alert_ids=alert_ids[:100])
        db.commit()
        
        return {
            "message": f"Procesadas {len(alert_ids)} alertas",
            "acknowledged": acknowledged_count,
            "already_acknowledged": already_acknowledged,
            "not_found": not_found
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error en reconocimiento masivo", e)


@router.get("/severity/{severity}")
def get_alerts_by_severity(
    severity: str = Path(..., description="Severidad: CRITICAL, HIGH, MEDIUM, LOW, INFO"),
    db: Session = Depends(get_db),
    days: int = Query(7, ge=1, le=90)
) -> List[Dict[str, Any]]:
    """
    Obtiene alertas filtradas por severidad.
    """
    try:
        alert_service = AlertService(db)
        
        # Validar severidad
        try:
            severity_enum = AlertSeverity[severity.upper()]
        except KeyError:
            raise HTTPException(status_code=400, detail=f"Severidad inválida: {severity}")
        
        alerts = alert_service.get_alerts_by_severity(severity_enum, days=days)
        
        # Ordenar por fecha (más recientes primero)
        alerts.sort(key=lambda x: x.created_at, reverse=True)
        
        result = []
        for alert in alerts:
            result.append(format_alert_summary(alert))
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alertas", e)


@router.get("/type/{alert_type}")
def get_alerts_by_type(
    alert_type: str = Path(..., description="Tipo de alerta"),
    db: Session = Depends(get_db),
    days: int = Query(7, ge=1, le=90)
) -> List[Dict[str, Any]]:
    """
    Obtiene alertas filtradas por tipo.
    """
    try:
        alert_service = AlertService(db)
        
        # Validar tipo
        try:
            type_enum = AlertType[alert_type.upper()]
        except KeyError:
            raise HTTPException(status_code=400, detail=f"Tipo de alerta inválido: {alert_type}")
        
        alerts = alert_service.get_alerts_by_type(type_enum, days=days)
        
        # Ordenar por fecha (más recientes primero)
        alerts.sort(key=lambda x: x.created_at, reverse=True)
        
        result = []
        for alert in alerts:
            result.append(format_alert_summary(alert))
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alertas", e)


# Funciones auxiliares

def format_alert_summary(alert) -> Dict[str, Any]:
    """Formatea una alerta para respuesta resumida."""
    try:
        device_hostname = None
        try:
            if alert.device:
                device_hostname = alert.device.hostname
        except:
            pass
        
        return {
            "id": alert.id,
            "type": alert.alert_type.value if hasattr(alert.alert_type, 'value') else str(alert.alert_type),
            "severity": alert.severity.value if hasattr(alert.severity, 'value') else str(alert.severity),
            "title": alert.title,
            "description": alert.description,
            "metadata": alert.alert_metadata if hasattr(alert, 'alert_metadata') else {},
            "device_id": alert.device_id,
            "device_hostname": device_hostname,
            "priority": alert.priority,
            "status": alert.status,
            "acknowledged": alert.acknowledged,
            "resolved": alert.resolved,
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
            **incidentes.resumen(alert),
            "age_hours": (datetime.utcnow() - alert.created_at).total_seconds() / 3600 if alert.created_at else 0
        }
    except Exception as e:
        # Fallback básico si hay error
        return {
            "id": getattr(alert, 'id', None),
            "type": str(getattr(alert, 'alert_type', 'unknown')),
            "severity": str(getattr(alert, 'severity', 'unknown')),
            "title": getattr(alert, 'title', 'Error loading alert'),
            "metadata": {},
            "device_id": getattr(alert, 'device_id', None),
            "device_hostname": None,
            "priority": getattr(alert, 'priority', 0),
            "status": getattr(alert, 'status', 'UNKNOWN'),
            "acknowledged": getattr(alert, 'acknowledged', False),
            "resolved": getattr(alert, 'resolved', False),
            "created_at": datetime.utcnow().isoformat(),
            "age_hours": 0,
            "error": safe_error_payload("serializando respuesta", e)
        }


def format_alert_detail(alert) -> Dict[str, Any]:
    """Formatea una alerta con todos los detalles."""
    try:
        device_info = None
        try:
            if alert.device:
                device_info = {
                    "id": alert.device.id,
                    "hostname": alert.device.hostname,
                    "ip_address": alert.device.ip_address,
                    "device_type": alert.device.device_type
                }
        except:
            pass
        
        recommendations_count = 0
        try:
            if hasattr(alert, 'recommendations'):
                recommendations_count = len(alert.recommendations)
        except:
            pass
        
        return {
            "id": alert.id,
            "type": alert.alert_type.value if hasattr(alert.alert_type, 'value') else str(alert.alert_type),
            "severity": alert.severity.value if hasattr(alert.severity, 'value') else str(alert.severity),
            "title": alert.title,
            "description": alert.description,
            "device_id": alert.device_id,
            "device": device_info,
            "priority": alert.priority,
            "status": alert.status,
            "acknowledged": alert.acknowledged,
            "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
            "resolved": alert.resolved,
            "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
            "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
            **incidentes.resumen(alert),
            "metadata": alert.alert_metadata if hasattr(alert, 'alert_metadata') else {},
            "recommendations_count": recommendations_count,
            "age_hours": (datetime.utcnow() - alert.created_at).total_seconds() / 3600 if alert.created_at else 0,
            "time_to_acknowledge": (alert.acknowledged_at - alert.created_at).total_seconds() / 3600
                                  if alert.acknowledged_at and alert.created_at else None,
            "time_to_resolve": (alert.resolved_at - alert.created_at).total_seconds() / 3600
                              if alert.resolved_at and alert.created_at else None
        }
    except Exception as e:
        # Fallback básico
        return {
            "id": getattr(alert, 'id', None),
            "type": str(getattr(alert, 'alert_type', 'unknown')),
            "severity": str(getattr(alert, 'severity', 'unknown')),
            "title": getattr(alert, 'title', 'Error loading alert'),
            "description": getattr(alert, 'description', ''),
            "device_id": getattr(alert, 'device_id', None),
            "device": None,
            "priority": getattr(alert, 'priority', 0),
            "status": getattr(alert, 'status', 'UNKNOWN'),
            "acknowledged": getattr(alert, 'acknowledged', False),
            "acknowledged_at": None,
            "resolved": getattr(alert, 'resolved', False),
            "resolved_at": None,
            "created_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat(),
            "metadata": {},
            "recommendations_count": 0,
            "age_hours": 0,
            "time_to_acknowledge": None,
            "time_to_resolve": None,
            "error": safe_error_payload("serializando respuesta", e)
        }
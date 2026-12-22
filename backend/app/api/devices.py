"""
API REST - Gestión de Dispositivos IoT

Endpoints para:
- Listar dispositivos
- Obtener detalles de un dispositivo
- Actualizar información de dispositivos
- Ver vulnerabilidades de un dispositivo
- Ver alertas de un dispositivo
- Ver historial de tráfico
"""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Path, Body, status
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from pydantic import BaseModel, Field, IPvAnyAddress

from app.database import get_db
from app.services import reconocimiento
from app.services.historial import anotar
from app.services.riesgo import evaluar
from app.services.correlation_service import CorrelationService
from app.services.device_service import DeviceService
from app.services.alert_service import AlertService
from app.models.classification_review import ClassificationReview
from app.models.device import Device
from app.tasks.buscar_fallas import buscar_fallas
from app.utils.error_handling import internal_error


# Modelos Pydantic para request/response
class DeviceCreate(BaseModel):
    """Modelo para crear un dispositivo"""
    name: str
    ip_address: str
    mac_address: Optional[str] = None
    device_type: str = "unknown"
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    status: str = "active"


class Pistas(BaseModel):
    """Lo que un aparato anuncia en la red (lo envía el programa que escucha)."""
    mac: str = Field(max_length=17)
    ip: Optional[IPvAnyAddress] = None
    hostname: Optional[str] = Field(None, max_length=255)
    dhcp_vendor: Optional[str] = Field(None, max_length=255)
    ssdp_server: Optional[str] = Field(None, max_length=255)
    ssdp_type: Optional[str] = Field(None, max_length=255)
    services: List[str] = Field(default_factory=list, max_length=100)
    txt: Dict[str, str] = Field(default_factory=dict, max_length=100)


class Detectados(BaseModel):
    devices: List[Pistas] = Field(max_length=256)
    simulado: bool = False


class Respuesta(BaseModel):
    """Respuesta a «¿Lo reconoces?», con las correcciones que haga falta."""
    reconocido: bool
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    device_type: Optional[str] = Field(None, max_length=100)
    manufacturer: Optional[str] = Field(None, max_length=255)
    model: Optional[str] = Field(None, max_length=255)
    firmware_version: Optional[str] = Field(None, max_length=100)

from app.config import settings

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_device(
    device_data: DeviceCreate,
    tareas: BackgroundTasks,
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Crea un nuevo dispositivo en el inventario.
    
    Acepta un JSON con los datos del dispositivo:
    - name: Nombre del dispositivo (requerido)
    - ip_address: Dirección IP (requerido)
    - mac_address: Dirección MAC (opcional, se genera automáticamente si no se proporciona)
    - device_type: Tipo de dispositivo (opcional, default: "unknown")
    - manufacturer: Fabricante (opcional)
    - model: Modelo (opcional)
    - firmware_version: Versión de firmware (opcional)
    - status: Estado (opcional, default: "active")
    """
    try:
        device_service = DeviceService(db)
        
        # Verificar si ya existe un dispositivo con la misma IP
        existing_devices = device_service.get_all_devices()
        for existing in existing_devices:
            if existing.ip_address == device_data.ip_address:
                raise HTTPException(
                    status_code=400,
                    detail=f"Ya existe un dispositivo con la IP {device_data.ip_address}"
                )
            if device_data.mac_address and existing.mac_address == device_data.mac_address:
                raise HTTPException(
                    status_code=400,
                    detail=f"Ya existe un dispositivo con la MAC {device_data.mac_address}"
                )
        
        # Generar MAC address si no se proporciona
        mac_address = device_data.mac_address
        if not mac_address:
            # Generar una MAC address aleatoria para pruebas
            import random
            mac_address = ":".join([f"{random.randint(0, 255):02x}" for _ in range(6)])
        else:
            mac_address = reconocimiento.normalizar_mac(mac_address) or mac_address
        
        # Crear nuevo dispositivo usando solo los campos que existen en el modelo
        device = Device(
            hostname=device_data.name,
            ip_address=device_data.ip_address,
            mac_address=mac_address,
            device_type=device_data.device_type,
            manufacturer=device_data.manufacturer,
            model=device_data.model,
            firmware_version=device_data.firmware_version,
            status=device_data.status,
            risk_score=0.0,
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
            # Se completa con la de verdad cuando el aparato se anuncie en la red.
            device_metadata=None if device_data.mac_address else {"mac_inventada": True},
        )
        
        db.add(device)
        db.flush()
        anotar(db, "dispositivo_creado", f"Se añadió el dispositivo «{device.hostname}»", device_id=device.id)
        db.commit()
        db.refresh(device)
        if reconocimiento.necesita_busqueda(device, cambio=True):
            reconocimiento.guardar_ficha(device, estado=reconocimiento.CONFIRMADO, busqueda={
                "estado": "buscando", "cuando": datetime.utcnow().isoformat()})
            db.commit()
            tareas.add_task(buscar_fallas, device.id)
        
        return {
            "message": "Dispositivo creado exitosamente",
            "device": format_device_summary(device)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error creando dispositivo", e)


@router.get("/")
def list_devices(
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado: ACTIVE, INACTIVE"),
    device_type: Optional[str] = Query(None, description="Filtrar por tipo de dispositivo"),
    risk_threshold: Optional[float] = Query(None, ge=0, le=100, description="Filtrar por risk_score mínimo"),
    has_vulnerabilities: Optional[bool] = Query(None, description="Filtrar dispositivos con vulnerabilidades"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0)
) -> Dict[str, Any]:
    """
    Lista todos los dispositivos con filtros opcionales.
    """
    try:
        device_service = DeviceService(db)
        
        # Obtener todos los dispositivos
        devices = device_service.get_all_devices()
        
        # Aplicar filtros
        if status:
            devices = [d for d in devices if d.status == status.upper()]
        
        if device_type:
            devices = [d for d in devices if d.device_type == device_type]
        
        if risk_threshold is not None:
            devices = [d for d in devices if evaluar(d)["puntos"] >= risk_threshold]
        
        if has_vulnerabilities is not None:
            if has_vulnerabilities:
                devices = [d for d in devices if len(d.vulnerabilities) > 0]
            else:
                devices = [d for d in devices if len(d.vulnerabilities) == 0]
        
        total = len(devices)
        
        # Aplicar paginación
        devices = devices[offset:offset + limit]
        
        # Formatear respuesta
        result = []
        for device in devices:
            result.append(format_device_summary(device))
        
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "devices": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error listando dispositivos", e)


@router.post("/discovered")
def report_discovered(
    datos: Detectados,
    tareas: BackgroundTasks,
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Recibe los aparatos que se anuncian en la red: añade los nuevos y pone al día los demás.
    """
    try:
        vistos = []
        for pistas in datos.devices:
            r = reconocimiento.registrar(db, pistas.model_dump(mode="json"), simulado=datos.simulado)
            if r is None:
                continue
            device = r["device"]
            if r["nuevo"]:
                anotar(db, "dispositivo_detectado", f"Apareció un aparato en la red: «{device.hostname}»",
                       device_id=device.id, simulado=datos.simulado)
            if r["buscar"]:
                reconocimiento.guardar_ficha(device, busqueda={"estado": "buscando",
                                                               "cuando": datetime.utcnow().isoformat()})
                tareas.add_task(buscar_fallas, device.id)
            vistos.append({"id": device.id, "name": device.hostname, "nuevo": r["nuevo"], "buscando": r["buscar"]})
        db.commit()
        return {"devices": vistos, "ignorados": len(datos.devices) - len(vistos)}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error registrando aparatos detectados", e)


@router.delete("/simulated")
def delete_simulated(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """
    Borra los aparatos de la simulación, y solo esos.
    """
    try:
        simulados = [d for d in db.query(Device) if reconocimiento.ficha(d).get("simulado")]
        ids = [d.id for d in simulados]
        db.query(ClassificationReview).filter(ClassificationReview.device_id.in_(ids)).delete(synchronize_session=False)
        for d in simulados:
            db.delete(d)     # y con él su tráfico y sus alertas
        if simulados:
            anotar(db, "simulacion_borrada", f"Se borraron los aparatos de la simulación ({len(simulados)})")
        db.commit()
        return {"borrados": len(simulados)}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error borrando la simulación", e)


@router.post("/{device_id}/recognize")
def recognize_device(
    respuesta: Respuesta,
    tareas: BackgroundTasks,
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Guarda la respuesta a «¿Lo reconoces?» y las correcciones. También sirve para editar.
    """
    try:
        device = db.get(Device, device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        antes, version_nueva = (device.manufacturer, device.model), False
        if respuesta.reconocido:
            device.hostname = (respuesta.name or "").strip() or device.hostname
            for campo in ("device_type", "manufacturer", "model"):
                valor = getattr(respuesta, campo)
                if valor is not None:
                    setattr(device, campo, valor.strip() or None)
        cambio = (device.manufacturer, device.model) != antes
        if cambio:
            device.firmware_version = None   # era la del modelo anterior
        if respuesta.reconocido and respuesta.firmware_version is not None:
            version = respuesta.firmware_version.strip() or None
            version_nueva = version != device.firmware_version
            device.firmware_version = version
        reconocimiento.responder(db, device, respuesta.reconocido)
        if cambio or version_nueva:
            CorrelationService(db).correlate_device(device.id)
        if reconocimiento.necesita_busqueda(device, cambio):
            reconocimiento.guardar_ficha(device, busqueda={"estado": "buscando",
                                                           "cuando": datetime.utcnow().isoformat()})
            tareas.add_task(buscar_fallas, device.id)
        anotar(db, "dispositivo_reconocido" if respuesta.reconocido else "dispositivo_desconocido",
               f"Se {'confirmó' if respuesta.reconocido else 'marcó como desconocido'} el aparato «{device.hostname}»",
               device_id=device.id)
        db.commit()
        db.refresh(device)
        return {"device": format_device_summary(device)}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error guardando la respuesta", e)


@router.post("/{device_id}/up-to-date")
def mark_up_to_date(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    «Ya está al día»: retira las fallas posibles. Las comprobadas siguen abiertas.
    """
    try:
        device = db.get(Device, device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        n = CorrelationService(db).retirar_posibles(device)
        anotar(db, "dispositivo_al_dia",
               f"Se indicó que «{device.hostname}» tiene el software al día ({n} fallas posibles retiradas)",
               device_id=device.id)
        db.commit()
        db.refresh(device)
        return {"device": format_device_summary(device)}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error guardando la revisión", e)


@router.get("/{device_id}")
def get_device_details(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene los detalles completos de un dispositivo específico.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        # Obtener alertas activas
        from app.models.alert import AlertStatus
        active_alerts = [a for a in device.alerts if a.status in [AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED]]
        
        r = evaluar(device)

        # Obtener recomendaciones pendientes
        pending_recs = [r for r in device.recommendations if r.status == 'pending']
        
        return {
            "id": device.id,
            "hostname": device.hostname,
            "ip_address": device.ip_address,
            "mac_address": device.mac_address,
            "device_type": device.device_type,
            "manufacturer": device.manufacturer,
            "model": device.model,
            "firmware_version": device.firmware_version,
            "status": device.status.value if hasattr(device.status, 'value') else device.status,
            "risk_score": r["puntos"],
            "reasons": r["motivos"],
            "what_to_do": r["que_hacer"],
            "recognition": reconocimiento.ficha(device) or None,
            "first_seen": device.first_seen.isoformat() if device.first_seen else None,
            "last_seen": device.last_seen.isoformat() if device.last_seen else None,
            "device_metadata": device.device_metadata,
            "created_at": device.created_at.isoformat(),
            "updated_at": device.updated_at.isoformat(),
            "statistics": {
                "total_alerts": len(device.alerts),
                "active_alerts": len(active_alerts),
                "total_vulnerabilities": len(device.vulnerabilities),
                "open_vulnerabilities": r["comprobadas"],
                "possible_vulnerabilities": r["posibles"],
                "pending_recommendations": len(pending_recs),
                "traffic_analyses": len(device.traffic_analyses)
            },
            "health_status": r["nivel"]
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo dispositivo", e)


@router.get("/{device_id}/vulnerabilities")
def get_device_vulnerabilities(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado: open, mitigated, resolved"),
    severity: Optional[str] = Query(None, description="Filtrar por severidad")
) -> List[Dict[str, Any]]:
    """
    Obtiene todas las vulnerabilidades de un dispositivo.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        vulnerabilities = device.vulnerabilities
        
        # Aplicar filtros
        if status:
            # En BD conviven "open" y "OPEN" según cómo se creó el vínculo
            est = status.lower()
            vulnerabilities = [v for v in vulnerabilities
                             if (v.status or "").lower() == est]
        
        if severity:
            # La severidad se almacena en mayúsculas ("CRITICAL"): comparar
            # contra severity.lower() no coincidía nunca.
            sev = severity.upper()
            vulnerabilities = [v for v in vulnerabilities
                             if (v.vulnerability.severity or "").upper() == sev]
        
        # Formatear respuesta
        result = []
        for dv in vulnerabilities:
            vuln = dv.vulnerability
            result.append({
                "cve_id": vuln.cve_id,
                "severity": vuln.severity,
                "cvss_score": vuln.cvss_score,
                "description": vuln.description,
                "published_date": vuln.published_date.isoformat() if vuln.published_date else None,
                # Los nombres reales de las columnas son last_modified_date (CVE)
                # y resolved_at (vínculo dispositivo-CVE). Con los anteriores
                # (last_modified / mitigated_at) este endpoint lanzaba
                # AttributeError -> 500 en cuanto el dispositivo tenía una CVE.
                "last_modified": vuln.last_modified_date.isoformat() if vuln.last_modified_date else None,
                "cwe_ids": vuln.cwe_ids,
                "references": vuln.references,
                "status": dv.status,
                "detected_at": dv.detected_at.isoformat() if dv.detected_at else None,
                "resolved_at": dv.resolved_at.isoformat() if dv.resolved_at else None,
                "notes": dv.notes
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo vulnerabilidades", e)


@router.get("/{device_id}/alerts")
def get_device_alerts(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado"),
    severity: Optional[str] = Query(None, description="Filtrar por severidad"),
    days: int = Query(30, ge=1, le=365, description="Días de historial")
) -> List[Dict[str, Any]]:
    """
    Obtiene todas las alertas de un dispositivo.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        # Filtrar alertas por fecha
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        alerts = [a for a in device.alerts if a.created_at >= cutoff_date]
        
        # Aplicar filtros
        if status:
            alerts = [a for a in alerts if a.status == status.upper()]
        
        if severity:
            alerts = [a for a in alerts if a.severity.value.upper() == severity.upper()]
        
        # Ordenar por fecha (más recientes primero)
        alerts.sort(key=lambda x: x.created_at, reverse=True)
        
        # Formatear respuesta
        result = []
        for alert in alerts:
            result.append({
                "id": alert.id,
                "type": alert.alert_type.value,
                "severity": alert.severity.value,
                "title": alert.title,
                "description": alert.description,
                "priority": alert.priority,
                "status": alert.status,
                "acknowledged": alert.acknowledged,
                "resolved": alert.resolved,
                "created_at": alert.created_at.isoformat(),
                "acknowledged_at": alert.acknowledged_at.isoformat() if alert.acknowledged_at else None,
                "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
                "metadata": alert.alert_metadata
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alertas", e)


@router.get("/{device_id}/traffic")
def get_device_traffic(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    hours: int = Query(24, ge=1, le=168, description="Horas de historial"),
    limit: int = Query(100, ge=1, le=1000)
) -> Dict[str, Any]:
    """
    Obtiene el historial de análisis de tráfico de un dispositivo.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        # Filtrar análisis por fecha
        cutoff_date = datetime.utcnow() - timedelta(hours=hours)
        analyses = [a for a in device.traffic_analyses if a.timestamp >= cutoff_date]
        
        # Ordenar por timestamp (más recientes primero)
        analyses.sort(key=lambda x: x.timestamp, reverse=True)
        
        # Limitar resultados
        analyses = analyses[:limit]
        
        # Calcular estadísticas
        total_analyses = len(analyses)
        malicious_count = len([a for a in analyses if a.is_malicious])
        suspicious_count = len([a for a in analyses if a.is_suspicious and not a.is_malicious])
        
        # Formatear respuesta
        result = []
        for analysis in analyses:
            result.append({
                "id": analysis.id,
                "timestamp": analysis.timestamp.isoformat(),
                "is_malicious": analysis.is_malicious,
                "is_suspicious": analysis.is_suspicious,
                "threat_score": analysis.threat_score,
                "classification": analysis.classification,
                "model_version": analysis.model_version,
                "features": analysis.features,
                "metadata": analysis.analysis_metadata
            })
        
        return {
            "device_id": device_id,
            "period_hours": hours,
            "total_analyses": total_analyses,
            "statistics": {
                "malicious": malicious_count,
                "suspicious": suspicious_count,
                "clean": total_analyses - malicious_count - suspicious_count,
                "malicious_percentage": (malicious_count / total_analyses * 100) if total_analyses > 0 else 0
            },
            "analyses": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo tráfico", e)


@router.patch("/{device_id}")
def update_device(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    hostname: Optional[str] = None,
    location: Optional[str] = None,
    description: Optional[str] = None,
    status: Optional[str] = None
) -> Dict[str, Any]:
    """
    Actualiza información de un dispositivo.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        # Actualizar campos
        if hostname is not None:
            device.hostname = hostname
        if location is not None:
            device.location = location
        if description is not None:
            device.description = description
        if status is not None:
            from app.models.device import DeviceStatus
            valid_statuses = [s.value for s in DeviceStatus]
            if status.lower() not in valid_statuses:
                raise HTTPException(
                    status_code=400,
                    detail=f"Estado inválido. Valores válidos: {valid_statuses}"
                )
            device.status = DeviceStatus(status.lower())
        
        device.updated_at = datetime.utcnow()
        anotar(db, "dispositivo_cambiado", f"Se cambiaron los datos de «{device.hostname}»", device_id=device.id)
        db.commit()
        db.refresh(device)
        
        return {
            "message": "Dispositivo actualizado exitosamente",
            "device": format_device_summary(device)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error actualizando dispositivo", e)


@router.delete("/{device_id}")
def delete_device(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Elimina un dispositivo del inventario.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        # Guardar información antes de eliminar
        device_info = {
            "id": device.id,
            "hostname": device.hostname,
            "ip_address": device.ip_address
        }
        
        # Eliminar dispositivo
        db.delete(device)
        anotar(db, "dispositivo_eliminado", f"Se eliminó el dispositivo «{device_info['hostname']}»",
               device_id=device_id, ip=device_info["ip_address"])
        db.commit()
        
        return {
            "message": "Dispositivo eliminado exitosamente",
            "device": device_info
        }
        
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error eliminando dispositivo", e)


@router.post("/{device_id}/block")
def block_device(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    reason: Optional[str] = Body(None, description="Razón del bloqueo"),
    quarantine: bool = Body(False, description="Poner en cuarentena en vez de bloquear")
) -> Dict[str, Any]:
    """
    Marca un dispositivo como bloqueado o en cuarentena EN EL INVENTARIO.
    No actúa sobre la red. Desactivada por defecto (device_block_endpoints_enabled).
    """
    if not settings.device_block_endpoints_enabled:
        raise HTTPException(
            status_code=403,
            detail=("Desactivado: la plataforma solo recomienda y no bloquea dispositivos. "
                    "Esta ruta solo cambiaría el estado en el inventario, sin efecto en la red "
                    "(DEVICE_BLOCK_ENDPOINTS_ENABLED=false)."),
        )
    try:
        device_service = DeviceService(db)
        from app.models.device import DeviceStatus

        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")

        new_status = DeviceStatus.QUARANTINED if quarantine else DeviceStatus.BLOCKED
        action = "puesto en cuarentena" if quarantine else "bloqueado"

        if device.status == new_status:
            return {
                "message": f"El dispositivo ya estaba {action}",
                "device": format_device_summary(device)
            }

        old_status = device.status
        device.status = new_status
        device.updated_at = datetime.utcnow()

        # Guardar razón en metadata
        if not device.device_metadata:
            device.device_metadata = {}
        device.device_metadata['block_reason'] = reason or f"Dispositivo {action} manualmente"
        device.device_metadata['blocked_at'] = datetime.utcnow().isoformat()
        device.device_metadata['previous_status'] = old_status.value if hasattr(old_status, 'value') else str(old_status)

        # Crear alerta de bloqueo
        alert_service = AlertService(db)
        alert_service.create_alert(
            device_id=device_id,
            alert_type='suspicious_behavior',
            title=f"Dispositivo {action}: {device.hostname or device.ip_address}",
            description=f"El dispositivo ha sido {action}. Razón: {reason or 'No especificada'}",
            severity='high',
            metadata={
                'action': 'block' if not quarantine else 'quarantine',
                'reason': reason,
                'previous_status': old_status.value if hasattr(old_status, 'value') else str(old_status)
            }
        )

        anotar(db, "dispositivo_marcado", f"Se marcó como bloqueado «{device.hostname}» (sin efecto en la red)", device_id=device.id)
        db.commit()
        db.refresh(device)

        return {
            "message": f"Dispositivo {action} exitosamente",
            "device": format_device_summary(device)
        }

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error bloqueando dispositivo", e)


@router.post("/{device_id}/unblock")
def unblock_device(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Quita la marca de bloqueo o cuarentena en el inventario.
    Desactivada por defecto (device_block_endpoints_enabled).
    """
    if not settings.device_block_endpoints_enabled:
        raise HTTPException(
            status_code=403,
            detail=("Desactivado: la plataforma solo recomienda y no bloquea dispositivos. "
                    "Esta ruta solo cambiaría el estado en el inventario, sin efecto en la red "
                    "(DEVICE_BLOCK_ENDPOINTS_ENABLED=false)."),
        )
    try:
        device_service = DeviceService(db)
        from app.models.device import DeviceStatus

        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")

        if device.status not in [DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED]:
            return {
                "message": "El dispositivo no está bloqueado ni en cuarentena",
                "device": format_device_summary(device)
            }

        # Restaurar al estado anterior si se guardó, de lo contrario ACTIVE
        previous_status = DeviceStatus.ACTIVE
        if device.device_metadata and 'previous_status' in device.device_metadata:
            try:
                previous_status = DeviceStatus(device.device_metadata['previous_status'])
            except ValueError:
                previous_status = DeviceStatus.ACTIVE

        device.status = previous_status
        device.updated_at = datetime.utcnow()

        if device.device_metadata:
            device.device_metadata['unblocked_at'] = datetime.utcnow().isoformat()

        anotar(db, "dispositivo_marcado", f"Se quitó la marca de bloqueado a «{device.hostname}»", device_id=device.id)
        db.commit()
        db.refresh(device)

        return {
            "message": "Dispositivo desbloqueado exitosamente",
            "device": format_device_summary(device)
        }

    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        raise internal_error("Error desbloqueando dispositivo", e)


@router.get("/{device_id}/recommendations")
def get_device_recommendations(
    device_id: int = Path(..., description="ID del dispositivo"),
    db: Session = Depends(get_db),
    status: Optional[str] = Query(None, description="Filtrar por estado")
) -> List[Dict[str, Any]]:
    """
    Obtiene las recomendaciones para un dispositivo.
    """
    try:
        device_service = DeviceService(db)
        
        device = device_service.get_device_by_id(device_id)
        if not device:
            raise HTTPException(status_code=404, detail=f"Dispositivo {device_id} no encontrado")
        
        recommendations = device.recommendations
        
        # Aplicar filtros
        if status:
            recommendations = [r for r in recommendations if r.status == status]
        
        # Ordenar por prioridad
        recommendations.sort(key=lambda x: x.priority)
        
        # Formatear respuesta
        result = []
        for rec in recommendations:
            result.append({
                "id": rec.id,
                "title": rec.title,
                "description": rec.description,
                "recommendation_type": rec.recommendation_type,
                "priority": rec.priority,
                "action_items": rec.action_items,
                "references": rec.references,
                "status": rec.status,
                "created_at": rec.created_at.isoformat(),
                "completed_at": rec.completed_at.isoformat() if rec.completed_at else None
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo recomendaciones", e)


# Funciones auxiliares

def format_device_summary(device: Device) -> Dict[str, Any]:
    """Formatea un dispositivo para respuesta resumida."""
    r = evaluar(device)
    return {
        "id": device.id,
        "hostname": device.hostname,
        "ip_address": device.ip_address,
        "mac_address": device.mac_address,
        "device_type": device.device_type,
        "manufacturer": device.manufacturer,
        "model": device.model,
        "firmware_version": device.firmware_version,
        "status": device.status,
        "risk_score": r["puntos"],
        "reasons": r["motivos"],
        "last_seen": device.last_seen.isoformat() if device.last_seen else None,
        "active_alerts": r["alertas"],
        "open_vulnerabilities": r["comprobadas"],
        "possible_vulnerabilities": r["posibles"],
        "health_status": r["nivel"],
        "recognition": reconocimiento.ficha(device) or None,
    }

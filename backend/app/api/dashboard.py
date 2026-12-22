"""
API REST - Dashboard Principal

Endpoints para el dashboard principal que muestra:
- Resumen general del sistema
- Métricas en tiempo real
- Alertas activas
- Dispositivos conectados
- Vulnerabilidades críticas
- Recomendaciones prioritarias
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta

from collections import Counter

from app.database import get_db
from app.services.device_service import DeviceService, compute_risk_score
from app.services.alert_service import AlertService
from app.services.nvd_service import NVDService
from app.services.recommendation_service import RecommendationService
from app.services.correlation_service import CorrelationService
from app.models.alert import AlertSeverity, AlertType
from app.utils.error_handling import internal_error

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/overview")
def get_dashboard_overview(
    db: Session = Depends(get_db),
    time_range: int = Query(24, description="Rango de tiempo en horas")
) -> Dict[str, Any]:
    """
    Obtiene el resumen general del dashboard.
    
    Retorna:
    - Total de dispositivos y su estado
    - Alertas activas por severidad
    - Vulnerabilidades críticas
    - Recomendaciones pendientes
    - Métricas de seguridad
    """
    try:
        device_service = DeviceService(db)
        alert_service = AlertService(db)
        rec_service = RecommendationService(db)
        
        # Estadísticas de dispositivos
        from app.models.device import DeviceStatus
        all_devices = device_service.get_all_devices()
        active_devices = [d for d in all_devices if d.status == DeviceStatus.ACTIVE]
        inactive_devices = [d for d in all_devices if d.status == DeviceStatus.INACTIVE]
        
        # Dispositivos con vulnerabilidades
        devices_with_vulns = device_service.get_devices_with_vulnerabilities()
        
        # Alertas activas
        active_alerts = alert_service.get_active_alerts()
        
        # Contar alertas por severidad (claves en minúsculas, consistente con AlertSeverity.value)
        alerts_by_severity = {
            'critical': len([a for a in active_alerts if a.severity == AlertSeverity.CRITICAL]),
            'high': len([a for a in active_alerts if a.severity == AlertSeverity.HIGH]),
            'medium': len([a for a in active_alerts if a.severity == AlertSeverity.MEDIUM]),
            'low': len([a for a in active_alerts if a.severity == AlertSeverity.LOW]),
            'info': len([a for a in active_alerts if a.severity == AlertSeverity.INFO]),
        }
        
        # Alertas por tipo
        alerts_by_type = {}
        for alert_type in AlertType:
            count = len([a for a in active_alerts if a.alert_type == alert_type])
            if count > 0:
                alerts_by_type[alert_type.value] = count
        
        # Recomendaciones pendientes (sin tope artificial, para que el conteo sea real)
        pending_recs = rec_service.get_pending_recommendations(limit=100000)
        high_priority_recs = [r for r in pending_recs if r.priority <= 2]
        
        # Calcular score de seguridad general (0-100)
        security_score = calculate_security_score(
            total_devices=len(all_devices),
            devices_with_vulns=len(devices_with_vulns),
            critical_alerts=alerts_by_severity['critical'],
            high_alerts=alerts_by_severity['high'],
            pending_high_priority_recs=len(high_priority_recs)
        )

        # Total de vulnerabilidades únicas en la BD
        from app.models.vulnerability import Vulnerability
        from sqlalchemy import func as sqla_func
        from app.models.recommendation import Recommendation
        total_vulns = db.query(sqla_func.count(Vulnerability.id)).scalar() or 0
        # Conteos reales de recomendaciones (el endpoint de lista topa en 500)
        recs_total = db.query(sqla_func.count(Recommendation.id)).scalar() or 0
        recs_completed = db.query(sqla_func.count(Recommendation.id)).filter(Recommendation.status == 'completed').scalar() or 0
        recs_in_progress = db.query(sqla_func.count(Recommendation.id)).filter(Recommendation.status == 'in_progress').scalar() or 0

        # Metricas de analisis de trafico ML — contadas en FLUJOS reales.
        # Hay dos tipos de registros en traffic_analysis:
        #  - flujo individual: packet_count NULL, cuenta 1 flujo segun classification
        #  - resumen de batch: packet_count = flujos del ciclo; el desglose real
        #    (total_flows/malicious_count/unknown_count/anomaly_count) vive en
        #    analysis_metadata. Contar REGISTROS ocultaba los benignos: un batch
        #    con 23 benignos + 2 maliciosos contaba como 1 "malicioso".
        from app.models.traffic_analysis import TrafficAnalysis

        def _count_single(*filters):
            return db.query(sqla_func.count(TrafficAnalysis.id)).filter(
                TrafficAnalysis.packet_count.is_(None), *filters
            ).scalar() or 0

        total_flows = _count_single()
        # Clasificación binaria (2026-07-08): los "unknown" históricos eran
        # detecciones OR degradadas por baja confianza en el esquema 3-way
        # anterior → cuentan como maliciosos
        malicious_flows = _count_single(
            TrafficAnalysis.classification.in_(("malicious", "unknown"))
        )
        anomaly_flows = _count_single(TrafficAnalysis.is_anomaly == True)  # noqa: E712

        # En el metadata de batch, malicious_count ya cuenta todo is_malicious
        # (incluye los históricos degradados a unknown)
        batch_rows = db.query(
            TrafficAnalysis.packet_count, TrafficAnalysis.analysis_metadata
        ).filter(TrafficAnalysis.packet_count.isnot(None)).all()
        for pc, meta in batch_rows:
            meta = meta if isinstance(meta, dict) else {}
            total_flows += meta.get("total_flows") or pc or 0
            malicious_flows += meta.get("malicious_count") or 0
            anomaly_flows += meta.get("anomaly_count") or 0

        benign_flows = max(0, total_flows - malicious_flows)

        # Dispositivos en riesgo: nivel de riesgo EN VIVO >= 70 (misma fórmula y umbral
        # que la página de Dispositivos, para que ambos números coincidan)
        alert_counts = Counter(a.device_id for a in active_alerts)
        at_risk = []
        for d in all_devices:
            open_sev = [dv.vulnerability.severity for dv in d.vulnerabilities
                        if dv.status in ('open', 'OPEN') and dv.vulnerability]
            d_risk = compute_risk_score(open_sev, alert_counts.get(d.id, 0), d.status, d.last_seen)
            if d_risk >= 70:
                at_risk.append(d)

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "time_range_hours": time_range,
            "security_score": security_score,
            "devices": {
                "total": len(all_devices),
                "active": len(active_devices),
                "inactive": len(inactive_devices),
                "with_vulnerabilities": len(devices_with_vulns),
                "at_risk": len(at_risk)
            },
            "alerts": {
                "total_active": len(active_alerts),
                "by_severity": alerts_by_severity,
                "by_type": alerts_by_type,
                "unacknowledged": len([a for a in active_alerts if not a.acknowledged])
            },
            "recommendations": {
                "total": recs_total,
                "total_pending": len(pending_recs),
                "high_priority": len(high_priority_recs),
                "in_progress": recs_in_progress,
                "completed": recs_completed,
                "completed_today": _count_completed_today(rec_service)
            },
            "vulnerabilities": {
                "total_count": total_vulns,
                "total_devices_affected": len(devices_with_vulns),
                "critical_count": len([d for d in devices_with_vulns
                                      if any(dv.vulnerability.severity.upper() == 'CRITICAL'
                                            for dv in d.vulnerabilities)])
            },
            "traffic_analysis": {
                "total_analyzed": total_flows,
                "malicious_detected": malicious_flows,
                "benign_count": benign_flows,
                "anomaly_count": anomaly_flows,
                "detection_rate": round(malicious_flows / total_flows * 100, 2) if total_flows > 0 else 0,
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo overview", e)


@router.get("/alerts/recent")
def get_recent_alerts(
    db: Session = Depends(get_db),
    limit: int = Query(10, ge=1, le=100),
    severity: Optional[str] = None,
    device_id: Optional[int] = None
) -> List[Dict[str, Any]]:
    """
    Obtiene las alertas más recientes.
    """
    try:
        alert_service = AlertService(db)
        
        # Obtener alertas activas
        alerts = alert_service.get_active_alerts()
        
        # Filtrar por severidad si se especifica
        if severity:
            alerts = [a for a in alerts if a.severity.value.upper() == severity.upper()]
        
        # Filtrar por dispositivo si se especifica
        if device_id:
            alerts = [a for a in alerts if a.device_id == device_id]
        
        # Ordenar por fecha de creación (más recientes primero)
        alerts.sort(key=lambda x: x.created_at, reverse=True)
        
        # Limitar resultados
        alerts = alerts[:limit]
        
        # Formatear respuesta
        result = []
        for alert in alerts:
            result.append({
                "id": alert.id,
                "type": alert.alert_type.value,
                "severity": alert.severity.value,
                "title": alert.title,
                "description": alert.description,
                "device_id": alert.device_id,
                "device_hostname": alert.device.hostname if alert.device else None,
                "priority": alert.priority,
                "acknowledged": alert.acknowledged,
                "resolved": alert.resolved,
                "created_at": alert.created_at.isoformat(),
                "age_hours": (datetime.utcnow() - alert.created_at).total_seconds() / 3600
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo alertas", e)


@router.get("/devices/status")
def get_devices_status(
    db: Session = Depends(get_db),
    include_inactive: bool = Query(False)
) -> List[Dict[str, Any]]:
    """
    Obtiene el estado de todos los dispositivos.
    """
    try:
        device_service = DeviceService(db)
        
        devices = device_service.get_all_devices()
        
        from app.models.device import DeviceStatus
        if not include_inactive:
            devices = [d for d in devices if d.status == DeviceStatus.ACTIVE]
        
        result = []
        for device in devices:
            # Contar alertas activas del dispositivo
            from app.models.alert import AlertStatus
            active_alerts = len([a for a in device.alerts
                               if a.status in [AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED]])
            
            # Contar vulnerabilidades abiertas
            open_vulns = len([dv for dv in device.vulnerabilities
                            if dv.status in ('open', 'OPEN')])
            
            result.append({
                "id": device.id,
                "hostname": device.hostname,
                "ip_address": device.ip_address,
                "mac_address": device.mac_address,
                "device_type": device.device_type,
                "manufacturer": device.manufacturer,
                "model": device.model,
                "status": device.status,
                "risk_score": device.risk_score,
                "last_seen": device.last_seen.isoformat() if device.last_seen else None,
                "active_alerts": active_alerts,
                "open_vulnerabilities": open_vulns,
                "health_status": get_device_health_status(
                    device.risk_score,
                    active_alerts,
                    open_vulns
                )
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo dispositivos", e)


@router.get("/recommendations/top")
def get_top_recommendations(
    db: Session = Depends(get_db),
    limit: int = Query(10, ge=1, le=50)
) -> List[Dict[str, Any]]:
    """
    Obtiene las recomendaciones más prioritarias.
    """
    try:
        rec_service = RecommendationService(db)
        
        # get_top_recommendations() ya retorna una lista de diccionarios
        recommendations = rec_service.get_top_recommendations(limit=limit)
        
        # Ya están en formato dict, solo retornarlos
        return recommendations
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo recomendaciones", e)


@router.get("/vulnerabilities/critical")
def get_critical_vulnerabilities(
    db: Session = Depends(get_db),
    limit: int = Query(20, ge=1, le=100)
) -> List[Dict[str, Any]]:
    """
    Obtiene las vulnerabilidades críticas que afectan a dispositivos.
    """
    try:
        device_service = DeviceService(db)
        
        devices_with_vulns = device_service.get_devices_with_vulnerabilities()
        
        # Group by CVE to get affected_devices_count
        cve_map = {}
        for device in devices_with_vulns:
            for dv in device.vulnerabilities:
                if dv.status in ('open', 'OPEN') and dv.vulnerability.severity.upper() in ['CRITICAL', 'HIGH']:
                    cve_id = dv.vulnerability.cve_id
                    if cve_id not in cve_map:
                        cve_map[cve_id] = {
                            "cve_id": cve_id,
                            "severity": dv.vulnerability.severity.lower() if dv.vulnerability.severity else "unknown",
                            "cvss_score": dv.vulnerability.cvss_score,
                            "description": dv.vulnerability.description[:200] + "..."
                                         if len(dv.vulnerability.description) > 200
                                         else dv.vulnerability.description,
                            "published_date": dv.vulnerability.published_date.isoformat()
                                            if dv.vulnerability.published_date else None,
                            "affected_devices_count": 0
                        }
                    cve_map[cve_id]["affected_devices_count"] += 1

        vulnerabilities = list(cve_map.values())

        # Ordenar por CVSS score (mayor a menor)
        vulnerabilities.sort(key=lambda x: x['cvss_score'], reverse=True)

        return vulnerabilities[:limit]
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo vulnerabilidades", e)


@router.get("/metrics")
def get_dashboard_metrics(
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene métricas generales del dashboard.
    Endpoint simplificado para obtener estadísticas rápidas.
    """
    try:
        device_service = DeviceService(db)
        alert_service = AlertService(db)
        rec_service = RecommendationService(db)
        
        # Estadísticas de dispositivos
        from app.models.device import DeviceStatus
        all_devices = device_service.get_all_devices()
        active_devices = [d for d in all_devices if d.status == DeviceStatus.ACTIVE]

        # Alertas activas
        active_alerts = alert_service.get_active_alerts()
        critical_alerts = [a for a in active_alerts if a.severity == AlertSeverity.CRITICAL]
        high_alerts = [a for a in active_alerts if a.severity == AlertSeverity.HIGH]
        
        # Recomendaciones pendientes
        pending_recs = rec_service.get_pending_recommendations(limit=100)
        
        # Dispositivos con vulnerabilidades
        devices_with_vulns = device_service.get_devices_with_vulnerabilities()
        
        # Calcular score de seguridad
        security_score = calculate_security_score(
            total_devices=len(all_devices),
            devices_with_vulns=len(devices_with_vulns),
            critical_alerts=len(critical_alerts),
            high_alerts=len(high_alerts),
            pending_high_priority_recs=len([r for r in pending_recs if r.priority <= 2])
        )
        
        from app.models.vulnerability import Vulnerability as VulnModel
        from sqlalchemy import func as sqla_func
        critical_vulns = db.query(sqla_func.count(VulnModel.id)).filter(
            VulnModel.severity.ilike("critical")
        ).scalar() or 0

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "security_score": security_score,
            "total_devices": len(all_devices),
            "active_devices": len(active_devices),
            "active_alerts": len(active_alerts),
            "total_alerts": len(active_alerts),
            "critical_alerts": len(critical_alerts),
            "high_alerts": len(high_alerts),
            "critical_vulnerabilities": critical_vulns,
            "pending_recommendations": len(pending_recs),
            "devices_with_vulnerabilities": len(devices_with_vulns)
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo métricas", e)


@router.get("/metrics/timeline")
def get_metrics_timeline(
    db: Session = Depends(get_db),
    days: int = Query(7, ge=1, le=30)
) -> Dict[str, Any]:
    """
    Obtiene métricas históricas para gráficos de línea temporal.
    """
    try:
        alert_service = AlertService(db)
        device_service = DeviceService(db)
        
        # Obtener todas las alertas de los últimos N días
        start_date = datetime.utcnow() - timedelta(days=days)
        
        # Agrupar alertas por día
        daily_metrics = {}
        for i in range(days + 1):
            date = start_date + timedelta(days=i)
            date_str = date.strftime('%Y-%m-%d')
            daily_metrics[date_str] = {
                "date": date_str,
                "alerts_created": 0,
                "alerts_resolved": 0,
                "critical_alerts": 0,
                "high_alerts": 0,
                "devices_active": 0
            }
        
        # Contar alertas por día con manejo robusto de errores
        try:
            # Obtener alertas y filtrar por días manualmente
            all_alerts = alert_service.get_alerts(limit=2000)
            cutoff_date = datetime.utcnow() - timedelta(days=days)
            # Include alerts created OR resolved within the period
            all_alerts = [a for a in all_alerts if hasattr(a, 'created_at') and (
                a.created_at >= cutoff_date or
                (hasattr(a, 'resolved_at') and a.resolved_at and a.resolved_at >= cutoff_date)
            )]
            for alert in all_alerts:
                try:
                    # Obtener fecha de creación de forma segura
                    if hasattr(alert, 'created_at') and alert.created_at:
                        date_str = alert.created_at.strftime('%Y-%m-%d')
                        if date_str in daily_metrics:
                            daily_metrics[date_str]["alerts_created"] += 1
                            
                            # Contar por severidad
                            try:
                                if hasattr(alert, 'severity'):
                                    severity_value = alert.severity.value if hasattr(alert.severity, 'value') else str(alert.severity)
                                    if severity_value == "CRITICAL":
                                        daily_metrics[date_str]["critical_alerts"] += 1
                                    elif severity_value == "HIGH":
                                        daily_metrics[date_str]["high_alerts"] += 1
                            except Exception:
                                pass
                            
                            # Contar alertas resueltas
                            try:
                                if hasattr(alert, 'resolved') and alert.resolved:
                                    if hasattr(alert, 'resolved_at') and alert.resolved_at:
                                        resolved_date = alert.resolved_at.strftime('%Y-%m-%d')
                                        if resolved_date in daily_metrics:
                                            daily_metrics[resolved_date]["alerts_resolved"] += 1
                            except Exception:
                                pass
                except Exception as e:
                    # Continuar con la siguiente alerta si hay error
                    continue
        except Exception as e:
            # Si falla obtener alertas, continuar con métricas vacías
            pass
        
        # Convertir a lista ordenada
        timeline = sorted(daily_metrics.values(), key=lambda x: x['date'])
        
        return {
            "period_days": days,
            "start_date": start_date.strftime('%Y-%m-%d'),
            "end_date": datetime.utcnow().strftime('%Y-%m-%d'),
            "timeline": timeline
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo timeline", e)


# Funciones auxiliares

def _count_completed_today(rec_service) -> int:
    """Cuenta recomendaciones completadas hoy (medianoche UTC hasta ahora)."""
    try:
        today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        completed = rec_service.get_recommendations(status='completed', limit=500)
        return len([r for r in completed if r.updated_at and r.updated_at >= today_start])
    except Exception:
        return 0


def calculate_security_score(
    total_devices: int,
    devices_with_vulns: int,
    critical_alerts: int,
    high_alerts: int,
    pending_high_priority_recs: int
) -> int:
    """
    Calcula un score de seguridad general (0-100).
    100 = Excelente, 0 = Crítico
    """
    if total_devices == 0:
        return 100
    
    score = 100
    
    # Penalizar por dispositivos con vulnerabilidades
    vuln_ratio = devices_with_vulns / total_devices
    score -= vuln_ratio * 30
    
    # Penalizar por alertas críticas
    score -= min(critical_alerts * 5, 30)
    
    # Penalizar por alertas altas
    score -= min(high_alerts * 2, 20)
    
    # Penalizar por recomendaciones pendientes de alta prioridad
    score -= min(pending_high_priority_recs * 1, 20)
    
    return max(0, int(score))


def get_device_health_status(
    risk_score: float,
    active_alerts: int,
    open_vulns: int
) -> str:
    """
    Determina el estado de salud de un dispositivo.
    """
    if risk_score >= 80 or active_alerts >= 5 or open_vulns >= 3:
        return "CRITICAL"
    elif risk_score >= 60 or active_alerts >= 3 or open_vulns >= 2:
        return "WARNING"
    elif risk_score >= 40 or active_alerts >= 1 or open_vulns >= 1:
        return "ATTENTION"
    else:
        return "HEALTHY"
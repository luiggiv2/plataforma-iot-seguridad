"""
API REST - Gestión de Vulnerabilidades

Endpoints para:
- Listar vulnerabilidades
- Obtener detalles de una CVE
- Buscar vulnerabilidades
- Actualizar desde NVD
- Ver dispositivos afectados
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Path, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta

from app.config import settings
from app.database import get_db, SessionLocal
from app.services.nvd_service import NVDService, effective_severity
from app.services.device_service import DeviceService
from app.services.correlation_service import CorrelationService, normalize_status
from app.models.device_vulnerability import VulnerabilityStatus
from app.utils.error_handling import internal_error, safe_error_payload

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


@router.get("/")
def list_vulnerabilities(
    db: Session = Depends(get_db),
    severity: Optional[str] = Query(None, description="Filtrar por severidad (acepta lista separada por comas): critical, high, medium, low"),
    has_devices: Optional[bool] = Query(None, description="Filtrar vulnerabilidades que afectan dispositivos"),
    days: int = Query(365, ge=1, le=3650, description="Días desde registro en plataforma"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0)
) -> Dict[str, Any]:
    """
    Lista todas las vulnerabilidades con filtros opcionales.
    """
    try:
        from app.models.vulnerability import Vulnerability as VulnModel
        
        # Obtener vulnerabilidades recientes directamente de la base de datos
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        query = db.query(VulnModel).filter(VulnModel.created_at >= cutoff_date)
        vulnerabilities = query.all()
        
        # Normalizar filtro de severidad (lista separada por comas, case-insensitive)
        severity_set = None
        if severity:
            severity_set = {s.strip().lower() for s in severity.split(',') if s.strip()}

        # Aplicar filtros con manejo robusto
        filtered = []
        for v in vulnerabilities:
            try:
                # Filtro por severidad efectiva (derivada de CVSS si falta en NVD)
                if severity_set:
                    vuln_severity = effective_severity(
                        getattr(v, 'severity', None), getattr(v, 'cvss_score', None)
                    )
                    if vuln_severity not in severity_set:
                        continue
                
                # Filtro por dispositivos afectados
                if has_devices is not None:
                    try:
                        devices_count = 0
                        if hasattr(v, 'device_vulnerabilities') and v.device_vulnerabilities is not None:
                            devices_count = len(v.device_vulnerabilities)
                        
                        if has_devices and devices_count == 0:
                            continue
                        if not has_devices and devices_count > 0:
                            continue
                    except Exception:
                        if has_devices:
                            continue
                
                filtered.append(v)
            except Exception:
                continue
        
        vulnerabilities = filtered
        total = len(vulnerabilities)
        
        # Ordenar por CVSS score (mayor a menor) con manejo de errores
        try:
            vulnerabilities.sort(
                key=lambda x: getattr(x, 'cvss_score', 0) if getattr(x, 'cvss_score', None) else 0,
                reverse=True
            )
        except Exception:
            pass
        
        # Aplicar paginación
        vulnerabilities = vulnerabilities[offset:offset + limit]
        
        # Formatear respuesta con manejo de errores
        result = []
        for vuln in vulnerabilities:
            try:
                result.append(format_vulnerability_summary(vuln))
            except Exception as e:
                result.append({
                    "cve_id": getattr(vuln, 'cve_id', 'ERROR'),
                    "severity": "UNKNOWN",
                    "cvss_score": 0.0,
                    "description": safe_error_payload("Error al formatear", e),
                    "published_date": None,
                    "device_vulnerabilities_count": 0,
                    "cwe_ids": []
                })
        
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "vulnerabilities": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error listando vulnerabilidades", e)


@router.get("/critical")
def get_critical_vulnerabilities(
    db: Session = Depends(get_db),
    affecting_devices: bool = Query(True, description="Solo vulnerabilidades que afectan dispositivos"),
    limit: int = Query(10, ge=1, le=100, description="Máximo de resultados (ordenados por CVSS desc)")
) -> List[Dict[str, Any]]:
    """
    Obtiene vulnerabilidades críticas.
    """
    try:
        from app.models.vulnerability import Vulnerability as VulnModel
        
        # Obtener vulnerabilidades críticas directamente de la base de datos
        # Comparar case-insensitive porque la BD puede tener 'critical' o 'CRITICAL'
        vulnerabilities = db.query(VulnModel).filter(
            VulnModel.severity.ilike('critical')
        ).all()
        
        # Filtrar por dispositivos afectados con manejo robusto
        if affecting_devices:
            filtered = []
            for v in vulnerabilities:
                try:
                    devices_count = 0
                    if hasattr(v, 'device_vulnerabilities') and v.device_vulnerabilities is not None:
                        devices_count = len(v.device_vulnerabilities)
                    if devices_count > 0:
                        filtered.append(v)
                except Exception:
                    continue
            vulnerabilities = filtered
        
        # Ordenar por CVSS score con manejo de errores
        try:
            vulnerabilities.sort(
                key=lambda x: getattr(x, 'cvss_score', 0) if getattr(x, 'cvss_score', None) else 0,
                reverse=True
            )
        except Exception:
            pass

        vulnerabilities = vulnerabilities[:limit]

        result = []
        for vuln in vulnerabilities:
            try:
                result.append(format_vulnerability_detail(vuln))
            except Exception as e:
                _err_txt = safe_error_payload("formateando vulnerabilidad", e)
                result.append({
                    "cve_id": getattr(vuln, 'cve_id', 'ERROR'),
                    "severity": "CRITICAL",
                    "cvss_score": 0.0,
                    # Fase 8B.2R: una sola excepcion -> un solo identificador,
                    # registrado una vez y reutilizado en ambos campos.
                    "description": _err_txt,
                    "error": _err_txt
                })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo vulnerabilidades críticas", e)


@router.get("/statistics")
def get_vulnerability_statistics(
    db: Session = Depends(get_db),
    days: int = Query(30, ge=1, le=365)
) -> Dict[str, Any]:
    """
    Obtiene estadísticas de vulnerabilidades.
    """
    try:
        nvd_service = NVDService(db)
        device_service = DeviceService(db)
        
        # Obtener vulnerabilidades recientes
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        vulnerabilities = nvd_service.get_vulnerabilities_since(cutoff_date)
        
        # Contar por severidad (case-insensitive)
        by_severity = {
            'critical': len([v for v in vulnerabilities if (v.severity or '').lower() == 'critical']),
            'high': len([v for v in vulnerabilities if (v.severity or '').lower() == 'high']),
            'medium': len([v for v in vulnerabilities if (v.severity or '').lower() == 'medium']),
            'low': len([v for v in vulnerabilities if (v.severity or '').lower() == 'low'])
        }
        
        # Dispositivos afectados
        devices_with_vulns = device_service.get_devices_with_vulnerabilities()
        
        # Vulnerabilidades que afectan dispositivos
        affecting_devices = len([v for v in vulnerabilities if len(v.device_vulnerabilities) > 0])
        
        return {
            "period_days": days,
            "total_vulnerabilities": len(vulnerabilities),
            "by_severity": by_severity,
            "affecting_devices": affecting_devices,
            "devices_affected": len(devices_with_vulns),
            "average_cvss": sum(v.cvss_score for v in vulnerabilities if v.cvss_score) / len(vulnerabilities) 
                           if vulnerabilities else 0
        }
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo estadísticas", e)


@router.get("/exposure-analysis")
def get_exposure_analysis(
    db: Session = Depends(get_db),
    days: int = Query(365, ge=1, le=1825, description="Período de análisis en días")
) -> Dict[str, Any]:
    """
    Análisis de línea base de exposición: distribución por severidad,
    estadísticas CVSS, top CWEs, dispositivos más expuestos.
    """
    try:
        nvd_service = NVDService(db)
        return nvd_service.get_exposure_analysis(days=days)
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error en análisis de exposición", e)


@router.get("/timeline")
def get_vulnerability_timeline(
    db: Session = Depends(get_db),
    days: int = Query(365, ge=1, le=1825, description="Período de análisis en días"),
    interval: str = Query("month", description="Intervalo de agrupación")
) -> List[Dict[str, Any]]:
    """
    Timeline de publicación de CVEs agrupado por mes con conteo por severidad.
    """
    try:
        nvd_service = NVDService(db)
        return nvd_service.get_vulnerability_timeline(days=days, interval=interval)
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error en timeline", e)


@router.get("/cvss-distribution")
def get_cvss_distribution(
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Histograma de distribución de scores CVSS en rangos de 0-1, 1-2, ..., 9-10.
    """
    try:
        nvd_service = NVDService(db)
        return nvd_service.get_cvss_distribution()
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error en distribución CVSS", e)


@router.get("/{cve_id}")
def get_vulnerability_details(
    cve_id: str = Path(..., description="ID de la CVE (ej: CVE-2024-1234)"),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    Obtiene los detalles completos de una vulnerabilidad específica.
    """
    try:
        nvd_service = NVDService(db)
        
        vulnerability = nvd_service.get_vulnerability_by_cve(cve_id)
        if not vulnerability:
            raise HTTPException(status_code=404, detail=f"Vulnerabilidad {cve_id} no encontrada")
        
        return format_vulnerability_detail(vulnerability)
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo vulnerabilidad", e)


@router.get("/{cve_id}/devices")
def get_device_vulnerabilities(
    cve_id: str = Path(..., description="ID de la CVE"),
    db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    """
    Obtiene los dispositivos afectados por una vulnerabilidad.
    """
    try:
        nvd_service = NVDService(db)
        
        vulnerability = nvd_service.get_vulnerability_by_cve(cve_id)
        if not vulnerability:
            raise HTTPException(status_code=404, detail=f"Vulnerabilidad {cve_id} no encontrada")
        
        result = []
        for dv in vulnerability.device_vulnerabilities:
            device = dv.device
            result.append({
                "device_id": device.id,
                "hostname": device.hostname,
                "ip_address": device.ip_address,
                "device_type": device.device_type,
                "manufacturer": device.manufacturer,
                "model": device.model,
                "status": dv.status,
                "detected_at": dv.detected_at.isoformat() if dv.detected_at else None,
                "resolved_at": dv.resolved_at.isoformat() if dv.resolved_at else None,
                "notes": dv.notes
            })
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error obteniendo dispositivos afectados", e)


@router.post("/sync")
def sync_vulnerabilities(
    background_tasks: BackgroundTasks,
    days: int = Query(7, ge=1, le=30, description="Días de historial a sincronizar")
) -> Dict[str, Any]:
    """
    Sincroniza vulnerabilidades desde la API de NVD.
    Ejecuta en segundo plano para no bloquear la respuesta.
    La tarea abre su propia sesión de BD (la del request se cierra antes
    de que la tarea corra).
    """
    background_tasks.add_task(sync_vulnerabilities_task, days)

    return {
        "message": f"Sincronización iniciada para los últimos {days} días",
        "status": "in_progress"
    }


@router.post("/correlate")
def correlate_devices_vulnerabilities(
    background_tasks: BackgroundTasks,
) -> Dict[str, Any]:
    """
    Ejecuta correlación entre dispositivos y vulnerabilidades.
    La tarea abre su propia sesión de BD.
    """
    background_tasks.add_task(correlate_task)

    return {
        "message": "Correlación iniciada",
        "status": "in_progress"
    }


@router.get("/search/{keyword}")
def search_vulnerabilities(
    keyword: str = Path(..., description="Palabra clave para buscar"),
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200)
) -> List[Dict[str, Any]]:
    """
    Busca vulnerabilidades por palabra clave en descripción o CWE.
    """
    try:
        nvd_service = NVDService(db)
        
        # Buscar en descripción
        vulnerabilities = nvd_service.search_vulnerabilities(keyword)
        
        # Limitar resultados
        vulnerabilities = vulnerabilities[:limit]
        
        result = []
        for vuln in vulnerabilities:
            result.append(format_vulnerability_summary(vuln))
        
        return result
        
    except HTTPException:
        raise
    except Exception as e:
        raise internal_error("Error buscando vulnerabilidades", e)


# Funciones auxiliares

def _overall_status(device_vulnerabilities) -> str:
    """Estado agregado de una CVE a partir de sus vínculos con dispositivos.

    Fase 9B.5S. Los estados se **normalizan antes de compararlos**: la columna
    contiene tanto los valores en minúscula del enum vigente como los valores
    históricos en MAYÚSCULAS, y la comparación anterior —contra literales en
    mayúsculas— nunca casaba con lo que escribe el servicio, de modo que
    `PATCHED` y `MITIGATED` eran inalcanzables.

    El contrato público **no cambia**: sigue devolviendo `PATCHED`, `MITIGATED`
    u `OPEN` en mayúsculas.
    """
    estados = [normalize_status(dv.status) for dv in device_vulnerabilities]
    if not estados:
        return "OPEN"
    if all(e in (VulnerabilityStatus.RESOLVED.value, VulnerabilityStatus.ACCEPTED_RISK.value) for e in estados):
        return "PATCHED"
    if any(e == VulnerabilityStatus.IN_PROGRESS.value for e in estados):
        return "MITIGATED"
    return "OPEN"


def format_vulnerability_summary(vuln) -> Dict[str, Any]:
    """Formatea una vulnerabilidad para respuesta resumida."""
    try:
        # Intentar obtener el conteo de dispositivos afectados y estado
        device_vulnerabilities_count = 0
        overall_status = "OPEN"
        try:
            if hasattr(vuln, 'device_vulnerabilities') and vuln.device_vulnerabilities is not None:
                device_vulnerabilities_count = len(vuln.device_vulnerabilities)
                if device_vulnerabilities_count > 0:
                    overall_status = _overall_status(vuln.device_vulnerabilities)
        except Exception:
            device_vulnerabilities_count = 0
        
        # Formatear descripción
        description = ""
        try:
            if vuln.description:
                description = vuln.description[:200] + "..." if len(vuln.description) > 200 else vuln.description
        except Exception:
            description = "Sin descripción disponible"
        
        # Formatear CWE IDs
        cwe_ids = []
        try:
            if vuln.cwe_ids and isinstance(vuln.cwe_ids, list):
                cwe_ids = vuln.cwe_ids[:3]
        except Exception:
            cwe_ids = []
        
        # Obtener IDs de dispositivos afectados
        affected_devices = []
        try:
            if hasattr(vuln, 'device_vulnerabilities') and vuln.device_vulnerabilities is not None:
                affected_devices = [dv.device_id for dv in vuln.device_vulnerabilities]
        except Exception:
            affected_devices = []

        return {
            "cve_id": vuln.cve_id if hasattr(vuln, 'cve_id') else "N/A",
            "severity": effective_severity(
                getattr(vuln, 'severity', None), getattr(vuln, 'cvss_score', None)
            ).upper(),
            "cvss_score": vuln.cvss_score if hasattr(vuln, 'cvss_score') else 0.0,
            "description": description,
            "published_date": vuln.published_date.isoformat() if hasattr(vuln, 'published_date') and vuln.published_date else None,
            "device_vulnerabilities_count": device_vulnerabilities_count,
            "affected_devices": affected_devices,
            "affected_devices_count": device_vulnerabilities_count,
            "status": overall_status,
            "cwe_ids": cwe_ids
        }
    except Exception as e:
        # Fallback en caso de error crítico
        return {
            "cve_id": getattr(vuln, 'cve_id', 'ERROR'),
            "severity": "UNKNOWN",
            "cvss_score": 0.0,
            "description": safe_error_payload("Error al formatear vulnerabilidad", e),
            "published_date": None,
            "device_vulnerabilities_count": 0,
            "cwe_ids": []
        }


def format_vulnerability_detail(vuln) -> Dict[str, Any]:
    """Formatea una vulnerabilidad con todos los detalles."""
    try:
        # Intentar obtener el conteo de dispositivos afectados
        device_vulnerabilities_count = 0
        try:
            if hasattr(vuln, 'device_vulnerabilities') and vuln.device_vulnerabilities is not None:
                device_vulnerabilities_count = len(vuln.device_vulnerabilities)
        except Exception:
            device_vulnerabilities_count = 0
        
        # Formatear referencias
        references = []
        try:
            if vuln.references and isinstance(vuln.references, list):
                references = vuln.references
        except Exception:
            references = []
        
        # Formatear productos afectados
        affected_products = []
        try:
            if vuln.affected_products and isinstance(vuln.affected_products, list):
                affected_products = vuln.affected_products
        except Exception:
            affected_products = []
        
        # Formatear CWE IDs
        cwe_ids = []
        try:
            if vuln.cwe_ids and isinstance(vuln.cwe_ids, list):
                cwe_ids = vuln.cwe_ids
        except Exception:
            cwe_ids = []
        
        # Obtener IDs de dispositivos afectados y compute overall status
        affected_devices = []
        overall_status = "OPEN"
        try:
            if hasattr(vuln, 'device_vulnerabilities') and vuln.device_vulnerabilities is not None:
                affected_devices = [dv.device_id for dv in vuln.device_vulnerabilities]
                if device_vulnerabilities_count > 0:
                    overall_status = _overall_status(vuln.device_vulnerabilities)
        except Exception:
            affected_devices = []

        # Normalize references to strings (URLs)
        ref_urls = []
        for ref in references:
            if isinstance(ref, dict):
                ref_urls.append(ref.get('url', str(ref)))
            else:
                ref_urls.append(str(ref))

        return {
            "cve_id": vuln.cve_id if hasattr(vuln, 'cve_id') else "N/A",
            "severity": effective_severity(
                getattr(vuln, 'severity', None), getattr(vuln, 'cvss_score', None)
            ).upper(),
            "cvss_score": vuln.cvss_score if hasattr(vuln, 'cvss_score') else 0.0,
            "cvss_vector": vuln.cvss_vector if hasattr(vuln, 'cvss_vector') else None,
            "description": vuln.description if hasattr(vuln, 'description') else "Sin descripción",
            "published_date": vuln.published_date.isoformat() if hasattr(vuln, 'published_date') and vuln.published_date else None,
            "last_modified": vuln.last_modified_date.isoformat() if hasattr(vuln, 'last_modified_date') and vuln.last_modified_date else None,
            "cwe_ids": cwe_ids,
            "references": ref_urls,
            "affected_products": affected_products,
            "affected_devices": affected_devices,
            "affected_devices_count": device_vulnerabilities_count,
            "device_vulnerabilities_count": device_vulnerabilities_count,
            "status": overall_status,
            "created_at": vuln.created_at.isoformat() if hasattr(vuln, 'created_at') else None,
            "updated_at": vuln.updated_at.isoformat() if hasattr(vuln, 'updated_at') else None
        }
    except Exception as e:
        # Fallback en caso de error crítico
        return {
            "cve_id": getattr(vuln, 'cve_id', 'ERROR'),
            "severity": "UNKNOWN",
            "cvss_score": 0.0,
            "cvss_vector": None,
            "description": safe_error_payload("Error al formatear vulnerabilidad", e),
            "published_date": None,
            "last_modified": None,
            "cwe_ids": [],
            "references": [],
            "affected_products": [],
            "device_vulnerabilities_count": 0,
            "created_at": None,
            "updated_at": None
        }


def sync_vulnerabilities_task(days: int):
    """
    Tarea en segundo plano para sincronizar vulnerabilidades.

    Es `def` (no async): Starlette la ejecuta en el threadpool, así el
    rate-limit de NVD (time.sleep) no bloquea el event loop. Abre su propia
    sesión porque la del request ya está cerrada cuando esta tarea corre.
    """
    db = SessionLocal()
    try:
        nvd_service = NVDService(db, api_key=settings.nvd_api_key)
        count = nvd_service.sync_recent_cves(days=days)
        db.commit()
        logger.info(f"Sincronización completada: {count} vulnerabilidades actualizadas")
    except Exception as e:
        db.rollback()
        logger.error(f"Error en sincronización NVD: {e}", exc_info=True)
    finally:
        db.close()


def correlate_task():
    """
    Tarea en segundo plano para correlacionar dispositivos y vulnerabilidades.

    Sesión propia + commit explícito (misma razón que sync_vulnerabilities_task).
    """
    db = SessionLocal()
    try:
        correlation_service = CorrelationService(db)
        result = correlation_service.correlate_all_devices(create_alerts=True)
        db.commit()
        logger.info(f"Correlación completada: {result}")
    except Exception as e:
        db.rollback()
        logger.error(f"Error en correlación: {e}", exc_info=True)
    finally:
        db.close()
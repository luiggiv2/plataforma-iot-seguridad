"""
Servicio de integración con la API de NVD (National Vulnerability Database) del NIST

Este módulo proporciona funcionalidades para:
- Consultar vulnerabilidades (CVEs) desde la API pública de NVD
- Filtrar CVEs relacionadas con dispositivos IoT
- Almacenar y actualizar vulnerabilidades en la base de datos
- Sincronizar cambios periódicamente
"""
import requests
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func, extract

from app.models.vulnerability import Vulnerability
from app.utils.logger import get_logger

logger = get_logger(__name__)

VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def effective_severity(severity: Optional[str], cvss_score: Optional[float]) -> str:
    """
    Normaliza la severidad de una CVE (case-insensitive) y, si falta o es
    inválida, la deriva del score CVSS según las bandas oficiales de CVSS v3
    (>=9.0 critical, >=7.0 high, >=4.0 medium, >0 low).

    La BD contiene severidades en mayúsculas y minúsculas mezcladas (datos
    históricos vs parser actual), y NVD a veces no reporta baseSeverity.
    """
    sev = (severity or "").lower()
    if sev in VALID_SEVERITIES:
        return sev
    score = cvss_score or 0
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


class NVDService:
    """
    Servicio para interactuar con la API de NVD del NIST
    
    API Documentation: https://nvd.nist.gov/developers/vulnerabilities
    """
    
    # URLs de la API de NVD 2.0
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    HISTORY_URL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
    
    # Rate limiting: 5 requests per 30 seconds (sin API key)
    # Con API key: 50 requests per 30 seconds
    RATE_LIMIT_DELAY = 6  # segundos entre requests (sin API key)
    
    # Keywords relacionados con IoT para filtrar CVEs relevantes
    IOT_KEYWORDS = [
        "iot", "internet of things", "smart device", "smart home",
        "camera", "ip camera", "webcam", "surveillance",
        "sensor", "smart sensor", "temperature sensor",
        "router", "gateway", "access point", "wifi",
        "smart tv", "smart speaker", "alexa", "google home",
        "thermostat", "smart thermostat", "nest",
        "smart lock", "door lock", "security system",
        "smart plug", "smart switch", "smart bulb",
        "wearable", "fitness tracker", "smartwatch",
        "drone", "uav", "unmanned aerial vehicle",
        "industrial iot", "iiot", "scada", "plc",
        "embedded", "firmware", "microcontroller"
    ]
    
    def __init__(self, db_session: Optional[Session] = None, api_key: Optional[str] = None):
        """
        Inicializa el servicio de NVD

        Args:
            db_session: Sesión de base de datos SQLAlchemy
            api_key: API key de NVD (opcional, aumenta rate limit)
        """
        if api_key == "your_nvd_api_key_here":
            api_key = None   # el texto de ejemplo de versiones anteriores del .env.example
        self.api_key = api_key
        self.db_session = db_session
        self.headers = {}
        
        if api_key:
            self.headers["apiKey"] = api_key
            self.rate_limit_delay = 0.6  # 50 requests per 30 seconds
        else:
            self.rate_limit_delay = self.RATE_LIMIT_DELAY
            
        self.last_request_time = 0
        logger.info(f"NVDService inicializado (API Key: {'Sí' if api_key else 'No'})")
    
    def _wait_for_rate_limit(self):
        """Espera el tiempo necesario para respetar el rate limit"""
        elapsed = time.time() - self.last_request_time
        if elapsed < self.rate_limit_delay:
            wait_time = self.rate_limit_delay - elapsed
            logger.debug(f"Esperando {wait_time:.2f}s por rate limit")
            time.sleep(wait_time)
        self.last_request_time = time.time()
    
    def _drop_invalid_api_key(self):
        """
        Desactiva la API key para esta instancia y baja el rate limit al
        nivel sin key (5 requests / 30s).
        """
        self.api_key = None
        self.headers.pop("apiKey", None)
        self.rate_limit_delay = self.RATE_LIMIT_DELAY

    def _make_request(self, url: str, params: Dict) -> Optional[Dict]:
        """
        Realiza una petición HTTP a la API de NVD

        Nota: NVD responde 404 (no 401/403) cuando la API key es inválida.
        Si eso ocurre, se reintenta sin key y se descarta la key para el
        resto de la sesión, con rate limit reducido.

        Args:
            url: URL del endpoint
            params: Parámetros de la petición

        Returns:
            Respuesta JSON o None si hay error
        """
        self._wait_for_rate_limit()

        try:
            logger.debug(f"Request a NVD: {url} con params: {params}")
            response = requests.get(url, params=params, headers=self.headers, timeout=30)

            if response.status_code == 404 and self.api_key:
                # Posible API key inválida: reintentar sin key
                retry = requests.get(url, params=params, timeout=30)
                if retry.ok:
                    logger.warning(
                        "NVD API key inválida o expirada (NVD devuelve 404 con key inválida). "
                        "Continuando SIN key con rate limit reducido. "
                        "Renovar en https://nvd.nist.gov/developers/request-an-api-key "
                        "y actualizar NVD_API_KEY en backend/.env"
                    )
                    self._drop_invalid_api_key()
                    return retry.json()

            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"Error en request a NVD: {e}")
            return None
    
    def search_cves(
        self,
        keyword: Optional[str] = None,
        cve_id: Optional[str] = None,
        pub_start_date: Optional[datetime] = None,
        pub_end_date: Optional[datetime] = None,
        last_mod_start_date: Optional[datetime] = None,
        last_mod_end_date: Optional[datetime] = None,
        cvss_v3_severity: Optional[str] = None,
        results_per_page: int = 100,
        start_index: int = 0
    ) -> Optional[Dict]:
        """
        Busca CVEs en la API de NVD
        
        Args:
            keyword: Palabra clave para buscar en descripción
            cve_id: ID específico de CVE (ej: CVE-2021-12345)
            pub_start_date: Fecha inicio de publicación
            pub_end_date: Fecha fin de publicación
            last_mod_start_date: Fecha inicio de última modificación
            last_mod_end_date: Fecha fin de última modificación
            cvss_v3_severity: Severidad CVSS v3 (LOW, MEDIUM, HIGH, CRITICAL)
            results_per_page: Resultados por página (max 2000)
            start_index: Índice de inicio para paginación
            
        Returns:
            Respuesta JSON con CVEs o None si hay error
        """
        params = {
            "resultsPerPage": min(results_per_page, 2000),
            "startIndex": start_index
        }
        
        if keyword:
            params["keywordSearch"] = keyword
        if cve_id:
            params["cveId"] = cve_id
        if pub_start_date:
            params["pubStartDate"] = pub_start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        if pub_end_date:
            params["pubEndDate"] = pub_end_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        if last_mod_start_date:
            params["lastModStartDate"] = last_mod_start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        if last_mod_end_date:
            params["lastModEndDate"] = last_mod_end_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        if cvss_v3_severity:
            params["cvssV3Severity"] = cvss_v3_severity.upper()
        
        return self._make_request(self.BASE_URL, params)
    
    def get_cve_by_id(self, cve_id: str) -> Optional[Dict]:
        """
        Obtiene un CVE específico por su ID
        
        Args:
            cve_id: ID del CVE (ej: CVE-2021-12345)
            
        Returns:
            Datos del CVE o None si no existe
        """
        result = self.search_cves(cve_id=cve_id)
        if result and result.get("vulnerabilities"):
            return result["vulnerabilities"][0]
        return None
    
    def search_iot_cves(
        self,
        days_back: int = 30,
        severity: Optional[str] = None,
        max_results: int = 500
    ) -> List[Dict]:
        """
        Busca CVEs relacionados con IoT en los últimos N días
        
        Args:
            days_back: Días hacia atrás para buscar
            severity: Filtrar por severidad (LOW, MEDIUM, HIGH, CRITICAL)
            max_results: Máximo de resultados a retornar
            
        Returns:
            Lista de CVEs relacionados con IoT
        """
        logger.info(f"Buscando CVEs IoT de los últimos {days_back} días")
        
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days_back)
        
        all_iot_cves = []
        
        # Buscar por cada keyword de IoT
        for keyword in self.IOT_KEYWORDS[:10]:  # Limitar a 10 keywords para no exceder rate limit
            logger.debug(f"Buscando CVEs con keyword: {keyword}")
            
            result = self.search_cves(
                keyword=keyword,
                pub_start_date=start_date,
                pub_end_date=end_date,
                cvss_v3_severity=severity,
                results_per_page=100
            )
            
            if result and result.get("vulnerabilities"):
                cves = result["vulnerabilities"]
                logger.info(f"Encontrados {len(cves)} CVEs para keyword '{keyword}'")
                all_iot_cves.extend(cves)
            
            # Detener si alcanzamos el máximo
            if len(all_iot_cves) >= max_results:
                break
        
        # Eliminar duplicados por CVE ID
        unique_cves = {}
        for cve in all_iot_cves:
            cve_id = cve.get("cve", {}).get("id")
            if cve_id and cve_id not in unique_cves:
                unique_cves[cve_id] = cve
        
        result_list = list(unique_cves.values())[:max_results]
        logger.info(f"Total de CVEs IoT únicos encontrados: {len(result_list)}")
        
        return result_list
    
    def parse_cve_data(self, cve_data: Dict) -> Dict:
        """
        Parsea los datos de un CVE desde el formato de NVD al formato de nuestra BD
        
        Args:
            cve_data: Datos del CVE desde la API de NVD
            
        Returns:
            Diccionario con datos parseados
        """
        cve = cve_data.get("cve", {})
        cve_id = cve.get("id", "")
        
        # Descripción
        descriptions = cve.get("descriptions", [])
        description = next(
            (d.get("value") for d in descriptions if d.get("lang") == "en"),
            descriptions[0].get("value") if descriptions else ""
        )
        
        # Métricas CVSS — preferir v3.1 > v3.0 > v2.0
        metrics = cve.get("metrics", {})
        cvss_v3 = None
        if metrics.get("cvssMetricV31"):
            cvss_v3 = metrics["cvssMetricV31"][0]
        elif metrics.get("cvssMetricV30"):
            cvss_v3 = metrics["cvssMetricV30"][0]
        cvss_v2 = metrics["cvssMetricV2"][0] if metrics.get("cvssMetricV2") else {}

        if cvss_v3:
            cvss_data = cvss_v3.get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", 0.0)
            cvss_vector = cvss_data.get("vectorString", "")
            severity = cvss_v3.get("baseSeverity") or cvss_data.get("baseSeverity", "UNKNOWN")
        elif cvss_v2:
            cvss_data = cvss_v2.get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", 0.0)
            cvss_vector = cvss_data.get("vectorString", "")
            severity = cvss_v2.get("baseSeverity") or cvss_data.get("baseSeverity", "UNKNOWN")
        else:
            cvss_score = 0.0
            cvss_vector = ""
            severity = "UNKNOWN"
        
        # Fechas
        published = cve.get("published", "")
        last_modified = cve.get("lastModified", "")
        
        published_date = datetime.fromisoformat(published.replace("Z", "+00:00")) if published else None
        last_modified_date = datetime.fromisoformat(last_modified.replace("Z", "+00:00")) if last_modified else None
        
        # Productos afectados
        configurations = cve.get("configurations", [])
        affected_products = []
        
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe_match in node.get("cpeMatch", []):
                    if cpe_match.get("vulnerable"):
                        criteria = cpe_match.get("criteria", "")
                        affected_products.append({
                            "cpe": criteria,
                            "version_start": cpe_match.get("versionStartIncluding"),
                            "version_end": cpe_match.get("versionEndExcluding"),
                            "version_start_excl": cpe_match.get("versionStartExcluding"),
                            "version_end_incl": cpe_match.get("versionEndIncluding")
                        })
        
        # Referencias
        references = []
        for ref in cve.get("references", []):
            references.append({
                "url": ref.get("url"),
                "source": ref.get("source"),
                "tags": ref.get("tags", [])
            })
        
        # CWE IDs
        weaknesses = cve.get("weaknesses", [])
        cwe_ids = []
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                cwe_id = desc.get("value", "")
                if cwe_id.startswith("CWE-"):
                    cwe_ids.append(cwe_id)
        
        return {
            "cve_id": cve_id,
            "description": description,
            "severity": severity.lower() if severity else "unknown",
            "cvss_score": float(cvss_score) if cvss_score else 0.0,
            "cvss_vector": cvss_vector,
            "published_date": published_date,
            "last_modified_date": last_modified_date,
            "affected_products": affected_products,
            "references": references,
            "cwe_ids": cwe_ids
        }
    
    def save_cve_to_db(self, cve_data: Dict) -> Optional[Vulnerability]:
        """
        Guarda o actualiza un CVE en la base de datos
        
        Args:
            cve_data: Datos parseados del CVE
            
        Returns:
            Objeto Vulnerability creado/actualizado o None si hay error
        """
        if not self.db_session:
            logger.error("No hay sesión de BD disponible")
            return None
        
        try:
            # Buscar si ya existe
            existing = self.db_session.query(Vulnerability).filter(
                Vulnerability.cve_id == cve_data["cve_id"]
            ).first()
            
            if existing:
                # Actualizar solo si hay cambios
                if existing.last_modified_date != cve_data["last_modified_date"]:
                    logger.info(f"Actualizando CVE existente: {cve_data['cve_id']}")
                    for key, value in cve_data.items():
                        if key != "cve_id":
                            setattr(existing, key, value)
                    self.db_session.commit()
                    return existing
                else:
                    logger.debug(f"CVE sin cambios: {cve_data['cve_id']}")
                    return existing
            else:
                # Crear nuevo
                logger.info(f"Creando nuevo CVE: {cve_data['cve_id']}")
                vulnerability = Vulnerability(**cve_data)
                self.db_session.add(vulnerability)
                self.db_session.commit()
                return vulnerability
                
        except Exception as e:
            logger.error(f"Error guardando CVE {cve_data.get('cve_id')}: {e}")
            self.db_session.rollback()
            return None
    
    def sync_iot_vulnerabilities(
        self,
        days_back: int = 30,
        severity: Optional[str] = None,
        max_results: int = 500
    ) -> Tuple[int, int]:
        """
        Sincroniza vulnerabilidades IoT desde NVD a la base de datos
        
        Args:
            days_back: Días hacia atrás para buscar
            severity: Filtrar por severidad
            max_results: Máximo de CVEs a procesar
            
        Returns:
            Tupla (nuevos, actualizados)
        """
        if not self.db_session:
            logger.error("No hay sesión de BD disponible")
            return (0, 0)
        
        logger.info(f"Iniciando sincronización de vulnerabilidades IoT")
        
        # Buscar CVEs
        cves = self.search_iot_cves(
            days_back=days_back,
            severity=severity,
            max_results=max_results
        )
        
        nuevos = 0
        actualizados = 0
        
        for cve_raw in cves:
            try:
                # Parsear datos
                cve_data = self.parse_cve_data(cve_raw)
                
                # Verificar si existe
                existing = self.db_session.query(Vulnerability).filter(
                    Vulnerability.cve_id == cve_data["cve_id"]
                ).first()
                
                if existing:
                    if existing.last_modified_date != cve_data["last_modified_date"]:
                        actualizados += 1
                else:
                    nuevos += 1
                
                # Guardar
                self.save_cve_to_db(cve_data)
                
            except Exception as e:
                logger.error(f"Error procesando CVE: {e}")
                continue
        
        logger.info(f"Sincronización completada: {nuevos} nuevos, {actualizados} actualizados")
        return (nuevos, actualizados)
    
    def get_vulnerability_stats(self) -> Dict:
        """
        Obtiene estadísticas de vulnerabilidades en la BD
        
        Returns:
            Diccionario con estadísticas
        """
        if not self.db_session:
            return {}
        
        total = self.db_session.query(Vulnerability).count()
        
        critical = self.db_session.query(Vulnerability).filter(
            Vulnerability.severity.ilike("critical")
        ).count()

        high = self.db_session.query(Vulnerability).filter(
            Vulnerability.severity.ilike("high")
        ).count()

        medium = self.db_session.query(Vulnerability).filter(
            Vulnerability.severity.ilike("medium")
        ).count()

        low = self.db_session.query(Vulnerability).filter(
            Vulnerability.severity.ilike("low")
        ).count()
        
        return {
            "total": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low
        }

    def get_vulnerability_by_cve(self, cve_id: str) -> Optional[Vulnerability]:
        """
        Obtiene una vulnerabilidad de la BD local por su CVE ID.

        Args:
            cve_id: ID del CVE (ej: CVE-2024-1234)

        Returns:
            Objeto Vulnerability o None
        """
        if not self.db_session:
            return None
        return self.db_session.query(Vulnerability).filter(
            Vulnerability.cve_id == cve_id
        ).first()

    def get_vulnerabilities_since(self, cutoff_date: datetime) -> List[Vulnerability]:
        """
        Obtiene vulnerabilidades publicadas desde una fecha.

        Args:
            cutoff_date: Fecha de corte

        Returns:
            Lista de vulnerabilidades
        """
        if not self.db_session:
            return []
        return self.db_session.query(Vulnerability).filter(
            Vulnerability.published_date >= cutoff_date
        ).order_by(Vulnerability.published_date.desc()).all()

    def search_vulnerabilities(self, keyword: str) -> List[Vulnerability]:
        """
        Busca vulnerabilidades en la BD local por palabra clave en descripción o CVE ID.

        Args:
            keyword: Palabra clave

        Returns:
            Lista de vulnerabilidades que coinciden
        """
        if not self.db_session:
            return []
        pattern = f"%{keyword}%"
        return self.db_session.query(Vulnerability).filter(
            or_(
                Vulnerability.description.ilike(pattern),
                Vulnerability.cve_id.ilike(pattern)
            )
        ).order_by(Vulnerability.cvss_score.desc()).all()

    def sync_recent_cves(self, days: int = 7) -> int:
        """
        Sincroniza CVEs recientes desde NVD. Wrapper de sync_iot_vulnerabilities.

        Args:
            days: Días hacia atrás para sincronizar

        Returns:
            Total de CVEs procesados (nuevos + actualizados)
        """
        nuevos, actualizados = self.sync_iot_vulnerabilities(days_back=days)
        return nuevos + actualizados

    def get_exposure_analysis(self, days: int = 365) -> Dict:
        """
        Calcula métricas de línea base de exposición para vulnerabilidades IoT.

        Filtra por created_at (fecha de registro en la plataforma), igual que
        el listado, para que las tarjetas y la tabla cuadren: una CVE antigua
        (p. ej. Hikvision 2017) registrada hoy cuenta en la exposición actual.

        Args:
            days: Período de análisis en días

        Returns:
            Diccionario con distribución por severidad, estadísticas CVSS,
            top CWEs, y dispositivos más expuestos.
        """
        if not self.db_session:
            return {}

        cutoff_date = datetime.utcnow() - timedelta(days=days)
        vulns = self.db_session.query(Vulnerability).filter(
            Vulnerability.created_at >= cutoff_date
        ).all()

        total = len(vulns)

        # Distribución por severidad (normalizada; deriva de CVSS si falta).
        # "unknown" = sin severidad NI score CVSS en NVD (inclasificable).
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        for v in vulns:
            sev = effective_severity(v.severity, v.cvss_score)
            if sev in severity_counts:
                severity_counts[sev] += 1

        severity_distribution = {}
        for sev, count in severity_counts.items():
            severity_distribution[sev] = {
                "count": count,
                "percentage": round(count / total * 100, 1) if total > 0 else 0.0,
            }

        # Estadísticas CVSS
        scores = [v.cvss_score for v in vulns if v.cvss_score is not None and v.cvss_score > 0]
        scores.sort()
        if scores:
            cvss_avg = round(sum(scores) / len(scores), 2)
            mid = len(scores) // 2
            cvss_median = round(
                scores[mid] if len(scores) % 2 != 0 else (scores[mid - 1] + scores[mid]) / 2, 2
            )
            cvss_max = round(max(scores), 2)
        else:
            cvss_avg = 0.0
            cvss_median = 0.0
            cvss_max = 0.0

        # Top 10 CWEs
        cwe_counter: Counter = Counter()
        for v in vulns:
            if v.cwe_ids and isinstance(v.cwe_ids, list):
                for cwe in v.cwe_ids:
                    if cwe and cwe.startswith("CWE-"):
                        cwe_counter[cwe] += 1
        top_cwes = [{"cwe_id": cwe, "count": cnt} for cwe, cnt in cwe_counter.most_common(10)]

        # Vulnerabilidades que afectan vs no afectan dispositivos
        affecting = 0
        not_affecting = 0
        for v in vulns:
            try:
                if v.device_vulnerabilities and len(v.device_vulnerabilities) > 0:
                    affecting += 1
                else:
                    not_affecting += 1
            except Exception:
                not_affecting += 1

        # Dispositivos con mayor exposición (top 10)
        from app.models.device_vulnerability import DeviceVulnerability
        from app.models.device import Device

        device_exposure = (
            self.db_session.query(
                Device.id,
                Device.hostname,
                Device.ip_address,
                Device.device_type,
                func.count(DeviceVulnerability.id).label("vuln_count"),
            )
            .join(DeviceVulnerability, Device.id == DeviceVulnerability.device_id)
            .join(Vulnerability, DeviceVulnerability.vulnerability_id == Vulnerability.id)
            .filter(Vulnerability.created_at >= cutoff_date)
            .group_by(Device.id, Device.hostname, Device.ip_address, Device.device_type)
            .order_by(func.count(DeviceVulnerability.id).desc())
            .limit(10)
            .all()
        )

        # Dispositivos únicos afectados (la tarjeta "Dispositivos Afectados"
        # cuenta dispositivos, no CVEs — affecting_devices cuenta CVEs)
        affected_devices_count = (
            self.db_session.query(func.count(func.distinct(DeviceVulnerability.device_id)))
            .join(Vulnerability, DeviceVulnerability.vulnerability_id == Vulnerability.id)
            .filter(Vulnerability.created_at >= cutoff_date)
            .scalar() or 0
        )

        top_devices = [
            {
                "device_id": row.id,
                "hostname": row.hostname,
                "ip_address": row.ip_address,
                "device_type": row.device_type,
                "vulnerability_count": row.vuln_count,
            }
            for row in device_exposure
        ]

        return {
            "period_days": days,
            "total_vulnerabilities": total,
            "severity_distribution": severity_distribution,
            "cvss_stats": {
                "average": cvss_avg,
                "median": cvss_median,
                "max": cvss_max,
            },
            "top_cwes": top_cwes,
            "affecting_devices": affecting,
            "not_affecting_devices": not_affecting,
            "affected_devices_count": affected_devices_count,
            "top_exposed_devices": top_devices,
        }

    def get_vulnerability_timeline(self, days: int = 365, interval: str = "month") -> List[Dict]:
        """
        Analiza la tendencia temporal de publicación de CVEs IoT.

        Args:
            days: Período de análisis en días
            interval: Intervalo de agrupación ("month")

        Returns:
            Lista de diccionarios con conteos por severidad por periodo.
        """
        if not self.db_session:
            return []

        cutoff_date = datetime.utcnow() - timedelta(days=days)
        vulns = self.db_session.query(Vulnerability).filter(
            Vulnerability.published_date >= cutoff_date
        ).all()

        # Agrupar por año-mes
        buckets: Dict[str, Dict[str, int]] = {}
        for v in vulns:
            if not v.published_date:
                continue
            key = v.published_date.strftime("%Y-%m")
            if key not in buckets:
                buckets[key] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
            sev = effective_severity(v.severity, v.cvss_score)
            if sev in buckets[key]:
                buckets[key][sev] += 1
            buckets[key]["total"] += 1

        # Ordenar cronológicamente
        timeline = []
        for period in sorted(buckets.keys()):
            entry = {"period": period}
            entry.update(buckets[period])
            timeline.append(entry)

        return timeline

    def get_cvss_distribution(self) -> Dict:
        """
        Genera histograma de distribución de scores CVSS.

        Returns:
            Diccionario con rangos y conteos.
        """
        if not self.db_session:
            return {"ranges": [], "counts": []}

        vulns = self.db_session.query(Vulnerability).filter(
            Vulnerability.cvss_score.isnot(None),
            Vulnerability.cvss_score > 0,
        ).all()

        # Rangos: 0-1, 1-2, ..., 9-10
        range_labels = [f"{i}-{i+1}" for i in range(10)]
        counts = [0] * 10

        for v in vulns:
            score = v.cvss_score
            idx = min(int(score), 9)  # 10.0 goes into the 9-10 bucket
            counts[idx] += 1

        return {
            "ranges": range_labels,
            "counts": counts,
            "total": sum(counts),
        }
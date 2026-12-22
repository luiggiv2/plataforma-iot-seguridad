"""
Servicio de Correlación entre Dispositivos IoT y Vulnerabilidades (CVEs)

Este módulo proporciona funcionalidades para:
- Correlacionar dispositivos con CVEs basándose en fabricante, modelo y firmware
- Identificar productos afectados por vulnerabilidades
- Generar alertas automáticas cuando se detectan vulnerabilidades
- Actualizar risk scores de dispositivos afectados
- Gestionar el ciclo de vida de vulnerabilidades en dispositivos
"""
import re
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_

from app.models.device import Device
from app.models.vulnerability import Vulnerability
from app.models.device_vulnerability import DeviceVulnerability, VulnerabilityStatus
from app.models.alert import Alert, AlertType, AlertSeverity, AlertStatus
from app.services.device_service import DeviceService
from app.services.riesgo import EPSS_ALTO, abierta, comprobada, orden_urgencia
from app.utils.logger import get_logger

logger = get_logger(__name__)


# ── Estados históricos de DeviceVulnerability (Fase 9B.5S) ───────────────────
# `device_vulnerabilities.status` es VARCHAR sin restricción y contiene valores
# en MAYÚSCULAS escritos antes de que el servicio fijara el enum, junto a los
# valores en minúscula que escribe el enum vigente. Las lecturas deben tolerar
# ambas variantes; las escrituras nuevas siguen usando el valor del enum, en
# minúscula. No se modifica ningún registro existente.
#
# Estos ayudantes viven aquí —y no en el módulo del modelo— porque el alcance
# autorizado de la Fase 9B.5S no incluye `models/device_vulnerability.py`. Su
# ubicación natural es junto al enum; queda anotado como deuda menor.

def normalize_status(status) -> str:
    """Normaliza un estado leído de la BD o recibido de un cliente."""
    if isinstance(status, VulnerabilityStatus):
        return status.value
    return str(status or "").strip().lower()


def status_variants(status) -> list:
    """Variantes históricas de un estado, para filtrar en consultas.

    Devuelve la forma canónica en minúscula y su equivalente en mayúsculas, que
    es la única otra variante presente en los datos.
    """
    valor = normalize_status(status)
    if not valor:
        return []
    return [valor, valor.upper()]


# Palabras que distinguen a un modelo de otro: «Hue Bridge Pro» no es «Hue Bridge».
_VARIANTES = {"pro", "plus", "sl", "mini", "max", "lite", "ultra", "se", "hub", "gen2", "gen3"}
_AL_DIA = "En casa indicaron que el software está al día"
_YA_NO_COINCIDE = "Ya no coincide con el modelo o la versión del aparato"


def _palabras(texto: Optional[str]) -> List[str]:
    return re.findall(r"[a-z0-9]+", (texto or "").lower())


def _pegado(texto: str) -> str:
    return "".join(_palabras(texto))


def _misma_marca(a: str, b: str) -> bool:
    """TP-Link = tp-link = «TP-Link Technologies»."""
    corta, larga = sorted((a, b), key=len)
    return a == b or (len(corta) >= 4 and larga.startswith(corta))


def _es_el_modelo(modelo: List[str], palabras: List[str]) -> bool:
    """El modelo aparece entero y no seguido de una palabra que lo convierte en otro."""
    n = len(modelo)
    return any(palabras[i:i + n] == modelo and palabras[i + n:i + n + 1] not in ([v] for v in _VARIANTES)
               for i in range(len(palabras) - n + 1))


class CorrelationService:
    """
    Servicio para correlacionar dispositivos IoT con vulnerabilidades conocidas
    """
    
    def __init__(self, db_session: Session):
        """
        Inicializa el servicio de correlación
        
        Args:
            db_session: Sesión de base de datos SQLAlchemy
        """
        self.db = db_session
        self.device_service = DeviceService(db_session)
        logger.info("CorrelationService inicializado")
    
    def match_device_to_cves(self, device: Device) -> List[Vulnerability]:
        """
        Encuentra CVEs que afectan a un dispositivo específico
        
        Busca coincidencias basándose en:
        - Fabricante (manufacturer)
        - Modelo (model)
        - Versión de firmware (firmware_version)
        - Tipo de dispositivo (device_type)
        
        Args:
            device: Objeto Device a analizar
            
        Returns:
            Lista de vulnerabilidades que afectan al dispositivo
        """
        if not device:
            return []
        
        matching_cves = []
        
        # Obtener todas las vulnerabilidades
        all_vulnerabilities = self.db.query(Vulnerability).all()
        
        for vuln in all_vulnerabilities:
            if self._is_device_affected(device, vuln):
                matching_cves.append(vuln)
        
        logger.info(f"Dispositivo {device.id} ({device.hostname or device.mac_address}): {len(matching_cves)} CVEs encontrados")
        return matching_cves
    
    def _is_device_affected(self, device: Device, vulnerability: Vulnerability) -> bool:
        """True si la vulnerabilidad coincide con el dispositivo (ver _match_basis)."""
        return self._match_basis(device, vulnerability) is not None

    def _match_basis(self, device: Device, vulnerability: Vulnerability) -> Optional[str]:
        """
        Tipo de coincidencia entre un dispositivo y una vulnerabilidad (para
        distinguir coincidencia CVE de aplicabilidad real):

        - "version": CPE con fabricante y modelo, y la versión de software del
          dispositivo está dentro del rango afectado (aplicabilidad comprobada).
        - "cpe": CPE con fabricante (y modelo si lo hay), sin poder comprobar la
          versión (posible coincidencia).
        - "descripcion": coincidencia de texto en la descripción (posible coincidencia).
        - None: no coincide.
        """
        # Sin marca y modelo no se puede decir nada: la marca sola asociaría al
        # aparato todas las fallas de todos sus productos.
        modelo = _palabras(device.model)
        if not device.manufacturer or not modelo:
            return None
        marca = _pegado(device.manufacturer)
        if modelo[0] == marca and len(modelo) > 1:
            modelo = modelo[1:]

        productos = vulnerability.affected_products or []
        base = None
        for producto in productos:
            partes = (producto.get("cpe") or "").lower().split(":")
            if len(partes) < 6 or not _misma_marca(marca, _pegado(partes[3])):
                continue
            if not _es_el_modelo(modelo, _palabras(partes[4])):
                continue
            este = self._version_afectada(device.firmware_version, partes[5], producto)
            if este == "version":
                return "version"
            base = base or este
        if productos:
            # NVD ya dice a qué productos afecta: el texto no añade nada.
            return base

        texto = _palabras(vulnerability.description)
        nombra_marca = marca in _pegado(vulnerability.description or "")
        if len(modelo) == 1 and not re.search(r"\d", modelo[0]):
            # «One», «Home»: son palabras corrientes; solo valen junto a la marca.
            return "descripcion" if _es_el_modelo(_palabras(device.manufacturer) + modelo, texto) else None
        concreto = len(modelo) > 1 and any(re.search(r"\d", x) for x in modelo)
        if (nombra_marca and _es_el_modelo(modelo, texto)) or (concreto and set(modelo) <= set(texto)):
            return "descripcion"
        return None

    def _version_afectada(self, version: Optional[str], exacta: str, producto: Dict) -> Optional[str]:
        """"version" si está comprobado, "cpe" si no se puede comprobar, None si no le afecta."""
        limites = [producto.get(k) for k in ("version_start", "version_start_excl", "version_end", "version_end_incl")]
        hay_exacta = exacta not in ("*", "-", "")
        if not version or not (any(limites) or hay_exacta):
            return "cpe"
        if not any(limites):
            a, b = re.findall(r"\d+", version), re.findall(r"\d+", exacta)
            return "version" if b and [int(x) for x in a[:len(b)]] == [int(x) for x in b] else None
        desde, tras, antes_de, hasta = limites
        dentro = (self._is_version_in_range(version, desde, antes_de)
                  and not (tras and not self._is_version_in_range(tras, None, version))
                  and not (hasta and not self._is_version_in_range(version, None, hasta)
                           and self._is_version_in_range(hasta, None, version)))
        return "version" if dentro else None

    def _is_version_in_range(
        self,
        version: str,
        version_start: Optional[str],
        version_end: Optional[str]
    ) -> bool:
        """
        Verifica si una versión está dentro de un rango
        
        Args:
            version: Versión a verificar
            version_start: Versión inicial del rango (inclusive)
            version_end: Versión final del rango (exclusive)
            
        Returns:
            True si la versión está en el rango
        """
        # Comparación numérica por partes ("1.10" > "1.9"); antes era de texto.
        def clave(v: str):
            # «1.1.15 Build 211130»: la fecha de compilación no es parte de la versión.
            partes = re.findall(r"\d+", re.split(r"\bbuild\b|\brel\b", v or "", flags=re.I)[0])
            return tuple(int(x) for x in partes) if partes else (v or "",)

        def menor(a: str, b: str) -> bool:
            ka, kb = clave(a), clave(b)
            if type(ka[0]) is not type(kb[0]):   # una numérica y otra no: texto
                return str(a) < str(b)
            return ka < kb

        if version_start and menor(version, version_start):
            return False

        if version_end and not menor(version, version_end):
            return False

        return True
    
    def link_device_to_vulnerability(
        self,
        device_id: int,
        vulnerability_id: int,
        notes: Optional[str] = None
    ) -> Optional[DeviceVulnerability]:
        """
        Crea un vínculo entre un dispositivo y una vulnerabilidad
        
        Args:
            device_id: ID del dispositivo
            vulnerability_id: ID de la vulnerabilidad
            notes: Notas adicionales (opcional)
            
        Returns:
            Objeto DeviceVulnerability creado o None si ya existe
        """
        # Verificar si ya existe el vínculo
        existing = self.db.query(DeviceVulnerability).filter(
            and_(
                DeviceVulnerability.device_id == device_id,
                DeviceVulnerability.vulnerability_id == vulnerability_id
            )
        ).first()
        
        if existing:
            logger.debug(f"Vínculo ya existe: Device {device_id} - Vulnerability {vulnerability_id}")
            return existing
        
        # Crear nuevo vínculo
        device_vuln = DeviceVulnerability(
            device_id=device_id,
            vulnerability_id=vulnerability_id,
            status=VulnerabilityStatus.OPEN.value,  # minúscula, como el enum vigente
            detected_at=datetime.utcnow(),
            notes=notes
        )
        
        self.db.add(device_vuln)
        self.db.commit()
        self.db.refresh(device_vuln)
        
        logger.info(f"Vínculo creado: Device {device_id} - Vulnerability {vulnerability_id}")
        return device_vuln
    
    def correlate_device(self, device_id: int, create_alerts: bool = True) -> Tuple[int, int]:
        """
        Correlaciona un dispositivo con todas las vulnerabilidades aplicables
        
        Args:
            device_id: ID del dispositivo
            create_alerts: Si True, crea alertas para nuevas vulnerabilidades
            
        Returns:
            Tupla (nuevas_vulnerabilidades, alertas_creadas)
        """
        device = self.device_service.get_device_by_id(device_id)
        
        if not device:
            logger.warning(f"Dispositivo {device_id} no encontrado")
            return (0, 0)
        
        self._retirar_las_que_ya_no_coinciden(device)
        vinculos = {dv.vulnerability_id: dv for dv in
                    self.db.query(DeviceVulnerability).filter(DeviceVulnerability.device_id == device.id)}
        nuevas_vulnerabilidades = 0
        alertas_creadas = 0

        for vuln in self.match_device_to_cves(device):
            base = self._match_basis(device, vuln) or "descripcion"
            nota = (f"Correlación automática; coincidencia: {base}"
                    + ("" if base == "version" else " (posible: versión no comprobada)"))
            previo = vinculos.get(vuln.id)
            avisar = base == "version"
            if previo is None:
                self.link_device_to_vulnerability(device_id=device.id, vulnerability_id=vuln.id, notes=nota)
                nuevas_vulnerabilidades += 1
            elif _YA_NO_COINCIDE in (previo.notes or "") or (_AL_DIA in (previo.notes or "") and avisar):
                previo.status, previo.resolved_at, previo.notes = VulnerabilityStatus.OPEN.value, None, nota
                nuevas_vulnerabilidades += 1
            elif abierta(previo) and (previo.notes or "").startswith("Correlación automática") and previo.notes != nota:
                previo.notes = nota     # se supo la versión: pasa de posible a comprobada, o al revés
            else:
                continue
            if create_alerts and avisar and self._create_vulnerability_alert(device, vuln, base):
                alertas_creadas += 1

        self.db.flush()
        alertas_creadas += self._poner_al_dia_alerta_de_posibles(device, create_alerts)
        self.db.commit()

        # Actualizar risk score del dispositivo
        self.device_service.update_device_risk_score(device.id)
        
        logger.info(f"Correlación completada para dispositivo {device_id}: {nuevas_vulnerabilidades} nuevas, {alertas_creadas} alertas")
        return (nuevas_vulnerabilidades, alertas_creadas)
    
    def _retirar_las_que_ya_no_coinciden(self, device: Device) -> None:
        """Al corregir el modelo o actualizarse el software, cierra lo que ya no aplica."""
        fuera = [dv for dv in self.db.query(DeviceVulnerability).filter(DeviceVulnerability.device_id == device.id)
                 if (dv.status or "").lower() == VulnerabilityStatus.OPEN.value
                 and (dv.notes or "").startswith("Correlación automática")
                 and self._match_basis(device, dv.vulnerability) is None]
        if not fuera:
            return
        ahora = datetime.utcnow()
        for dv in fuera:
            dv.status, dv.resolved_at, dv.notes = VulnerabilityStatus.RESOLVED.value, ahora, _YA_NO_COINCIDE
        cerradas = {dv.vulnerability_id for dv in fuera}
        for a in self.db.query(Alert).filter(Alert.device_id == device.id,
                                             Alert.alert_type == AlertType.VULNERABILITY_FOUND,
                                             Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])):
            if a.vulnerability_id in cerradas:
                self._resolver(a)

    @staticmethod
    def _resolver(alerta: Alert) -> None:
        alerta.status, alerta.resolved, alerta.resolved_at = AlertStatus.RESOLVED, True, datetime.utcnow()

    def retirar_posibles(self, device: Device) -> int:
        """La persona comprobó que el aparato está actualizado."""
        posibles = [dv for dv in device.vulnerabilities if abierta(dv) and not comprobada(dv)]
        for dv in posibles:
            dv.status, dv.notes = VulnerabilityStatus.ACCEPTED_RISK.value, f"{_AL_DIA} ({datetime.utcnow():%Y-%m-%d})"
        self.db.flush()
        self._poner_al_dia_alerta_de_posibles(device, crear=False)
        self.db.flush()
        return len(posibles)

    def _poner_al_dia_alerta_de_posibles(self, device: Device, crear: bool) -> int:
        """Una sola alerta por aparato para todas las fallas sin comprobar. Devuelve cuántas creó."""
        vulns = sorted((dv.vulnerability for dv in self.db.query(DeviceVulnerability).filter(
                        DeviceVulnerability.device_id == device.id) if abierta(dv) and not comprobada(dv)),
                       key=orden_urgencia, reverse=True)
        activas = self.db.query(Alert).filter(
            Alert.device_id == device.id, Alert.alert_type == AlertType.VULNERABILITY_FOUND,
            Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])).all()
        alerta = None
        for a in activas:
            if "vulnerabilidades" in (a.alert_metadata or {}):
                alerta = a
            elif a.vulnerability_id in {v.id for v in vulns}:
                self._resolver(a)       # era una alerta suelta de una que ahora va en el grupo
        if not vulns:
            if alerta:
                self._resolver(alerta)
            return 0
        ids = [v.id for v in vulns]
        if alerta is None and not crear:
            return 0
        nombre, n = device.hostname or device.mac_address, len(vulns)
        urgentes = [v for v in vulns if v.exploited_since or (v.epss or 0) >= EPSS_ALTO]
        lista = ", ".join(v.cve_id for v in vulns[:10]) + (f" y {n - 10} más" if n > 10 else "")
        datos = dict(
            severity=AlertSeverity.MEDIUM if urgentes else AlertSeverity.LOW,
            title=f"{n} {'posible falla conocida' if n == 1 else 'posibles fallas conocidas'} en {nombre}",
            description=(f"Hay fallas publicadas para {device.manufacturer} {device.model}. No se sabe si este aparato "
                         "tiene una versión de software afectada, así que puede que no le afecten.\n\n"
                         + (f"Conviene comprobarlo pronto: {len(urgentes)} de ellas "
                            f"{'es' if len(urgentes) == 1 else 'son'} de las que se suelen atacar.\n\n" if urgentes else "")
                         + "Qué hacer: abre la aplicación del aparato y busca actualizaciones. Después, en "
                           "«Dispositivos», apunta la versión en «Corregir datos» o pulsa «Ya está al día».\n\n"
                           f"Fallas: {lista}."),
            alert_metadata={"detection_method": "automatic_correlation", "aplicabilidad_comprobada": False,
                            "vulnerabilidades": ids})
        if alerta is None:
            self.db.add(Alert(alert_type=AlertType.VULNERABILITY_FOUND, device_id=device.id,
                              status=AlertStatus.ACTIVE, acknowledged=False, resolved=False, **datos))
            return 1
        if set(ids) - set(alerta.alert_metadata.get("vulnerabilidades") or []):
            alerta.status, alerta.acknowledged = AlertStatus.ACTIVE, False      # hay alguna nueva
        for campo, valor in datos.items():
            setattr(alerta, campo, valor)
        return 0

    def correlate_all_devices(self, create_alerts: bool = True) -> Dict:
        """
        Correlaciona todos los dispositivos con vulnerabilidades
        
        Args:
            create_alerts: Si True, crea alertas para nuevas vulnerabilidades
            
        Returns:
            Diccionario con estadísticas de la correlación
        """
        logger.info("Iniciando correlación de todos los dispositivos")
        
        devices = self.device_service.get_all_devices(limit=10000)
        
        total_devices = len(devices)
        total_vulnerabilities = 0
        total_alerts = 0
        devices_affected = 0
        
        for device in devices:
            nuevas, alertas = self.correlate_device(device.id, create_alerts)
            
            if nuevas > 0:
                devices_affected += 1
            
            total_vulnerabilities += nuevas
            total_alerts += alertas
        
        stats = {
            "total_devices": total_devices,
            "devices_affected": devices_affected,
            "total_vulnerabilities": total_vulnerabilities,
            "total_alerts": total_alerts
        }
        
        logger.info(f"Correlación completada: {stats}")
        return stats
    
    def _create_vulnerability_alert(
        self,
        device: Device,
        vulnerability: Vulnerability,
        match_basis: str = "cpe"
    ) -> Optional[Alert]:
        """
        Crea una alerta para una vulnerabilidad detectada
        
        Args:
            device: Dispositivo afectado
            vulnerability: Vulnerabilidad detectada
            
        Returns:
            Objeto Alert creado o None si ya existe
        """
        # Verificar si ya existe alerta activa
        existing = self.db.query(Alert).filter(
            and_(
                Alert.device_id == device.id,
                Alert.vulnerability_id == vulnerability.id,
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
            )
        ).first()
        
        if existing:
            return None
        
        # Mapear severidad de CVE a severidad de alerta
        severity_map = {
            "critical": AlertSeverity.CRITICAL,
            "high": AlertSeverity.HIGH,
            "medium": AlertSeverity.MEDIUM,
            "low": AlertSeverity.LOW,
            "unknown": AlertSeverity.INFO
        }
        
        alert_severity = severity_map.get((vulnerability.severity or "").lower(), AlertSeverity.MEDIUM)
        if vulnerability.exploited_since:
            alert_severity = AlertSeverity.CRITICAL
        comprobada = match_basis == "version"
        nombre = device.hostname or device.mac_address
        
        # Crear alerta
        alert = Alert(
            alert_type=AlertType.VULNERABILITY_FOUND,
            severity=alert_severity,
            title=(f"{'Vulnerabilidad' if comprobada else 'Posible vulnerabilidad'} "
                   f"{vulnerability.cve_id} en {nombre}"),
            description=(
                f"La falla {vulnerability.cve_id} coincide con el fabricante y el modelo de {nombre} "
                f"({device.manufacturer} {device.model}).\n"
                + ("La versión de software del dispositivo está dentro de las afectadas.\n"
                   if comprobada else
                   "No se pudo comprobar la versión de software del dispositivo: es una posible "
                   "coincidencia y puede que no le afecte.\n")
                + ("Hay ataques reales que usan esta falla (catálogo de CISA).\n" if vulnerability.exploited_since else "")
                + "\nQué hacer: actualiza el aparato desde su aplicación. Si el fabricante ya no publica "
                  "actualizaciones, desconéctalo de internet o cámbialo.\n"
                + f"\nGravedad publicada (CVSS): {vulnerability.cvss_score} de 10. Mide lo seria que es la "
                  f"falla en general, no el riesgo en este hogar.\n\n"
                  f"Descripción (NVD): {(vulnerability.description or '')[:200]}..."
            ),
            device_id=device.id,
            vulnerability_id=vulnerability.id,
            status=AlertStatus.ACTIVE,
            acknowledged=False,
            resolved=False,
            alert_metadata={
                "cve_id": vulnerability.cve_id,
                "cvss_score": vulnerability.cvss_score,
                "detection_method": "automatic_correlation",
                "coincidencia": match_basis,
                "aplicabilidad_comprobada": comprobada
            }
        )
        
        self.db.add(alert)
        self.db.commit()
        self.db.refresh(alert)
        
        logger.info(f"Alerta creada: {alert.title}")
        return alert
    
    def get_device_vulnerabilities(
        self,
        device_id: int,
        status: Optional[str] = None
    ) -> List[DeviceVulnerability]:
        """
        Obtiene las vulnerabilidades de un dispositivo
        
        Args:
            device_id: ID del dispositivo
            status: Filtrar por estado (open, resolved, etc.)
            
        Returns:
            Lista de DeviceVulnerability
        """
        query = self.db.query(DeviceVulnerability).filter(
            DeviceVulnerability.device_id == device_id
        )
        
        if status:
            # El contrato público del parámetro no cambia: se sigue aceptando el
            # mismo valor, pero se comprueban también los estados históricos.
            query = query.filter(DeviceVulnerability.status.in_(status_variants(status)))

        return query.all()
    
    def resolve_device_vulnerability(
        self,
        device_id: int,
        vulnerability_id: int,
        notes: Optional[str] = None
    ) -> bool:
        """
        Marca una vulnerabilidad de dispositivo como resuelta
        
        Args:
            device_id: ID del dispositivo
            vulnerability_id: ID de la vulnerabilidad
            notes: Notas sobre la resolución
            
        Returns:
            True si se resolvió exitosamente
        """
        device_vuln = self.db.query(DeviceVulnerability).filter(
            and_(
                DeviceVulnerability.device_id == device_id,
                DeviceVulnerability.vulnerability_id == vulnerability_id
            )
        ).first()
        
        if not device_vuln:
            logger.warning(f"Vínculo no encontrado: Device {device_id} - Vulnerability {vulnerability_id}")
            return False
        
        device_vuln.status = VulnerabilityStatus.RESOLVED.value  # minúscula
        device_vuln.resolved_at = datetime.utcnow()
        
        if notes:
            device_vuln.notes = f"{device_vuln.notes}\n\nResolución: {notes}" if device_vuln.notes else f"Resolución: {notes}"
        
        self.db.commit()
        
        # Actualizar risk score
        self.device_service.update_device_risk_score(device_id)
        
        # Resolver alertas relacionadas
        alerts = self.db.query(Alert).filter(
            and_(
                Alert.device_id == device_id,
                Alert.vulnerability_id == vulnerability_id,
                Alert.status != AlertStatus.RESOLVED
            )
        ).all()
        
        for alert in alerts:
            alert.status = AlertStatus.RESOLVED
            alert.resolved = True
            alert.resolved_at = datetime.utcnow()
        
        self.db.commit()
        
        logger.info(f"Vulnerabilidad resuelta: Device {device_id} - Vulnerability {vulnerability_id}")
        return True
    
    def get_correlation_statistics(self) -> Dict:
        """
        Obtiene estadísticas de correlación
        
        Returns:
            Diccionario con estadísticas
        """
        total_links = self.db.query(DeviceVulnerability).count()
        
        open_links = self.db.query(DeviceVulnerability).filter(
            DeviceVulnerability.status.in_(status_variants(VulnerabilityStatus.OPEN))
        ).count()

        resolved_links = self.db.query(DeviceVulnerability).filter(
            DeviceVulnerability.status.in_(status_variants(VulnerabilityStatus.RESOLVED))
        ).count()
        
        # Dispositivos con vulnerabilidades
        devices_with_vulns = self.db.query(DeviceVulnerability.device_id).distinct().count()
        
        # Vulnerabilidades más comunes
        from sqlalchemy import func
        top_vulnerabilities = self.db.query(
            Vulnerability.cve_id,
            Vulnerability.severity,
            func.count(DeviceVulnerability.id).label('device_count')
        ).join(
            DeviceVulnerability,
            Vulnerability.id == DeviceVulnerability.vulnerability_id
        ).filter(
            DeviceVulnerability.status.in_(status_variants(VulnerabilityStatus.OPEN))
        ).group_by(
            Vulnerability.id,
            Vulnerability.cve_id,
            Vulnerability.severity
        ).order_by(
            func.count(DeviceVulnerability.id).desc()
        ).limit(10).all()
        
        return {
            "total_correlations": total_links,
            "open_vulnerabilities": open_links,
            "resolved_vulnerabilities": resolved_links,
            "devices_affected": devices_with_vulns,
            "top_vulnerabilities": [
                {
                    "cve_id": cve_id,
                    "severity": severity,
                    "affected_devices": count
                }
                for cve_id, severity, count in top_vulnerabilities
            ]
        }
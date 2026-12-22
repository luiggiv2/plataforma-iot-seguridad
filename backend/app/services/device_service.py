"""
Servicio de Gestión de Inventario de Dispositivos IoT

Este módulo proporciona funcionalidades para:
- Registrar y actualizar dispositivos IoT en la red
- Detectar nuevos dispositivos automáticamente
- Gestionar el estado y riesgo de dispositivos
- Correlacionar dispositivos con vulnerabilidades
- Generar reportes de inventario
"""
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_, func

from app.models.device import Device, DeviceStatus
from app.models.vulnerability import Vulnerability
from app.models.device_vulnerability import DeviceVulnerability
from app.models.alert import Alert, AlertStatus
from app.utils.logger import get_logger

logger = get_logger(__name__)

# Puntos por severidad de vulnerabilidad (para el score de riesgo).
_SEVERITY_POINTS = {"critical": 15, "high": 10, "medium": 5, "low": 2}


def compute_risk_score(open_vuln_severities, active_alerts, status, last_seen) -> float:
    """Fórmula ÚNICA del score de riesgo (0-100). Función pura: se usa tanto para
    el valor persistido (DeviceService) como para el cálculo en vivo del serializador,
    garantizando que ambos coincidan.

    Factores: vulnerabilidades abiertas (ponderadas por severidad, máx 60),
    alertas activas (máx 60), estado del dispositivo (máx 20) e inactividad (máx 20).
    """
    score = 0.0
    # Vulnerabilidades abiertas (máx 60)
    vuln_score = sum(_SEVERITY_POINTS.get((s or "").lower(), 0) for s in open_vuln_severities)
    score += min(vuln_score, 60)
    # Alertas activas (máx 60) — antes NO se contaban
    score += min((active_alerts or 0) * 10, 60)
    # Estado del dispositivo (máx 20)
    status_points = {
        DeviceStatus.BLOCKED: 20, DeviceStatus.QUARANTINED: 20,
        DeviceStatus.SUSPICIOUS: 15, DeviceStatus.INACTIVE: 5,
    }
    score += status_points.get(status, 0)
    # Tiempo sin conexión (máx 20)
    if last_seen:
        days_inactive = (datetime.utcnow() - last_seen).days
        if days_inactive > 30:
            score += 20
        elif days_inactive > 7:
            score += 10
        elif days_inactive > 1:
            score += 5
    return round(min(score, 100.0), 1)


class DeviceService:
    """
    Servicio para gestionar el inventario de dispositivos IoT
    """
    
    def __init__(self, db_session: Session):
        """
        Inicializa el servicio de dispositivos
        
        Args:
            db_session: Sesión de base de datos SQLAlchemy
        """
        self.db = db_session
        logger.info("DeviceService inicializado")
    
    def register_device(
        self,
        mac_address: str,
        ip_address: Optional[str] = None,
        hostname: Optional[str] = None,
        device_type: Optional[str] = None,
        manufacturer: Optional[str] = None,
        model: Optional[str] = None,
        firmware_version: Optional[str] = None,
        device_metadata: Optional[Dict] = None
    ) -> Device:
        """
        Registra un nuevo dispositivo o actualiza uno existente
        
        Args:
            mac_address: Dirección MAC (identificador único)
            ip_address: Dirección IP actual
            hostname: Nombre del host
            device_type: Tipo de dispositivo (camera, sensor, router, etc.)
            manufacturer: Fabricante
            model: Modelo
            firmware_version: Versión del firmware
            device_metadata: Metadata adicional en formato dict
            
        Returns:
            Objeto Device creado o actualizado
        """
        # Buscar si ya existe
        existing = self.db.query(Device).filter(
            Device.mac_address == mac_address
        ).first()
        
        if existing:
            # Actualizar dispositivo existente
            logger.info(f"Actualizando dispositivo existente: {mac_address}")
            
            if ip_address:
                existing.ip_address = ip_address
            if hostname:
                existing.hostname = hostname
            if device_type:
                existing.device_type = device_type
            if manufacturer:
                existing.manufacturer = manufacturer
            if model:
                existing.model = model
            if firmware_version:
                existing.firmware_version = firmware_version
            if device_metadata:
                existing.device_metadata = device_metadata
            
            existing.last_seen = datetime.utcnow()
            
            self.db.commit()
            self.db.refresh(existing)
            return existing
        else:
            # Crear nuevo dispositivo
            logger.info(f"Registrando nuevo dispositivo: {mac_address}")
            
            device = Device(
                mac_address=mac_address,
                ip_address=ip_address,
                hostname=hostname,
                device_type=device_type,
                manufacturer=manufacturer,
                model=model,
                firmware_version=firmware_version,
                device_metadata=device_metadata,
                status=DeviceStatus.ACTIVE,
                risk_score=0.0
            )
            
            self.db.add(device)
            self.db.commit()
            self.db.refresh(device)
            return device
    
    def get_device_by_mac(self, mac_address: str) -> Optional[Device]:
        """
        Obtiene un dispositivo por su dirección MAC
        
        Args:
            mac_address: Dirección MAC
            
        Returns:
            Objeto Device o None si no existe
        """
        return self.db.query(Device).filter(
            Device.mac_address == mac_address
        ).first()
    
    def get_device_by_id(self, device_id: int) -> Optional[Device]:
        """
        Obtiene un dispositivo por su ID
        
        Args:
            device_id: ID del dispositivo
            
        Returns:
            Objeto Device o None si no existe
        """
        return self.db.query(Device).filter(
            Device.id == device_id
        ).first()
    
    def get_all_devices(
        self,
        status: Optional[DeviceStatus] = None,
        device_type: Optional[str] = None,
        manufacturer: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        limit: int = 100,
        offset: int = 0
    ) -> List[Device]:
        """
        Obtiene lista de dispositivos con filtros opcionales
        
        Args:
            status: Filtrar por estado
            device_type: Filtrar por tipo
            manufacturer: Filtrar por fabricante
            min_risk_score: Filtrar por score de riesgo mínimo
            limit: Máximo de resultados
            offset: Offset para paginación
            
        Returns:
            Lista de dispositivos
        """
        query = self.db.query(Device)
        
        if status:
            query = query.filter(Device.status == status)
        if device_type:
            query = query.filter(Device.device_type == device_type)
        if manufacturer:
            query = query.filter(Device.manufacturer == manufacturer)
        if min_risk_score is not None:
            query = query.filter(Device.risk_score >= min_risk_score)
        
        return query.order_by(Device.id).limit(limit).offset(offset).all()
    
    def update_device_status(
        self,
        device_id: int,
        status: DeviceStatus,
        reason: Optional[str] = None
    ) -> Optional[Device]:
        """
        Actualiza el estado de un dispositivo
        
        Args:
            device_id: ID del dispositivo
            status: Nuevo estado
            reason: Razón del cambio (opcional)
            
        Returns:
            Dispositivo actualizado o None si no existe
        """
        device = self.get_device_by_id(device_id)
        
        if not device:
            logger.warning(f"Dispositivo {device_id} no encontrado")
            return None
        
        old_status = device.status
        device.status = status
        
        # Agregar razón a metadata si se proporciona
        if reason:
            if not device.device_metadata:
                device.device_metadata = {}
            device.device_metadata['status_change_reason'] = reason
            device.device_metadata['status_changed_at'] = datetime.utcnow().isoformat()
        
        self.db.commit()
        self.db.refresh(device)
        
        logger.info(f"Estado de dispositivo {device_id} cambiado: {old_status} -> {status}")
        return device
    
    def calculate_risk_score(self, device_id: int) -> float:
        """
        Calcula el score de riesgo de un dispositivo basado en:
        - Número de vulnerabilidades
        - Severidad de vulnerabilidades
        - Estado del dispositivo
        - Última actualización
        
        Args:
            device_id: ID del dispositivo
            
        Returns:
            Score de riesgo (0-100)
        """
        device = self.get_device_by_id(device_id)

        if not device:
            return 0.0

        # Vulnerabilidades abiertas (con su severidad)
        vulnerabilities = self.db.query(DeviceVulnerability).filter(
            and_(
                DeviceVulnerability.device_id == device_id,
                DeviceVulnerability.status.in_(["open", "OPEN"])
            )
        ).all()
        open_vuln_severities = [dv.vulnerability.severity for dv in vulnerabilities if dv.vulnerability]

        # Alertas activas (nuevas + reconocidas)
        active_alerts = self.db.query(Alert).filter(
            and_(
                Alert.device_id == device_id,
                Alert.status.in_([AlertStatus.ACTIVE, AlertStatus.ACKNOWLEDGED])
            )
        ).count()

        return compute_risk_score(
            open_vuln_severities, active_alerts, device.status, device.last_seen
        )
    
    def update_device_risk_score(self, device_id: int) -> Optional[Device]:
        """
        Actualiza el score de riesgo de un dispositivo
        
        Args:
            device_id: ID del dispositivo
            
        Returns:
            Dispositivo actualizado o None si no existe
        """
        device = self.get_device_by_id(device_id)
        
        if not device:
            return None
        
        new_score = self.calculate_risk_score(device_id)
        old_score = device.risk_score
        
        device.risk_score = new_score
        self.db.commit()
        self.db.refresh(device)
        
        logger.info(f"Risk score de dispositivo {device_id} actualizado: {old_score:.2f} -> {new_score:.2f}")
        return device
    
    def update_all_risk_scores(self) -> int:
        """
        Actualiza los scores de riesgo de todos los dispositivos
        
        Returns:
            Número de dispositivos actualizados
        """
        devices = self.get_all_devices(limit=10000)
        count = 0
        
        for device in devices:
            self.update_device_risk_score(device.id)
            count += 1
        
        logger.info(f"Actualizados risk scores de {count} dispositivos")
        return count
    
    def get_high_risk_devices(self, threshold: float = 50.0) -> List[Device]:
        """
        Obtiene dispositivos con alto riesgo
        
        Args:
            threshold: Umbral de riesgo (default: 50.0)
            
        Returns:
            Lista de dispositivos de alto riesgo
        """
        return self.db.query(Device).filter(
            Device.risk_score >= threshold
        ).order_by(Device.risk_score.desc()).all()
    
    def get_inactive_devices(self, days: int = 7) -> List[Device]:
        """
        Obtiene dispositivos inactivos por más de N días
        
        Args:
            days: Número de días de inactividad
            
        Returns:
            Lista de dispositivos inactivos
        """
        cutoff_date = datetime.utcnow() - timedelta(days=days)
        
        return self.db.query(Device).filter(
            Device.last_seen < cutoff_date
        ).all()
    
    def get_device_statistics(self) -> Dict:
        """
        Obtiene estadísticas del inventario de dispositivos
        
        Returns:
            Diccionario con estadísticas
        """
        total = self.db.query(Device).count()
        
        active = self.db.query(Device).filter(
            Device.status == DeviceStatus.ACTIVE
        ).count()
        
        inactive = self.db.query(Device).filter(
            Device.status == DeviceStatus.INACTIVE
        ).count()
        
        suspicious = self.db.query(Device).filter(
            Device.status == DeviceStatus.SUSPICIOUS
        ).count()
        
        blocked = self.db.query(Device).filter(
            Device.status == DeviceStatus.BLOCKED
        ).count()
        
        high_risk = self.db.query(Device).filter(
            Device.risk_score >= 50.0
        ).count()
        
        # Dispositivos por tipo
        device_types = self.db.query(
            Device.device_type,
            func.count(Device.id)
        ).group_by(Device.device_type).all()
        
        types_dict = {dt: count for dt, count in device_types if dt}
        
        # Dispositivos por fabricante
        manufacturers = self.db.query(
            Device.manufacturer,
            func.count(Device.id)
        ).group_by(Device.manufacturer).all()
        
        manufacturers_dict = {m: count for m, count in manufacturers if m}
        
        return {
            "total": total,
            "by_status": {
                "active": active,
                "inactive": inactive,
                "suspicious": suspicious,
                "blocked": blocked
            },
            "high_risk_count": high_risk,
            "by_type": types_dict,
            "by_manufacturer": manufacturers_dict,
            "average_risk_score": self.db.query(func.avg(Device.risk_score)).scalar() or 0.0
        }
    
    def search_devices(self, query: str) -> List[Device]:
        """
        Busca dispositivos por MAC, IP, hostname, fabricante o modelo
        
        Args:
            query: Término de búsqueda
            
        Returns:
            Lista de dispositivos que coinciden
        """
        search_pattern = f"%{query}%"
        
        return self.db.query(Device).filter(
            or_(
                Device.mac_address.ilike(search_pattern),
                Device.ip_address.ilike(search_pattern),
                Device.hostname.ilike(search_pattern),
                Device.manufacturer.ilike(search_pattern),
                Device.model.ilike(search_pattern)
            )
        ).all()
    
    def delete_device(self, device_id: int) -> bool:
        """
        Elimina un dispositivo del inventario
        
        Args:
            device_id: ID del dispositivo
            
        Returns:
            True si se eliminó, False si no existe
        """
        device = self.get_device_by_id(device_id)
        
        if not device:
            logger.warning(f"Dispositivo {device_id} no encontrado para eliminar")
            return False
        
        mac = device.mac_address
        self.db.delete(device)
        self.db.commit()
        
        logger.info(f"Dispositivo {device_id} ({mac}) eliminado del inventario")
        return True
    
    def bulk_register_devices(self, devices_data: List[Dict]) -> Tuple[int, int]:
        """
        Registra múltiples dispositivos en batch
        
        Args:
            devices_data: Lista de diccionarios con datos de dispositivos
            
        Returns:
            Tupla (nuevos, actualizados)
        """
        nuevos = 0
        actualizados = 0
        
        for data in devices_data:
            mac = data.get("mac_address")
            if not mac:
                logger.warning("Dispositivo sin MAC address, omitiendo")
                continue
            
            existing = self.get_device_by_mac(mac)
            
            if existing:
                actualizados += 1
            else:
                nuevos += 1
            
            self.register_device(**data)
        
        logger.info(f"Registro en batch completado: {nuevos} nuevos, {actualizados} actualizados")
        return (nuevos, actualizados)
    
    def get_devices_with_vulnerabilities(self) -> List[Device]:
        """
        Obtiene todos los dispositivos que tienen vulnerabilidades asociadas
        
        Returns:
            Lista de dispositivos con vulnerabilidades
        """
        # Usar subquery para evitar problemas con DISTINCT y columnas JSON
        subquery = self.db.query(DeviceVulnerability.device_id).filter(
            DeviceVulnerability.status.in_(["open", "OPEN"])
        ).distinct().subquery()
        
        return self.db.query(Device).filter(
            Device.id.in_(subquery)
        ).all()
    
    def create_device(
        self,
        hostname: str,
        ip_address: str,
        mac_address: str,
        device_type: str,
        manufacturer: str,
        model: str,
        firmware_version: Optional[str] = None,
        location: Optional[str] = None,
        description: Optional[str] = None
    ) -> Device:
        """
        Crea un nuevo dispositivo (método simplificado para testing)
        
        Args:
            hostname: Nombre del host
            ip_address: Dirección IP
            mac_address: Dirección MAC
            device_type: Tipo de dispositivo
            manufacturer: Fabricante
            model: Modelo
            firmware_version: Versión del firmware (opcional)
            location: Ubicación (opcional)
            description: Descripción (opcional)
            
        Returns:
            Dispositivo creado
        """
        device = Device(
            hostname=hostname,
            ip_address=ip_address,
            mac_address=mac_address,
            device_type=device_type,
            manufacturer=manufacturer,
            model=model,
            firmware_version=firmware_version,
            location=location,
            description=description,
            status=DeviceStatus.ACTIVE,
            risk_score=0.0,
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow()
        )
        
        self.db.add(device)
        self.db.commit()
        self.db.refresh(device)
        
        logger.info(f"Dispositivo creado: {hostname} ({mac_address})")
        return device
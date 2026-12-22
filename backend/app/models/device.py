"""
Modelo de Dispositivo IoT
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, Text, Enum as SQLEnum
from sqlalchemy.ext.mutable import MutableDict
from sqlalchemy.orm import relationship
import enum

from app.database import Base


class DeviceStatus(str, enum.Enum):
    """Estados posibles de un dispositivo"""
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPICIOUS = "suspicious"
    BLOCKED = "blocked"
    QUARANTINED = "quarantined"


class Device(Base):
    """
    Modelo para dispositivos IoT detectados en la red
    
    Attributes:
        id: ID único del dispositivo
        mac_address: Dirección MAC (única)
        ip_address: Dirección IP actual
        hostname: Nombre del host
        device_type: Tipo de dispositivo (camera, sensor, router, etc.)
        manufacturer: Fabricante del dispositivo
        model: Modelo del dispositivo
        firmware_version: Versión del firmware
        first_seen: Primera vez que se detectó
        last_seen: Última vez que se vio activo
        status: Estado actual del dispositivo
        risk_score: Puntuación de riesgo (0-100)
        device_metadata: Información adicional en formato JSON
    """
    
    __tablename__ = "devices"
    
    # Columnas principales
    id = Column(Integer, primary_key=True, index=True)
    mac_address = Column(String(17), unique=True, nullable=False, index=True)
    ip_address = Column(String(45), index=True)  # IPv4 o IPv6
    hostname = Column(String(255))
    
    # Información del dispositivo
    device_type = Column(String(100))  # camera, sensor, router, etc.
    manufacturer = Column(String(255), index=True)
    model = Column(String(255))
    firmware_version = Column(String(100))
    location = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    
    # Timestamps
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Estado y riesgo
    status = Column(
        SQLEnum(DeviceStatus),
        default=DeviceStatus.ACTIVE,
        nullable=False,
        index=True
    )
    risk_score = Column(Float, default=0.0)  # 0-100
    
    # Metadata adicional (JSON)
    # MutableDict: guarda también los cambios hechos dentro del diccionario
    device_metadata = Column(MutableDict.as_mutable(JSON))
    
    # Timestamps de auditoría
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relaciones
    vulnerabilities = relationship(
        "DeviceVulnerability",
        back_populates="device",
        cascade="all, delete-orphan"
    )
    traffic_analyses = relationship(
        "TrafficAnalysis",
        back_populates="device",
        cascade="all, delete-orphan"
    )
    alerts = relationship(
        "Alert",
        back_populates="device",
        cascade="all, delete-orphan"
    )
    recommendations = relationship(
        "Recommendation",
        back_populates="device",
        cascade="all, delete-orphan"
    )
    security_events = relationship(
        "SecurityEvent",
        back_populates="device",
        cascade="all, delete-orphan"
    )
    
    def __repr__(self):
        return f"<Device(id={self.id}, mac={self.mac_address}, type={self.device_type}, status={self.status})>"
    
    def to_dict(self):
        """Convertir a diccionario"""
        return {
            "id": self.id,
            "mac_address": self.mac_address,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "device_type": self.device_type,
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware_version": self.firmware_version,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "status": self.status.value if self.status else None,
            "risk_score": self.risk_score,
            "device_metadata": self.device_metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
"""
Modelo de Alerta
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text, JSON, Enum as SQLEnum
from sqlalchemy.ext.mutable import MutableDict
from sqlalchemy.orm import relationship
import enum

from app.database import Base


class AlertType(str, enum.Enum):
    """Tipos de alerta"""
    MALICIOUS_TRAFFIC = "malicious_traffic"
    ANOMALY_DETECTED = "anomaly_detected"
    VULNERABILITY_FOUND = "vulnerability_found"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"
    DEVICE_COMPROMISED = "device_compromised"
    POLICY_VIOLATION = "policy_violation"


class AlertSeverity(str, enum.Enum):
    """Niveles de severidad"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, enum.Enum):
    """Estados de una alerta"""
    ACTIVE = "active"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Alert(Base):
    """
    Modelo para alertas de seguridad
    
    Attributes:
        id: ID único de la alerta
        alert_type: Tipo de alerta
        severity: Severidad de la alerta
        title: Título de la alerta
        description: Descripción detallada
        device_id: Dispositivo relacionado (opcional)
        vulnerability_id: Vulnerabilidad relacionada (opcional)
        traffic_analysis_id: Análisis de tráfico relacionado (opcional)
        status: Estado actual de la alerta
        acknowledged: Si fue reconocida
        acknowledged_by: Usuario que la reconoció
        acknowledged_at: Cuándo fue reconocida
        resolved: Si fue resuelta
        resolved_at: Cuándo fue resuelta
        alert_metadata: Información adicional (JSON)
    """
    
    __tablename__ = "alerts"
    
    # Columnas principales
    id = Column(Integer, primary_key=True, index=True)
    
    # Tipo y severidad
    alert_type = Column(
        SQLEnum(AlertType),
        nullable=False,
        index=True
    )
    severity = Column(
        SQLEnum(AlertSeverity),
        nullable=False,
        index=True
    )
    
    # Contenido
    title = Column(String(255), nullable=False)
    description = Column(Text)
    
    # Foreign keys (opcionales)
    device_id = Column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        index=True
    )
    vulnerability_id = Column(
        Integer,
        ForeignKey("vulnerabilities.id", ondelete="SET NULL"),
        index=True
    )
    traffic_analysis_id = Column(
        Integer,
        ForeignKey("traffic_analysis.id", ondelete="SET NULL"),
        index=True
    )
    
    # Estado y prioridad
    status = Column(
        SQLEnum(AlertStatus),
        default=AlertStatus.ACTIVE,
        nullable=False,
        index=True
    )
    priority = Column(Integer, default=50, index=True)  # 0-100, mayor = más prioritario
    
    # Reconocimiento
    acknowledged = Column(Boolean, default=False, index=True)
    acknowledged_by = Column(String(100))
    acknowledged_at = Column(DateTime)
    
    # Resolución
    resolved = Column(Boolean, default=False, index=True)
    resolved_at = Column(DateTime)
    
    # Incidente: veces que se ha repetido y última vez (vacío si no se repitió)
    occurrences = Column(Integer, default=1, server_default="1", nullable=False)
    last_seen = Column(DateTime)
    # Respuesta de la casa: attack, false_alarm o unsure
    verdict = Column(String(20))
    verdict_at = Column(DateTime)

    # Metadata adicional (JSON)
    # MutableDict: guarda también los cambios hechos dentro del diccionario
    alert_metadata = Column(MutableDict.as_mutable(JSON))
    
    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relaciones
    device = relationship("Device", back_populates="alerts")
    vulnerability = relationship("Vulnerability", back_populates="alerts")
    traffic_analysis = relationship("TrafficAnalysis")
    recommendations = relationship(
        "Recommendation",
        back_populates="alert",
        cascade="all, delete-orphan"
    )
    security_events = relationship(
        "SecurityEvent",
        back_populates="alert",
        cascade="all, delete-orphan"
    )
    notifications = relationship(
        "Notification",
        back_populates="alert",
        cascade="all, delete-orphan"
    )
    
    def __repr__(self):
        return f"<Alert(id={self.id}, type={self.alert_type}, severity={self.severity}, status={self.status})>"
    
    def to_dict(self):
        """Convertir a diccionario"""
        return {
            "id": self.id,
            "alert_type": self.alert_type.value if self.alert_type else None,
            "severity": self.severity.value if self.severity else None,
            "title": self.title,
            "description": self.description,
            "device_id": self.device_id,
            "vulnerability_id": self.vulnerability_id,
            "traffic_analysis_id": self.traffic_analysis_id,
            "status": self.status.value if self.status else None,
            "acknowledged": self.acknowledged,
            "acknowledged_by": self.acknowledged_by,
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "resolved": self.resolved,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "alert_metadata": self.alert_metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
    
    @property
    def is_active(self) -> bool:
        """Determinar si la alerta está activa"""
        return self.status == AlertStatus.ACTIVE and not self.resolved
    
    @property
    def severity_score(self) -> int:
        """Convertir severidad a puntuación numérica"""
        severity_map = {
            AlertSeverity.CRITICAL: 5,
            AlertSeverity.HIGH: 4,
            AlertSeverity.MEDIUM: 3,
            AlertSeverity.LOW: 2,
            AlertSeverity.INFO: 1
        }
        return severity_map.get(self.severity, 0)
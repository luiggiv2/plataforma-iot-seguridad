"""
Modelo de Evento de Seguridad
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship

from app.database import Base


class SecurityEvent(Base):
    """
    Modelo para eventos de seguridad (historial/auditoría)
    
    Registra todos los eventos importantes del sistema para auditoría y análisis.
    
    Attributes:
        id: ID único del evento
        event_type: Tipo de evento
        severity: Severidad del evento
        device_id: Dispositivo relacionado (opcional)
        alert_id: Alerta relacionada (opcional)
        description: Descripción del evento
        event_metadata: Información adicional (JSON)
        timestamp: Momento del evento
    """
    
    __tablename__ = "security_events"
    
    # Columnas principales
    id = Column(Integer, primary_key=True, index=True)
    
    # Tipo y severidad
    event_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), index=True)  # critical, high, medium, low, info
    
    # Foreign keys (opcionales)
    device_id = Column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        index=True
    )
    alert_id = Column(
        Integer,
        ForeignKey("alerts.id", ondelete="SET NULL"),
        index=True
    )
    
    # Contenido
    description = Column(Text)
    
    # Metadata adicional (JSON)
    event_metadata = Column(JSON)
    
    # Timestamp
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    # Relaciones
    device = relationship("Device", back_populates="security_events")
    alert = relationship("Alert", back_populates="security_events")
    
    def __repr__(self):
        return f"<SecurityEvent(id={self.id}, type={self.event_type}, severity={self.severity})>"
    
    def to_dict(self):
        """Convertir a diccionario"""
        return {
            "id": self.id,
            "event_type": self.event_type,
            "severity": self.severity,
            "device_id": self.device_id,
            "alert_id": self.alert_id,
            "description": self.description,
            "event_metadata": self.event_metadata,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }
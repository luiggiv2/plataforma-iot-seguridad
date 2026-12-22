"""
Modelo de Webhook para notificaciones de eventos a sistemas externos
"""
from datetime import datetime
from enum import Enum
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, Enum as SQLEnum
from sqlalchemy.orm import relationship

from app.database import Base


class WebhookEvent(str, Enum):
    """Tipos de eventos de webhook"""
    ALERT_CREATED = "alert.created"
    ALERT_UPDATED = "alert.updated"
    ALERT_RESOLVED = "alert.resolved"
    DEVICE_ADDED = "device.added"
    DEVICE_UPDATED = "device.updated"
    DEVICE_REMOVED = "device.removed"
    VULNERABILITY_DETECTED = "vulnerability.detected"
    RECOMMENDATION_GENERATED = "recommendation.generated"
    TRAFFIC_ANOMALY = "traffic.anomaly"
    ALL = "*"  # Suscribirse a todos los eventos


class WebhookStatus(str, Enum):
    """Estados de webhook"""
    ACTIVE = "active"
    INACTIVE = "inactive"
    FAILED = "failed"
    SUSPENDED = "suspended"


class Webhook(Base):
    """
    Modelo de Webhook
    
    Representa un webhook configurado para recibir notificaciones
    de eventos del sistema en tiempo real.
    """
    __tablename__ = "webhooks"
    
    # Identificación
    id = Column(Integer, primary_key=True, index=True)
    
    # Configuración
    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    url = Column(String(512), nullable=False)
    
    # Eventos suscritos (JSON array)
    events = Column(Text, nullable=False)  # JSON: ["alert.created", "device.added"]
    
    # Autenticación
    secret = Column(String(128), nullable=True)  # Para firmar payloads
    headers = Column(Text, nullable=True)  # JSON: {"Authorization": "Bearer token"}
    
    # Estado
    status = Column(SQLEnum(WebhookStatus), default=WebhookStatus.ACTIVE, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    
    # Configuración de reintentos
    max_retries = Column(Integer, default=3)
    retry_delay = Column(Integer, default=60)  # segundos
    
    # Estadísticas
    total_deliveries = Column(Integer, default=0)
    successful_deliveries = Column(Integer, default=0)
    failed_deliveries = Column(Integer, default=0)
    last_delivery_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    consecutive_failures = Column(Integer, default=0)
    
    # Fechas
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Propietario
    owner = Column(String(255), nullable=False)
    
    def __repr__(self):
        return f"<Webhook(id={self.id}, name={self.name}, url={self.url}, status={self.status})>"
    
    def to_dict(self, include_secret=False):
        """Convierte el webhook a diccionario"""
        data = {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "url": self.url,
            "events": self.events,
            "headers": self.headers,
            "status": self.status.value,
            "is_active": self.is_active,
            "max_retries": self.max_retries,
            "retry_delay": self.retry_delay,
            "total_deliveries": self.total_deliveries,
            "successful_deliveries": self.successful_deliveries,
            "failed_deliveries": self.failed_deliveries,
            "last_delivery_at": self.last_delivery_at.isoformat() if self.last_delivery_at else None,
            "last_error": self.last_error,
            "consecutive_failures": self.consecutive_failures,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "owner": self.owner
        }
        
        if include_secret:
            data["secret"] = self.secret
        
        return data
    
    def is_subscribed_to(self, event: str) -> bool:
        """Verifica si el webhook está suscrito a un evento"""
        import json
        try:
            subscribed_events = json.loads(self.events)
            return event in subscribed_events or "*" in subscribed_events
        except:
            return False
    
    def increment_delivery(self, success: bool, error: str = None):
        """Incrementa contadores de entrega"""
        self.total_deliveries += 1
        self.last_delivery_at = datetime.utcnow()
        
        if success:
            self.successful_deliveries += 1
            self.consecutive_failures = 0
            self.last_error = None
            if self.status == WebhookStatus.FAILED:
                self.status = WebhookStatus.ACTIVE
        else:
            self.failed_deliveries += 1
            self.consecutive_failures += 1
            self.last_error = error
            
            # Suspender después de muchos fallos consecutivos
            if self.consecutive_failures >= 10:
                self.status = WebhookStatus.SUSPENDED
                self.is_active = False
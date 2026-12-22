"""
Modelo de Notificación

Define la estructura de las notificaciones del sistema para alertar a los usuarios
sobre eventos importantes de seguridad.
"""

from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey, Enum as SQLEnum
from sqlalchemy.orm import relationship
from datetime import datetime
import enum

from app.database import Base


class NotificationType(str, enum.Enum):
    """Tipos de notificación"""
    EMAIL = "email"
    SMS = "sms"
    WEBHOOK = "webhook"
    IN_APP = "in_app"
    PUSH = "push"
    TELEGRAM = "telegram"


class NotificationPriority(str, enum.Enum):
    """Prioridad de la notificación"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class NotificationStatus(str, enum.Enum):
    """Estado de la notificación"""
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    DELIVERED = "delivered"
    READ = "read"
    # El canal (correo o Telegram) está desactivado en la configuración: el aviso
    # queda registrado y visible en la plataforma, pero no se envía (2026-12-11).
    NOT_SENT = "not_sent"


class Notification(Base):
    """
    Modelo de Notificación
    
    Representa una notificación enviada o pendiente de envío a un usuario
    sobre eventos de seguridad en el sistema.
    """
    __tablename__ = "notifications"
    
    # Identificación
    id = Column(Integer, primary_key=True, index=True)
    
    # Tipo y prioridad
    notification_type = Column(SQLEnum(NotificationType), nullable=False, default=NotificationType.IN_APP)
    priority = Column(SQLEnum(NotificationPriority), nullable=False, default=NotificationPriority.MEDIUM)
    
    # Contenido
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    
    # Destinatario
    recipient = Column(String(255), nullable=False)  # Email, teléfono, user_id, etc.
    
    # Relación con alerta (opcional)
    alert_id = Column(Integer, ForeignKey('alerts.id', ondelete='CASCADE'), nullable=True)
    alert = relationship("Alert", back_populates="notifications")
    
    # Estado
    status = Column(SQLEnum(NotificationStatus), nullable=False, default=NotificationStatus.PENDING)
    
    # Metadata adicional
    extra_data = Column(Text, nullable=True)  # JSON con información adicional
    
    # Intentos de envío
    attempts = Column(Integer, default=0)
    max_attempts = Column(Integer, default=3)
    
    # Fechas
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    sent_at = Column(DateTime, nullable=True)
    delivered_at = Column(DateTime, nullable=True)
    read_at = Column(DateTime, nullable=True)
    failed_at = Column(DateTime, nullable=True)
    
    # Error (si falló)
    error_message = Column(Text, nullable=True)
    
    def __repr__(self):
        return f"<Notification(id={self.id}, type={self.notification_type}, priority={self.priority}, status={self.status})>"
    
    def to_dict(self):
        """Convierte la notificación a diccionario"""
        return {
            "id": self.id,
            "notification_type": self.notification_type.value,
            "priority": self.priority.value,
            "title": self.title,
            "message": self.message,
            "recipient": self.recipient,
            "alert_id": self.alert_id,
            "status": self.status.value,
            "extra_data": self.extra_data,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "sent_at": self.sent_at.isoformat() if self.sent_at else None,
            "delivered_at": self.delivered_at.isoformat() if self.delivered_at else None,
            "read_at": self.read_at.isoformat() if self.read_at else None,
            "failed_at": self.failed_at.isoformat() if self.failed_at else None,
            "error_message": self.error_message
        }
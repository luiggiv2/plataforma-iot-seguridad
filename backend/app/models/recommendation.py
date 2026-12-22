"""
Modelo de Recomendación
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text, JSON
from sqlalchemy.ext.mutable import MutableDict
from sqlalchemy.orm import relationship

from app.database import Base


class Recommendation(Base):
    """
    Modelo para recomendaciones de seguridad
    
    Las recomendaciones son acciones sugeridas para mitigar amenazas o vulnerabilidades.
    
    Attributes:
        id: ID único de la recomendación
        alert_id: Alerta relacionada
        device_id: Dispositivo relacionado (opcional)
        vulnerability_id: Vulnerabilidad relacionada (opcional)
        recommendation_type: Tipo de recomendación
        priority: Prioridad (1=más alta, 5=más baja)
        title: Título de la recomendación
        description: Descripción detallada
        action_items: Pasos de acción (JSON array)
        references: Referencias y recursos (JSON array)
        status: Estado de la recomendación
        applied: Si fue aplicada
        applied_at: Cuándo fue aplicada
    """
    
    __tablename__ = "recommendations"
    
    # Columnas principales
    id = Column(Integer, primary_key=True, index=True)
    
    # Foreign keys
    alert_id = Column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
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
    
    # Tipo y prioridad
    recommendation_type = Column(String(50))  # firmware_update, network_segmentation, etc.
    priority = Column(Integer, default=3)  # 1-5 (1=highest)
    
    # Contenido
    title = Column(String(255), nullable=False)
    description = Column(Text)
    
    # Pasos de acción (JSON array)
    # Formato: [{"step": 1, "action": "...", "details": "..."}]
    action_items = Column(JSON)
    
    # Referencias (JSON array)
    # Formato: [{"title": "...", "url": "...", "type": "..."}]
    references = Column(JSON)
    
    # Estado
    status = Column(String(20), default="pending", index=True)  # pending, in_progress, completed, dismissed
    applied = Column(Boolean, default=False, index=True)
    applied_at = Column(DateTime)
    completed_at = Column(DateTime)

    # Metadata adicional (JSON)
    # MutableDict: guarda también los cambios hechos dentro del diccionario
    rec_metadata = Column(MutableDict.as_mutable(JSON))

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Relaciones
    alert = relationship("Alert", back_populates="recommendations")
    device = relationship("Device", back_populates="recommendations")
    vulnerability = relationship("Vulnerability", back_populates="recommendations")
    
    def __repr__(self):
        return f"<Recommendation(id={self.id}, type={self.recommendation_type}, priority={self.priority}, applied={self.applied})>"
    
    def to_dict(self):
        """Convertir a diccionario"""
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "device_id": self.device_id,
            "vulnerability_id": self.vulnerability_id,
            "recommendation_type": self.recommendation_type,
            "priority": self.priority,
            "title": self.title,
            "description": self.description,
            "action_items": self.action_items,
            "references": self.references,
            "status": self.status,
            "applied": self.applied,
            "applied_at": self.applied_at.isoformat() if self.applied_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "rec_metadata": self.rec_metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
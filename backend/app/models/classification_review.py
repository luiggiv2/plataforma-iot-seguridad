"""
Modelo de Revision de Clasificacion ML

Registra flujos con clasificaciones sospechosas o de interes para revision
por un analista humano. Similar al log de revision de IDS/IPS.
"""
import enum
from datetime import datetime

from sqlalchemy import (
    Boolean, Column, DateTime, Enum as SQLEnum, Float, ForeignKey,
    Integer, String, Text, JSON,
)
from sqlalchemy.orm import relationship

from app.database import Base


class ReviewReason(str, enum.Enum):
    LOW_CONFIDENCE = "LOW_CONFIDENCE"
    MODEL_DISAGREEMENT = "MODEL_DISAGREEMENT"
    BORDERLINE_BENIGN = "BORDERLINE_BENIGN"
    HIGH_CONFIDENCE_MALICIOUS = "HIGH_CONFIDENCE_MALICIOUS"
    # Legado: se usaba para el desacuerdo RF/LGB antes de la Fase 3B. Las filas
    # nuevas usan MODEL_DISAGREEMENT; este valor se conserva para no invalidar
    # los registros historicos ni el tipo enum de PostgreSQL.
    UNKNOWN_TRAFFIC = "UNKNOWN_TRAFFIC"


class ClassificationReview(Base):
    """
    Registro de clasificaciones ML marcadas para revision humana.

    En /analyze cada fila es UN flujo; en /analyze-batch, un GRUPO de flujos
    parecidos del lote (`review_metadata["flow_count"]`). Si concurren varios motivos, `reason` guarda el
    primario y `review_metadata["reasons"]` la lista completa. Antes se creaba
    una fila por motivo, lo que duplicaba la cola.

    Semantica de confianza (v2, ver app/api/traffic.py):
      - `overall_confidence` guarda class_confidence, el soporte combinado del
        ensemble PARA LA CLASE FINAL. NO es una probabilidad calibrada: la clase
        se decide por regla OR entre RF y LightGBM.
      - La probabilidad de trafico malicioso vive en
        `review_metadata["malicious_probability"]`.
      - `review_metadata["confidence_semantics_version"]` marca las filas nuevas.
        Las historicas no lo llevan y NO se migran.
    """

    __tablename__ = "classification_reviews"

    id = Column(Integer, primary_key=True, index=True)

    traffic_analysis_id = Column(
        Integer,
        ForeignKey("traffic_analysis.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    device_id = Column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    reason = Column(SQLEnum(ReviewReason), nullable=False, index=True)

    # Detalles de la prediccion al momento del flaggeo
    prediction_rf = Column(String(50), nullable=True)
    prediction_lgb = Column(String(50), nullable=True)
    confidence_rf = Column(Float, nullable=True)
    confidence_lgb = Column(Float, nullable=True)
    # v2: soporte combinado de la CLASE FINAL (class_confidence).
    # Filas historicas (< Fase 3B) guardan aqui P(malicioso). Distinguibles por
    # la ausencia de review_metadata["confidence_semantics_version"].
    overall_confidence = Column(Float, nullable=True)
    final_classification = Column(String(20), nullable=False)  # benign / malicious
    attack_type = Column(String(50), nullable=True)

    # Campos para el analista
    reviewed = Column(Boolean, default=False, index=True)
    reviewed_by = Column(String(100), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    analyst_verdict = Column(String(50), nullable=True)  # true_positive, false_positive, etc.
    notes = Column(Text, nullable=True)

    review_metadata = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    # Relaciones
    traffic_analysis = relationship("TrafficAnalysis")
    device = relationship("Device")

    def __repr__(self):
        return (
            f"<ClassificationReview(id={self.id}, reason={self.reason}, "
            f"classification={self.final_classification})>"
        )

    @property
    def reasons(self) -> list:
        """
        Lista de motivos de la revision.

        Filas v2: se toma de review_metadata["reasons"].
        Filas historicas: se deriva del campo `reason`, para que sigan
        serializandose sin migrar nada.
        """
        meta = self.review_metadata
        if isinstance(meta, dict):
            stored = meta.get("reasons")
            if isinstance(stored, list) and stored:
                return [str(r) for r in stored]
        if self.reason:
            return [self.reason.value if hasattr(self.reason, "value") else str(self.reason)]
        return []

    def to_dict(self):
        return {
            "id": self.id,
            "traffic_analysis_id": self.traffic_analysis_id,
            "device_id": self.device_id,
            "reason": self.reason.value if self.reason else None,
            # Motivo primario en `reason`; lista completa aqui. El filtro
            # ?reason= y summary_by_reason operan sobre el primario.
            "reasons": self.reasons,
            "prediction_rf": self.prediction_rf,
            "prediction_lgb": self.prediction_lgb,
            "confidence_rf": self.confidence_rf,
            "confidence_lgb": self.confidence_lgb,
            "overall_confidence": self.overall_confidence,
            "final_classification": self.final_classification,
            "attack_type": self.attack_type,
            "reviewed": self.reviewed,
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "analyst_verdict": self.analyst_verdict,
            "notes": self.notes,
            "review_metadata": self.review_metadata,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

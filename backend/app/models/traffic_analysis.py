"""
Modelo de Análisis de Tráfico
"""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship

from app.database import Base


class TrafficAnalysis(Base):
    """
    Modelo para almacenar resultados de análisis de tráfico de red
    
    Attributes:
        id: ID único del análisis
        device_id: ID del dispositivo (si se pudo identificar)
        timestamp: Momento del análisis
        source_ip: IP origen
        destination_ip: IP destino
        protocol: Protocolo (TCP, UDP, ICMP, etc.)
        source_port: Puerto origen
        destination_port: Puerto destino
        packet_count: Número de paquetes
        byte_count: Número de bytes
        features: Entrada recibida del cliente (JSON). Puede contener las 77
            columnas BASE (contrato `cicflow_base_v1`) o las 87 ya transformadas
            (`model87_v1`): NO asumir una forma concreta. La versión aplicada
            está en `analysis_metadata["feature_contract"]["feature_schema_version"]`.
            Las filas sin ese campo son anteriores al contrato (< Fase 4B2) y
            corresponden al comportamiento previo, en el que un vector parcial se
            rellenaba con ceros en silencio.
        prediction_rf: Predicción de Random Forest
        prediction_lgb: Predicción de LightGBM
        prediction_confidence: Soporte combinado del ensemble PARA LA CLASE
            FINAL (class_confidence, semántica v2). Para un flujo benigno es
            alto cuando el modelo está seguro de que es benigno. NO es una
            probabilidad calibrada: la clase se decide por regla OR entre RF y
            LightGBM. La probabilidad de tráfico malicioso vive en
            analysis_metadata["malicious_probability"].
            Filas anteriores a la Fase 3B guardan aquí P(malicioso); se
            distinguen por la ausencia de
            analysis_metadata["confidence_semantics_version"].
        is_anomaly: Si es anomalía (Isolation Forest)
        anomaly_score: Score de anomalía
        classification: Clasificación final (binaria: benign / malicious)
        analysis_metadata: JSON con `feature_contract` (versión de esquema,
            nº de características, derivadas calculadas y alias rellenados con 0),
            attack_type, predictions por modelo,
            malicious_probability, class_confidence y la versión semántica.
            En resúmenes de batch incluye además avg_malicious_probability y
            avg_class_confidence.
    """
    
    __tablename__ = "traffic_analysis"
    
    # Columnas principales
    id = Column(Integer, primary_key=True, index=True)
    
    # Foreign key (opcional, puede ser NULL si no se identifica el dispositivo)
    device_id = Column(
        Integer,
        ForeignKey("devices.id", ondelete="SET NULL"),
        index=True
    )
    
    # Timestamp
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    # Información de red
    source_ip = Column(String(45), index=True)  # IPv4 o IPv6
    destination_ip = Column(String(45), index=True)
    protocol = Column(String(20))
    source_port = Column(Integer)
    destination_port = Column(Integer)
    
    # Estadísticas
    packet_count = Column(Integer)
    byte_count = Column(Integer)
    
    # Features para ML (JSON)
    # Contiene todas las features extraídas del tráfico
    features = Column(JSON)
    
    # Predicciones de modelos ML
    prediction_rf = Column(String(50))  # Predicción Random Forest
    prediction_lgb = Column(String(50))  # Predicción LightGBM
    prediction_confidence = Column(Float)  # 0.0 - 1.0
    
    # Detección de anomalías
    is_anomaly = Column(Boolean, default=False, index=True)
    anomaly_score = Column(Float)  # Score de Isolation Forest
    
    # Clasificación final
    classification = Column(String(50), index=True)  # benign, malicious, suspicious

    # Campos adicionales de análisis
    threat_score = Column(Float, default=0.0)  # 0.0 - 100.0
    model_version = Column(String(50), nullable=True)
    analysis_metadata = Column(JSON, nullable=True)

    # Timestamp de creación
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    # Relaciones
    device = relationship("Device", back_populates="traffic_analyses")
    
    def __repr__(self):
        return f"<TrafficAnalysis(id={self.id}, src={self.source_ip}, dst={self.destination_ip}, class={self.classification})>"
    
    def to_dict(self):
        """Convertir a diccionario"""
        return {
            "id": self.id,
            "device_id": self.device_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "features": self.features,
            "prediction_rf": self.prediction_rf,
            "prediction_lgb": self.prediction_lgb,
            "prediction_confidence": self.prediction_confidence,
            "is_anomaly": self.is_anomaly,
            "anomaly_score": self.anomaly_score,
            "classification": self.classification,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
    
    @property
    def is_malicious(self) -> bool:
        """Determinar si el tráfico es malicioso"""
        return self.classification == "malicious" or self.is_anomaly

    @property
    def is_suspicious(self) -> bool:
        """Determinar si el tráfico es sospechoso"""
        return self.classification == "suspicious" or (
            self.anomaly_score is not None and self.anomaly_score < -0.5
        )